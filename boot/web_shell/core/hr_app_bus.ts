/**
 * HR-OS Capability-Gated Inter-App IPC Bus & Extended Guest RPC Broker
 * ====================================================================
 * Enables isolated `<iframe sandbox="allow-scripts">` `.hrapp` applications to
 * cooperate safely via typed pub/sub topics, point-to-point request/response RPC,
 * app discovery/launch, host clipboard access, and the `/shared/` exchange folder
 * without ever breaking per-app `/apps/data/<appId>/` jail isolation.
 */

import { HR_RPC_TYPES, ShellEvent, WindowManagerInterface } from './types';
import { ClipboardManager } from './clipboard';
import { VFS_INSTANCE } from './vfs';
import { EXFAT_SERVICE } from './exfat_service';
import type { HrAppManifest } from './hr_sdk';

export type ExtendedGuestCapability =
  | 'vfs:read'
  | 'vfs:write'
  | 'vfs:shared'
  | 'ipc'
  | 'wasm'
  | 'ui'
  | 'system'
  | 'audio'
  | 'api'
  | 'apps'
  | 'clipboard';

const BUS_TOPIC_RE = /^[a-zA-Z0-9._:/-]{1,256}$/;
const BUS_ACTION_RE = /^[a-zA-Z0-9._:-]{1,256}$/;
export const SAFE_APP_ID_RE = /^app-[a-zA-Z0-9_-]{1,128}$/;
const SAFE_SHARED_NAME_RE = /^[a-zA-Z0-9._-]{1,255}$/;
const BUS_REQUEST_TIMEOUT_MS = 4000;
const MAX_BUS_PAYLOAD_BYTES = 2 * 1024 * 1024;
const MAX_TOPICS_PER_APP = 1024;
const MAX_PENDING_BUS_REQUESTS = 1024;
const MAX_LAUNCH_ARGS = 64;
const MAX_LAUNCH_ARG_LEN = 4096;
const MAX_CLIPBOARD_WRITE_BYTES = 4 * 1024 * 1024;
const MAX_SHARED_WRITE_BYTES = 16 * 1024 * 1024;
const SHARED_DIR_PATH = '/shared';
const FORBIDDEN_BUS_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);

interface RegisteredGuestEndpoint {
  readonly appId: string;
  readonly postToGuest: (msg: Record<string, unknown>) => void;
  readonly topics: Set<string>;
}

interface PendingBusRequest {
  readonly targetAppId: string;
  readonly resolve: (val: unknown) => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

function sanitizeBusPayload(raw: unknown): unknown {
  if (raw === undefined || raw === null) return null;
  const serialized = JSON.stringify(raw);
  if (typeof serialized !== 'string') return null;
  if (serialized.length > MAX_BUS_PAYLOAD_BYTES) {
    throw new Error('PayloadTooLarge: Bus payload exceeds size limit');
  }
  return JSON.parse(serialized, (key, value) => (FORBIDDEN_BUS_KEYS.has(key) ? undefined : value));
}

class HrAppBusBroker {
  private readonly endpoints = new Map<string, RegisteredGuestEndpoint>();
  private readonly pending = new Map<string, PendingBusRequest>();
  private readonly hostSubscribers = new Map<string, Set<(sender: string, payload: unknown) => void>>();
  private callSeq = 0;

  public registerEndpoint(appId: string, postToGuest: (msg: Record<string, unknown>) => void): void {
    this.endpoints.set(appId, {
      appId,
      postToGuest,
      topics: new Set<string>(),
    });
  }

  public unregisterEndpoint(appId: string): void {
    this.endpoints.delete(appId);
    for (const [callId, entry] of Array.from(this.pending.entries())) {
      if (entry.targetAppId === appId) {
        this.pending.delete(callId);
        clearTimeout(entry.timer);
        entry.reject(new Error(`Target app ${appId} disconnected`));
      }
    }
  }

  public isRunning(appId: string): boolean {
    return this.endpoints.has(appId);
  }

  public subscribe(appId: string, rawTopic: string): boolean {
    const topic = rawTopic.trim();
    if (!BUS_TOPIC_RE.test(topic)) return false;
    const ep = this.endpoints.get(appId);
    if (!ep) return false;
    if (!ep.topics.has(topic) && ep.topics.size >= MAX_TOPICS_PER_APP) return false;
    ep.topics.add(topic);
    return true;
  }

  public unsubscribe(appId: string, rawTopic: string): boolean {
    const ep = this.endpoints.get(appId);
    if (!ep) return false;
    return ep.topics.delete(rawTopic.trim());
  }

  public onHostTopic(topic: string, fn: (sender: string, payload: unknown) => void): () => void {
    let set = this.hostSubscribers.get(topic);
    if (!set) {
      set = new Set();
      this.hostSubscribers.set(topic, set);
    }
    set.add(fn);
    return () => set?.delete(fn);
  }

  public publish(senderAppId: string, rawTopic: string, rawPayload: unknown): number {
    const topic = rawTopic.trim();
    if (!BUS_TOPIC_RE.test(topic)) {
      throw new Error(`Invalid bus topic: ${topic}`);
    }
    const safePayload = sanitizeBusPayload(rawPayload);
    let delivered = 0;
    const timestamp = Date.now();
    this.endpoints.forEach(ep => {
      if (ep.appId === senderAppId) return;
      if (ep.topics.has(topic) || ep.topics.has('*')) {
        ep.postToGuest({
          type: HR_RPC_TYPES.BUS_EVENT,
          topic,
          from: senderAppId,
          payload: safePayload,
          timestamp,
        });
        delivered++;
      }
    });
    const hostSet = this.hostSubscribers.get(topic);
    if (hostSet) {
      hostSet.forEach(fn => {
        fn(senderAppId, safePayload);
        delivered++;
      });
    }
    return delivered;
  }

  public request(
    senderAppId: string,
    targetAppId: string,
    rawAction: string,
    rawPayload: unknown
  ): Promise<unknown> {
    const cleanTarget = targetAppId.trim();
    const action = rawAction.trim();
    if (!SAFE_APP_ID_RE.test(cleanTarget)) {
      return Promise.reject(new Error(`Invalid target appId: ${cleanTarget}`));
    }
    if (!BUS_ACTION_RE.test(action)) {
      return Promise.reject(new Error(`Invalid IPC action: ${action}`));
    }
    const target = this.endpoints.get(cleanTarget);
    if (!target) {
      return Promise.reject(new Error(`Target app ${cleanTarget} is not running`));
    }
    if (this.pending.size >= MAX_PENDING_BUS_REQUESTS) {
      return Promise.reject(new Error('TooManyPendingBusRequests'));
    }
    let safePayload: unknown;
    try {
      safePayload = sanitizeBusPayload(rawPayload);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
    const callId = `bus_${++this.callSeq}_${Date.now()}`;
    return new Promise<unknown>((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.delete(callId)) {
          reject(new Error(`IPC request ${cleanTarget}.${action} timed out`));
        }
      }, BUS_REQUEST_TIMEOUT_MS);
      this.pending.set(callId, { targetAppId: cleanTarget, resolve, reject, timer });
      target.postToGuest({
        type: HR_RPC_TYPES.BUS_REQUEST,
        callId,
        from: senderAppId,
        action,
        payload: safePayload,
      });
    });
  }

  public resolveReply(responderAppId: string, callId: string, result: unknown, error?: string): boolean {
    const entry = this.pending.get(callId);
    if (!entry || entry.targetAppId !== responderAppId) return false;
    this.pending.delete(callId);
    clearTimeout(entry.timer);
    if (error) {
      entry.reject(new Error(error));
    } else {
      try {
        entry.resolve(sanitizeBusPayload(result));
      } catch (err) {
        entry.reject(err instanceof Error ? err : new Error(String(err)));
      }
    }
    return true;
  }
}

export const HR_APP_BUS = new HrAppBusBroker();

function ensureSharedExchangeDir(): void {
  if (!VFS_INSTANCE.resolvePath(SHARED_DIR_PATH)) {
    VFS_INSTANCE.mkdir(SHARED_DIR_PATH);
  }
}

function resolveSharedExchangePath(rawName: unknown): string | null {
  const clean = String(rawName || '').trim().replace(/^\/+/, '');
  if (!SAFE_SHARED_NAME_RE.test(clean) || clean.includes('..')) {
    return null;
  }
  ensureSharedExchangeDir();
  return `${SHARED_DIR_PATH}/${clean}`;
}

export interface ExtendedGuestRpcContext {
  readonly manifest: HrAppManifest;
  readonly activeWm: WindowManagerInterface;
  readonly hasCapability: (cap: ExtendedGuestCapability) => boolean;
  readonly postReply: (payload: Record<string, unknown>) => void;
}

/**
 * Dispatches extended inter-app, clipboard, and `/shared/` VFS guest RPC frames.
 * Returns `true` if `msg.type` was handled.
 */
export function dispatchExtendedGuestRpc(
  msg: Record<string, unknown>,
  validReqId: number | null,
  ctx: ExtendedGuestRpcContext
): boolean {
  const msgType = String(msg.type || '');
  const replyErr = (error: string): void => {
    if (validReqId !== null) ctx.postReply({ reqId: validReqId, error });
  };
  const replyOk = (result: unknown): void => {
    if (validReqId !== null) ctx.postReply({ reqId: validReqId, result });
  };

  switch (msgType) {
    case HR_RPC_TYPES.APPS_LIST: {
      if (!ctx.hasCapability('apps') && !ctx.hasCapability('system')) {
        replyErr('PermissionDenied: Missing apps capability');
        return true;
      }
      const registry = typeof window !== 'undefined' && Array.isArray(window.APPS) ? window.APPS : [];
      const openIds = new Set(ctx.activeWm.getOpenWindows().map(w => w.id));
      replyOk(
        registry.map(app => ({
          id: app.id,
          name: app.name,
          category: app.category,
          isRunning: openIds.has(app.id) || HR_APP_BUS.isRunning(app.id),
          isUserInstalled: Boolean(app.binaryPath && app.binaryPath.startsWith('/apps/')),
        }))
      );
      return true;
    }
    case HR_RPC_TYPES.APPS_LAUNCH: {
      if (!ctx.hasCapability('apps')) {
        replyErr('PermissionDenied: Missing apps capability');
        return true;
      }
      const targetId = String(msg.targetAppId || '').trim();
      if (!SAFE_APP_ID_RE.test(targetId)) {
        replyErr(`InvalidAppId: ${targetId}`);
        return true;
      }
      const registry = typeof window !== 'undefined' && Array.isArray(window.APPS) ? window.APPS : [];
      const found = registry.find(a => a.id === targetId);
      if (!found) {
        replyErr(`AppNotFound: ${targetId}`);
        return true;
      }
      const launchArgs = Array.isArray(msg.args)
        ? msg.args.slice(0, MAX_LAUNCH_ARGS).map(v => String(v).slice(0, MAX_LAUNCH_ARG_LEN))
        : undefined;
      if (typeof window !== 'undefined') {
        window.dispatchEvent(
          new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: targetId, args: launchArgs } })
        );
      } else {
        found.launch(ctx.activeWm, launchArgs);
      }
      replyOk({ launched: true, appId: targetId });
      return true;
    }
    case HR_RPC_TYPES.BUS_SUBSCRIBE: {
      if (!ctx.hasCapability('ipc')) {
        replyErr('PermissionDenied: Missing ipc capability');
        return true;
      }
      const ok = HR_APP_BUS.subscribe(ctx.manifest.id, String(msg.topic || ''));
      replyOk(ok);
      return true;
    }
    case HR_RPC_TYPES.BUS_UNSUBSCRIBE: {
      if (!ctx.hasCapability('ipc')) {
        replyErr('PermissionDenied: Missing ipc capability');
        return true;
      }
      replyOk(HR_APP_BUS.unsubscribe(ctx.manifest.id, String(msg.topic || '')));
      return true;
    }
    case HR_RPC_TYPES.BUS_PUBLISH: {
      if (!ctx.hasCapability('ipc')) {
        replyErr('PermissionDenied: Missing ipc capability');
        return true;
      }
      try {
        const count = HR_APP_BUS.publish(ctx.manifest.id, String(msg.topic || ''), msg.payload);
        replyOk({ delivered: count });
      } catch (err) {
        replyErr(err instanceof Error ? err.message : String(err));
      }
      return true;
    }
    case HR_RPC_TYPES.BUS_REQUEST: {
      if (!ctx.hasCapability('ipc')) {
        replyErr('PermissionDenied: Missing ipc capability');
        return true;
      }
      void HR_APP_BUS.request(
        ctx.manifest.id,
        String(msg.targetAppId || ''),
        String(msg.action || ''),
        msg.payload
      )
        .then(res => replyOk(res))
        .catch(err => replyErr(err instanceof Error ? err.message : String(err)));
      return true;
    }
    case HR_RPC_TYPES.BUS_REPLY: {
      if (!ctx.hasCapability('ipc')) {
        replyErr('PermissionDenied: Missing ipc capability');
        return true;
      }
      const callId = String(msg.callId || '');
      const errStr = typeof msg.error === 'string' && msg.error ? msg.error : undefined;
      HR_APP_BUS.resolveReply(ctx.manifest.id, callId, msg.result, errStr);
      return true;
    }
    case HR_RPC_TYPES.CLIPBOARD_READ: {
      if (!ctx.hasCapability('clipboard')) {
        replyErr('PermissionDenied: Missing clipboard capability');
        return true;
      }
      replyOk(ClipboardManager.getText());
      return true;
    }
    case HR_RPC_TYPES.CLIPBOARD_WRITE: {
      if (!ctx.hasCapability('clipboard')) {
        replyErr('PermissionDenied: Missing clipboard capability');
        return true;
      }
      const text = String(msg.text ?? '');
      if (text.length > MAX_CLIPBOARD_WRITE_BYTES) {
        replyErr('PayloadTooLarge: Clipboard write exceeds size limit');
        return true;
      }
      ClipboardManager.setText(text);
      replyOk({ written: text.length });
      return true;
    }
    case HR_RPC_TYPES.SHARED_LIST: {
      if (!ctx.hasCapability('vfs:shared')) {
        replyErr('PermissionDenied: Missing vfs:shared capability');
        return true;
      }
      ensureSharedExchangeDir();
      const entries = VFS_INSTANCE.listDirectory(SHARED_DIR_PATH)
        .filter(e => e.type === 'file')
        .map(e => ({ name: e.name, size: e.size || 0 }));
      replyOk(entries);
      return true;
    }
    case HR_RPC_TYPES.SHARED_READ: {
      if (!ctx.hasCapability('vfs:shared')) {
        replyErr('PermissionDenied: Missing vfs:shared capability');
        return true;
      }
      const fullPath = resolveSharedExchangePath(msg.path);
      if (!fullPath) {
        replyErr('InvalidPath: Shared file name must be a flat safe filename');
        return true;
      }
      const data = VFS_INSTANCE.readFile(fullPath) ?? EXFAT_SERVICE.readFile(fullPath);
      if (data === null || data === undefined) {
        replyOk(null);
      } else {
        replyOk(typeof data === 'string' ? data : new TextDecoder().decode(data));
      }
      return true;
    }
    case HR_RPC_TYPES.SHARED_WRITE: {
      if (!ctx.hasCapability('vfs:shared')) {
        replyErr('PermissionDenied: Missing vfs:shared capability');
        return true;
      }
      const fullPath = resolveSharedExchangePath(msg.path);
      if (!fullPath) {
        replyErr('InvalidPath: Shared file name must be a flat safe filename');
        return true;
      }
      const content = String(msg.content ?? '');
      if (content.length > MAX_SHARED_WRITE_BYTES) {
        replyErr('PayloadTooLarge: Shared file write exceeds size limit');
        return true;
      }
      VFS_INSTANCE.writeFile(fullPath, content);
      EXFAT_SERVICE.writeFile(fullPath, content);
      replyOk({ path: fullPath, bytes: content.length });
      return true;
    }
    default:
      return false;
  }
}

/**
 * Generates the frozen guest-side `window.hrOs.{apps,bus,clipboard,shared}` API extension
 * embedded inside `buildSandboxedGuestSrcdoc`.
 */
export function buildGuestBusSdkScript(): string {
  return `
      const busTopicHandlers = new Map();
      const busRequestHandlers = new Map();
      const rpcCall = (type, fields) => enqueueRpc(Object.assign({ type }, fields || {}));
      window.hrOs.apps = Object.freeze({
        list: () => rpcCall(RPC_TYPES.APPS_LIST, {}),
        launch: (targetAppId, args) => rpcCall(RPC_TYPES.APPS_LAUNCH, { targetAppId, args }),
      });
      window.hrOs.bus = Object.freeze({
        publish: (topic, payload) => rpcCall(RPC_TYPES.BUS_PUBLISH, { topic, payload }),
        subscribe: (topic, fn) => {
          const key = String(topic || '').trim();
          if (!key || typeof fn !== 'function') return () => {};
          let set = busTopicHandlers.get(key);
          if (!set) {
            set = new Set();
            busTopicHandlers.set(key, set);
            void rpcCall(RPC_TYPES.BUS_SUBSCRIBE, { topic: key }).catch(err => console.warn('[hrOs.bus] subscribe failed:', err));
          }
          set.add(fn);
          return () => {
            set.delete(fn);
            if (set.size === 0) {
              busTopicHandlers.delete(key);
              void rpcCall(RPC_TYPES.BUS_UNSUBSCRIBE, { topic: key }).catch(err => console.warn('[hrOs.bus] unsubscribe failed:', err));
            }
          };
        },
        request: (targetAppId, action, payload) =>
          rpcCall(RPC_TYPES.BUS_REQUEST, { targetAppId, action, payload }),
        onRequest: (action, fn) => {
          const key = String(action || '').trim();
          if (!key || typeof fn !== 'function') return () => {};
          busRequestHandlers.set(key, fn);
          return () => {
            if (busRequestHandlers.get(key) === fn) busRequestHandlers.delete(key);
          };
        },
      });
      window.hrOs.clipboard = Object.freeze({
        read: () => rpcCall(RPC_TYPES.CLIPBOARD_READ, {}),
        write: (text) => rpcCall(RPC_TYPES.CLIPBOARD_WRITE, { text: String(text ?? '') }),
      });
      window.hrOs.shared = Object.freeze({
        list: () => rpcCall(RPC_TYPES.SHARED_LIST, {}),
        readFile: (path) => rpcCall(RPC_TYPES.SHARED_READ, { path }),
        writeFile: (path, content) => rpcCall(RPC_TYPES.SHARED_WRITE, { path, content: String(content ?? '') }),
      });
  `;
}

export function buildGuestBusMessageHandlerScript(): string {
  return `
        if (e.data.type === RPC_TYPES.BUS_EVENT && typeof e.data.topic === 'string') {
          const exact = busTopicHandlers.get(e.data.topic);
          const wild = busTopicHandlers.get('*');
          if (exact) exact.forEach(fn => { try { fn(e.data.payload, e.data); } catch (err) { console.warn('[hrOs.bus]', err); } });
          if (wild) wild.forEach(fn => { try { fn(e.data.payload, e.data); } catch (err) { console.warn('[hrOs.bus]', err); } });
          return;
        }
        if (e.data.type === RPC_TYPES.BUS_REQUEST && typeof e.data.callId === 'string') {
          const handler = busRequestHandlers.get(String(e.data.action || ''));
          if (!handler) {
            postRpc({ type: RPC_TYPES.BUS_REPLY, callId: e.data.callId, error: 'Unhandled action: ' + String(e.data.action || '') });
            return;
          }
          Promise.resolve()
            .then(() => handler(e.data.payload, { from: e.data.from, action: e.data.action }))
            .then(res => postRpc({ type: RPC_TYPES.BUS_REPLY, callId: e.data.callId, result: res }))
            .catch(err => postRpc({ type: RPC_TYPES.BUS_REPLY, callId: e.data.callId, error: err && err.message ? err.message : String(err) }));
          return;
        }
  `;
}

if (typeof window !== 'undefined') {
  (window as unknown as Record<string, unknown>).HR_APP_BUS = HR_APP_BUS;
}
