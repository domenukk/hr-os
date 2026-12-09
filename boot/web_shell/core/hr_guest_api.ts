/**
 * HR-OS Sandboxed Guest REST API Dispatcher
 * =========================================
 * Routes capability-gated `window.hrOs.api.{get,post,request}` calls from
 * opaque-origin `.hrapp` iframes to either OS REST endpoints (`/api/kernel/*`,
 * `/api/exfat/list`) or declarative `manifest.backend.routes` WASM exports.
 */

import type { HrApiResponse } from './types';
import type { WasmCompiledHrModule } from './hr_wasm_backend';
import type { HrAppManifest } from './hr_sdk';

const SAFE_API_FN_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const MAX_API_PATH_LEN = 4096;
const MAX_WASM_API_ARGS = 16;

export interface GuestApiDispatchContext {
  manifest: HrAppManifest;
  compiledWasmMod: WasmCompiledHrModule;
  hasCapability: (required: 'wasm' | 'system' | 'api') => boolean;
  onSystemApiGet?: (path: string) => Promise<HrApiResponse<unknown>>;
  getLiveSysStats: () => { memoryUsedMb: number; memoryTotalMb: number; osLabel: string; arch: string };
  reply: (result: HrApiResponse<unknown>) => void;
}

export function dispatchGuestApiRequest(
  rawMethod: unknown,
  rawPath: unknown,
  rawPayload: unknown,
  ctx: GuestApiDispatchContext
): void {
  const method = String(rawMethod || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
  const reqPath = String(rawPath || '').trim();
  if (!reqPath || reqPath.length > MAX_API_PATH_LEN || reqPath.includes('\0')) {
    ctx.reply({ status: 400, ok: false, data: null, error: 'Invalid API route' });
    return;
  }
  if (
    reqPath === '/api/kernel/status' ||
    reqPath === '/api/kernel/processes' ||
    reqPath === '/api/exfat/list'
  ) {
    if (!ctx.hasCapability('system') && !ctx.hasCapability('api')) {
      ctx.reply({ status: 403, ok: false, data: null, error: 'PermissionDenied' });
      return;
    }
    if (ctx.onSystemApiGet) {
      ctx.onSystemApiGet(reqPath)
        .then(apiRes => ctx.reply(apiRes))
        .catch(err => ctx.reply({ status: 502, ok: false, data: null, error: String(err) }));
    } else {
      ctx.reply({ status: 200, ok: true, data: ctx.getLiveSysStats() });
    }
    return;
  }
  if (!ctx.hasCapability('wasm')) {
    ctx.reply({ status: 403, ok: false, data: null, error: 'PermissionDenied: Missing wasm capability' });
    return;
  }
  const routeTable = ctx.manifest.backend?.routes || {};
  const handlerName = routeTable[`${method} ${reqPath}`] || routeTable[reqPath] || '';
  if (!handlerName || !SAFE_API_FN_RE.test(handlerName)) {
    ctx.reply({ status: 404, ok: false, data: null, error: `Unknown backend route: ${method} ${reqPath}` });
    return;
  }
  const payloadObj = rawPayload as { args?: unknown[] } | number[] | null | undefined;
  const rawArgs = Array.isArray(payloadObj)
    ? payloadObj.slice(0, MAX_WASM_API_ARGS)
    : Array.isArray(payloadObj?.args)
    ? payloadObj.args.slice(0, MAX_WASM_API_ARGS)
    : [];
  const numericArgs =
    rawArgs.length > 0
      ? rawArgs.map(v => (Number.isFinite(Number(v)) ? (Number(v) | 0) : 0))
      : [0, 0];
  let returnValue: number;
  try {
    returnValue = ctx.compiledWasmMod.invokeHandler(handlerName, ...numericArgs);
  } catch (err) {
    ctx.reply({ status: 500, ok: false, data: null, error: `WasmHandlerError: ${String(err)}` });
    return;
  }
  ctx.reply({
    status: 200,
    ok: true,
    data: {
      returnValue,
      stateCount: ctx.compiledWasmMod.getGlobalStateCount(),
      route: reqPath,
      handler: handlerName,
    },
  });
}
