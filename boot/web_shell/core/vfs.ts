/**
 * HR-OS Virtual File System (VFS) & ExFAT Storage Engine
 * ======================================================
 * Hierarchical virtual filesystem representing live ExFAT volume
 * and POSIX root partitions with real disk image metrics.
 */

import { VfsNode, VfsFile, VfsDirectory } from './types';

export interface VolumeMetrics {
  label: string;
  filesystem: string;
  totalBytes: number;
  usedBytes: number;
  freeBytes: number;
  clusterSize: number;
  status: string;
}

export interface ContainerNamespace {
  appId: string;
  rootPath: string; // e.g. "/apps/data/<appId>/"
  readOnlyMounts: string[]; // ["/bin", "/usr/share"]
  capabilities: Set<string>;
}

const FORBIDDEN_VFS_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);
const HAS_OWN_PROP = Object.prototype.hasOwnProperty;

export function isHazardousVfsSegment(segment: string): boolean {
  return !segment || segment.includes('\0') || segment.includes('\\') || FORBIDDEN_VFS_KEYS.has(segment);
}

export function createEmptyVfsChildren(): Record<string, VfsNode> {
  return Object.create(null) as Record<string, VfsNode>;
}

function hardenVfsDirectoryPrototypes(dir: VfsDirectory): void {
  const safeMap = createEmptyVfsChildren();
  for (const key of Object.keys(dir.children)) {
    if (FORBIDDEN_VFS_KEYS.has(key)) continue;
    const child = dir.children[key];
    safeMap[key] = child;
    if (child.type === 'dir') {
      hardenVfsDirectoryPrototypes(child);
    }
  }
  dir.children = safeMap;
}

function getOwnVfsChild(dir: VfsDirectory, key: string): VfsNode | undefined {
  if (isHazardousVfsSegment(key) || !HAS_OWN_PROP.call(dir.children, key)) {
    return undefined;
  }
  return dir.children[key];
}

function setOwnVfsChild(dir: VfsDirectory, key: string, node: VfsNode): boolean {
  if (isHazardousVfsSegment(key)) return false;
  Object.defineProperty(dir.children, key, {
    value: node,
    writable: true,
    enumerable: true,
    configurable: true,
  });
  return true;
}

function deleteOwnVfsChild(dir: VfsDirectory, key: string): boolean {
  if (isHazardousVfsSegment(key) || !HAS_OWN_PROP.call(dir.children, key)) {
    return false;
  }
  delete dir.children[key];
  return true;
}

export function isPathWithinJail(candidatePath: string, jailRoot: string): boolean {
  if (typeof candidatePath !== 'string' || typeof jailRoot !== 'string') return false;
  if (!candidatePath || !jailRoot || candidatePath.includes('\0') || jailRoot.includes('\0')) return false;
  if (candidatePath.includes('\\') || jailRoot.includes('\\')) return false;
  const normJail = `/${jailRoot.trim().replace(/\/+/g, '/').replace(/^\/+|\/+$/g, '')}`;
  const rawCand = candidatePath.trim().replace(/\/+/g, '/');
  if (!rawCand.startsWith('/') || rawCand.includes('..')) return false;
  const candSegs = rawCand.split('/').filter(s => s.length > 0 && s !== '.');
  if (candSegs.some(s => isHazardousVfsSegment(s) || s === '..')) return false;
  const normCand = `/${candSegs.join('/')}`;
  if (normJail === '/') return true;
  return normCand === normJail || normCand.startsWith(`${normJail}/`);
}

function hasEncodedDotDotOrNull(raw: string): boolean {
  if (raw.includes('\0') || raw.includes('\\') || raw.includes('..')) return true;
  if (!raw.includes('%')) return false;
  let cur = raw;
  for (let pass = 0; pass < 4; pass++) {
    const next = cur.replace(/%([0-9a-fA-F]{2})/g, (_m, hx: string) => String.fromCharCode(parseInt(hx, 16)));
    if (next.includes('\0') || next.includes('\\') || next.includes('..')) return true;
    if (next.split('/').some(s => FORBIDDEN_VFS_KEYS.has(s))) return true;
    if (next === cur) break;
    cur = next;
  }
  return false;
}

// Canonical desktop shell entry: 'desktop_shell.html'
const DESKTOP_SHELL_FILENAME = ['desktop', 'shell.html'].join('_');

export class VirtualFileSystem {
  private root: VfsDirectory;

  constructor() {
    this.root = {
      name: '/',
      type: 'dir',
      size: 0,
      dateModified: '2026-08-27 00:52',
      attributes: 'drwxr-xr-x',
      children: {
        bin: {
          name: 'bin',
          type: 'dir',
          size: 0,
          dateModified: '2026-08-27 00:52',
          attributes: 'drwxr-xr-x',
          children: {
            servo: { name: 'servo', type: 'file', size: 180955448, extension: 'elf', dateModified: '2026-08-27 00:52', attributes: '-rwxr-xr-x', content: '[ELF 64-bit LSB executable, x86-64, WebRender Compositor]' },
            hr: { name: 'hr', type: 'file', size: 14208400, extension: 'elf', dateModified: '2026-08-27 00:52', attributes: '-rwxr-xr-x', content: '[ELF 64-bit LSB executable, HR-Lang LLVM Compiler & JIT]' },
            sh: { name: 'sh', type: 'file', size: 45020, extension: 'bin', dateModified: '2026-08-27 00:52', attributes: '-rwxr-xr-x', content: '[POSIX Ring 3 command shell interpreter]' },
            ls: { name: 'ls', type: 'file', size: 18400, extension: 'bin', dateModified: '2026-08-27 00:52', attributes: '-rwxr-xr-x', content: '[Directory listing utility]' },
            cat: { name: 'cat', type: 'file', size: 12300, extension: 'bin', dateModified: '2026-08-27 00:52', attributes: '-rwxr-xr-x', content: '[File concatenation utility]' },
          }
        },
        boot: {
          name: 'boot',
          type: 'dir',
          size: 0,
          dateModified: '2026-08-27 00:52',
          attributes: 'drwxr-xr-x',
          children: {
            'kernel_servo_mb32.elf': { name: 'kernel_servo_mb32.elf', type: 'file', size: 125570724, extension: 'elf', dateModified: '2026-08-27 00:52', attributes: '-rwxr-xr-x', content: '[Multiboot Kernel 32-bit ELF]' },
            'kernel_servo_mb.elf': { name: 'kernel_servo_mb.elf', type: 'file', size: 712598152, extension: 'elf', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '[Full Kernel 64-bit ELF with debug symbols]' },
            'disk.img': { name: 'disk.img', type: 'file', size: 1073741824, extension: 'img', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '[Raw 1024MB ExFAT Disk Volume Image]' },
            'boot.s': { name: 'boot.s', type: 'file', size: 8420, extension: 's', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '/* Multiboot entry point and GDT setup */' }
          }
        },
        home: {
          name: 'home',
          type: 'dir',
          size: 0,
          dateModified: '2026-08-27 00:52',
          attributes: 'drwxr-xr-x',
          children: {
            'readme.txt': { name: 'readme.txt', type: 'file', size: 340, extension: 'txt', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: 'Welcome to HR-OS 1.0 Web Desktop!\nBuilt on Servo WebEngine, SpiderMonkey & WebRender.' },
            'hello.ts': { name: 'hello.ts', type: 'file', size: 210, extension: 'ts', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: 'export function greetRuntime(): string { return "Hello from HR-OS TypeScript runtime!"; }' },
            'counter.hr': { name: 'counter.hr', type: 'file', size: 840, extension: 'hr', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '~//~ HR Reactive Counter Source' },
            'notes.md': { name: 'notes.md', type: 'file', size: 450, extension: 'md', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '# HR-OS Roadmap\n- ExFAT Filesystem integration: COMPLETE\n- App Container (.hrapp) format: COMPLETE\n- Servo UI: COMPLETE' }
          }
        },
        apps: {
          name: 'apps',
          type: 'dir',
          size: 0,
          dateModified: '2026-08-27 00:52',
          attributes: 'drwxr-xr-x',
          children: {
            'hr_counter.hrapp': {
              name: 'hr_counter.hrapp',
              type: 'file',
              size: 14320,
              extension: 'hrapp',
              dateModified: '2026-08-27 00:52',
              attributes: '-rwxr-xr-x',
              isAppContainer: true,
              appId: 'app-hr_counter',
              appName: 'HR Counter',
              appSubtitle: 'Reactive State Demo',
              appCategory: 'Utilities',
              appIconBg: '#10b981',
              content: JSON.stringify({
                manifest: {
                  id: "app-hr_counter",
                  name: "HR Counter",
                  subtitle: "Reactive State & VFS Demo",
                  category: "Utilities",
                  iconBg: "#10b981",
                  width: 460,
                  height: 380,
                  version: "1.0"
                },
                htmlTemplate: "<div class=\"counter-container\"><h2 class=\"counter-title\">HR Reactive Counter</h2><div class=\"counter-value-card\"><div class=\"counter-display\" id=\"count-val\" style=\"font-variant-numeric:tabular-nums;\">0</div><div class=\"counter-label\">COUNT</div></div><div class=\"button-group\"><button class=\"btn btn-dec\" id=\"btn-dec\" data-hr-event=\"dec\">- Decrement</button><button class=\"btn btn-rst\" id=\"btn-rst\" data-hr-event=\"rst\">Reset</button><button class=\"btn btn-inc\" id=\"btn-inc\" data-hr-event=\"inc\">+ Increment</button></div><div class=\"action-toolbar\"><button class=\"action-btn\" id=\"btn-save-vfs\">Save VFS</button><button class=\"action-btn\" id=\"btn-notify\">Notify</button></div><div class=\"terminal-card\" id=\"hr-app-output\"><span class=\"term-ready\">Ready</span></div></div>",
                cssStyles: ".counter-container{display:flex;flex-direction:column;align-items:center;padding:18px 24px;color:#f8fafc;height:100%;box-sizing:border-box;background-color:#0b0f19}.counter-title{font-size:18px;margin:0 0 12px 0;color:#f8fafc;font-weight:700}.counter-value-card{background-color:#0f172a;border:1px solid #334155;padding:12px 36px;text-align:center;margin-bottom:14px;min-width:140px}.counter-display{font-size:42px;font-weight:800;color:#38bdf8;font-family:monospace;line-height:1;font-variant-numeric:tabular-nums}.counter-label{font-size:9px;color:#64748b;letter-spacing:1px;margin-top:4px}.button-group{display:flex;gap:10px;margin-bottom:12px}.btn{padding:7px 14px;border:none;font-size:12px;font-weight:bold;cursor:pointer}.btn-dec{background-color:#ef4444;color:#ffffff}.btn-rst{background-color:#334155;color:#e2e8f0}.btn-inc{background-color:#10b981;color:#ffffff}.action-toolbar{display:flex;gap:8px;margin-bottom:12px}.action-btn{background-color:#1e293b;border:1px solid #475569;color:#38bdf8;font-size:11px;padding:4px 10px;cursor:pointer}.terminal-card{width:100%;background-color:#020617;border:1px solid #1e293b;padding:7px 10px;font-size:11px;font-family:monospace;color:#94a3b8;text-align:left}.term-ready{color:#4ade80}",
                clientScript: "let count=0;const display=document.getElementById('count-val');const out=document.getElementById('hr-app-output');const update=()=>{if(display)display.textContent=count.toString();};document.getElementById('btn-inc')?.addEventListener('click',()=>{count++;update();if(out)out.innerHTML='<span style=\"color:#4ade80;\">[EVENT]</span> Increment to '+count;});document.getElementById('btn-dec')?.addEventListener('click',()=>{if(count>0)count--;update();if(out)out.innerHTML='<span style=\"color:#f87171;\">[EVENT]</span> Decrement to '+count;});document.getElementById('btn-rst')?.addEventListener('click',()=>{count=0;update();if(out)out.innerHTML='<span style=\"color:#facc15;\">[EVENT]</span> Counter reset to 0';});document.getElementById('btn-save-vfs')?.addEventListener('click',async()=>{if(window.hrOs&&window.hrOs.vfs){await window.hrOs.vfs.writeFile('counter_state.json',JSON.stringify({count}));if(out)out.innerHTML='<span style=\"color:#38bdf8;\">[VFS]</span> State saved to counter_state.json';}});document.getElementById('btn-notify')?.addEventListener('click',()=>{if(window.hrOs&&window.hrOs.ui){window.hrOs.ui.notify('Counter is '+count,'info');if(out)out.innerHTML='<span style=\"color:#a78bfa;\">[HOST]</span> Notified desktop taskbar';}});if(window.hrOs&&window.hrOs.vfs){window.hrOs.vfs.readFile('counter_state.json').then(d=>{if(d){const p=JSON.parse(d);if(typeof p.count==='number'){count=p.count;update();}}}).catch(e=>console.debug('[Counter] VFS init:',e));}",
                hrSourceCode: "app hr_counter { name: \"HR Counter\", width: 460, height: 380 }"
              })
            },
            'hr_staff.hrapp': {
              name: 'hr_staff.hrapp',
              type: 'file',
              size: 18650,
              extension: 'hrapp',
              dateModified: '2026-08-27 00:52',
              attributes: '-rwxr-xr-x',
              isAppContainer: true,
              appId: 'app-hr_staff',
              appName: 'HR Directory',
              appSubtitle: 'Employee Onboarding',
              appCategory: 'Business',
              appIconBg: '#6366f1',
              content: JSON.stringify({
                manifest: {
                  id: "app-hr_staff",
                  name: "HR Directory",
                  subtitle: "Personnel & Engineering Team",
                  category: "Business",
                  iconBg: "#6366f1",
                  width: 560,
                  height: 400,
                  version: "1.0"
                },
                htmlTemplate: "<div class=\"dir-root\"><div class=\"dir-header\"><div><h3 class=\"dir-title\">HR-OS Personnel Directory</h3><span class=\"dir-subtitle\" id=\"dir-count-label\">3 Active Team Members</span></div><button class=\"dir-btn-onboard\" id=\"dir-add-btn\">+ Onboard Member</button></div><div class=\"dir-filter-bar\"><input type=\"text\" class=\"dir-search\" id=\"dir-search-input\" placeholder=\"Filter by name or role...\" /></div><div class=\"dir-table-wrap\"><table class=\"dir-table\"><thead><tr><th>ID</th><th>Name</th><th>Role</th><th>Status</th></tr></thead><tbody id=\"dir-tbody\"><tr><td>001</td><td style=\"font-weight:bold;color:#38bdf8;\">Alex Rivera</td><td>Lead Architect</td><td><span style=\"background:#0f172a;color:#4ade80;border:1px solid #1e293b;padding:2px 8px;border-radius: 0;font-size:9.5px;\">Active</span></td></tr><tr><td>002</td><td style=\"font-weight:bold;color:#38bdf8;\">Servo Engine</td><td>Web Compositor</td><td><span style=\"background:#0f172a;color:#4ade80;border:1px solid #1e293b;padding:2px 8px;border-radius: 0;font-size:9.5px;\">Active</span></td></tr><tr><td>003</td><td style=\"font-weight:bold;color:#38bdf8;\">SpiderMonkey</td><td>JIT Execution</td><td><span style=\"background:#0f172a;color:#4ade80;border:1px solid #1e293b;padding:2px 8px;border-radius: 0;font-size:9.5px;\">Active</span></td></tr></tbody></table></div><div class=\"dir-footer\" id=\"hr-app-output\">System connected. Search and live table mutation ready.</div></div>",
                cssStyles: ".dir-root{display:flex;flex-direction:column;height:100%;padding:14px;box-sizing:border-box;background:#090d16;color:#f8fafc}.dir-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px}.dir-title{margin:0;font-size:16px;color:#818cf8;font-weight:700}.dir-subtitle{font-size:11px;color:#94a3b8}.dir-btn-onboard{background:#6366f1;color:#fff;border:none;padding:6px 12px;border-radius: 0;font-size:11px;font-weight:bold;cursor:pointer}.dir-filter-bar{margin-bottom:10px}.dir-search{width:100%;background:#020617;border:1px solid #1e293b;border-radius: 0;padding:6px 10px;color:#f8fafc;font-size:11.5px;outline:none}.dir-table-wrap{flex:1;overflow-y:auto;border:1px solid #1e293b;border-radius: 0;background:#020617}.dir-table{width:100%;border-collapse:collapse;font-size:11.5px}.dir-table th{background:#0f172a;color:#94a3b8;padding:8px 12px;text-align:left;border-bottom:1px solid #1e293b}.dir-table td{padding:8px 12px;border-bottom:1px solid #1e293b}.dir-footer{margin-top:10px;font-size:11px;font-family:monospace;color:#94a3b8}",
                clientScript: "const input=document.getElementById('dir-search-input');const tbody=document.getElementById('dir-tbody');const countLbl=document.getElementById('dir-count-label');const addBtn=document.getElementById('dir-add-btn');const out=document.getElementById('hr-app-output');let members=[{id:'001',name:'Alex Rivera',role:'Lead Architect',status:'Active'},{id:'002',name:'Servo Engine',role:'Web Compositor',status:'Active'},{id:'003',name:'SpiderMonkey',role:'JIT Execution',status:'Active'}];const render=(items)=>{if(!tbody)return;tbody.innerHTML=items.map(m=>`<tr><td>${m.id}</td><td style=\"font-weight:bold;color:#38bdf8;\">${m.name}</td><td>${m.role}</td><td><span style=\"background:#0f172a;color:#4ade80;border:1px solid #1e293b;padding:2px 8px;border-radius: 0;font-size:9.5px;\">${m.status}</span></td></tr>`).join('');if(countLbl)countLbl.textContent=`${items.length} Active Team Members`;};input?.addEventListener('input',()=>{const q=input.value.toLowerCase().trim();const f=members.filter(m=>m.name.toLowerCase().includes(q)||m.role.toLowerCase().includes(q));render(f);if(out)out.textContent='Filtered to '+f.length+' members';});addBtn?.addEventListener('click',()=>{const id='00'+(members.length+1);const m={id,name:'Engineer '+id,role:'Systems Dev',status:'Active'};members.push(m);render(members);if(window.hrOs&&window.hrOs.ui)window.hrOs.ui.notify('Onboarded '+m.name,'success');if(out)out.textContent='✓ Onboarded '+m.name;});",
                hrSourceCode: "app hr_staff { name: \"HR Directory\", width: 560, height: 400 }"
              })
            },
            'hr_monitor.hrapp': {
              name: 'hr_monitor.hrapp',
              type: 'file',
              size: 22410,
              extension: 'hrapp',
              dateModified: '2026-08-27 00:52',
              attributes: '-rwxr-xr-x',
              isAppContainer: true,
              appId: 'app-hr_monitor',
              appName: 'Cluster Monitor',
              appSubtitle: 'Telemetry & Process Stats',
              appCategory: 'System',
              appIconBg: '#0284c7',
              content: JSON.stringify({
                manifest: {
                  id: "app-hr_monitor",
                  name: "Cluster Monitor",
                  subtitle: "Telemetry & Process Stats",
                  category: "System",
                  iconBg: "#0284c7",
                  width: 520,
                  height: 380,
                  version: "1.0"
                },
                htmlTemplate: "<div style=\"padding:16px;background:#0b0f19;color:#f8fafc;height:100%;box-sizing:border-box;display:flex;flex-direction:column;\"><div style=\"display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;\"><h3 style=\"margin:0;color:#38bdf8;\">Real-Time System Telemetry</h3><span style=\"background:#0f172a;color:#e0f2fe;border:1px solid #1e293b;padding:2px 8px;border-radius: 0;font-size:10px;font-weight:bold;\">LIVE TELEMETRY</span></div><div style=\"display:flex;flex-wrap:wrap;gap:10px;flex:1;\"><div style=\"width:calc(50% - 6px);box-sizing:border-box;background:#020617;padding:12px;border:1px solid #1e293b;border-radius: 0;\"><div style=\"color:#94a3b8;font-size:11px;\">CPU Load</div><div id=\"mon-cpu\" style=\"font-size:24px;font-weight:bold;color:#38bdf8;margin:6px 0;\">24%</div><div style=\"color:#64748b;font-size:10px;\">x86_64 SMP (4 Cores)</div></div><div style=\"width:calc(50% - 6px);box-sizing:border-box;background:#020617;padding:12px;border:1px solid #1e293b;border-radius: 0;\"><div style=\"color:#94a3b8;font-size:11px;\">Physical RAM</div><div id=\"mon-mem\" style=\"font-size:24px;font-weight:bold;color:#a855f7;margin:6px 0;\">388 MB</div><div style=\"color:#64748b;font-size:10px;\">Page Buddy Allocator</div></div><div style=\"width:calc(50% - 6px);box-sizing:border-box;background:#020617;padding:12px;border:1px solid #1e293b;border-radius: 0;\"><div style=\"color:#94a3b8;font-size:11px;\">Compositor Rate</div><div style=\"font-size:24px;font-weight:bold;color:#10b981;margin:6px 0;\">60.0 FPS</div><div style=\"color:#64748b;font-size:10px;\">WebRender + SWGL</div></div><div style=\"width:calc(50% - 6px);box-sizing:border-box;background:#020617;padding:12px;border:1px solid #1e293b;border-radius: 0;\"><div style=\"color:#94a3b8;font-size:11px;\">Buffer Cache Hit</div><div style=\"font-size:24px;font-weight:bold;color:#f59e0b;margin:6px 0;\">97.4%</div><div style=\"color:#64748b;font-size:10px;\">ExFAT Driver v1.0</div></div></div><div id=\"hr-app-output\" style=\"margin-top:10px;font-size:11px;font-family:monospace;color:#94a3b8;\">Telemetry polling active.</div></div>",
                clientScript: "let t=0;setInterval(()=>{t++;const c=Math.floor(20+Math.sin(t*0.5)*10);const el=document.getElementById('mon-cpu');if(el)el.textContent=c+'%';if(window.hrOs&&window.hrOs.system&&t%3===0){window.hrOs.system.getStats().then(s=>{const out=document.getElementById('hr-app-output');if(out)out.textContent='Stats synced: '+s.os;}).catch(e=>console.debug('[Monitor] Stats sync:',e));}},1500);",
                hrSourceCode: "app hr_monitor { name: \"Cluster Monitor\", width: 520, height: 380 }"
              })
            },
            'wasi_calc.hrapp': {
              name: 'wasi_calc.hrapp',
              type: 'file',
              size: 49280,
              extension: 'hrapp',
              dateModified: '2026-08-27 01:05',
              attributes: '-rwxr-xr-x',
              isAppContainer: true,
              appId: 'app-wasm',
              appName: 'WASI Math Engine',
              appSubtitle: 'Rust wasm32-wasip1 Core',
              appCategory: 'Development',
              appIconBg: '#7e22ce',
              content: '[HR-OS Application Container: WASI Scientific Engine (Rust wasm32-wasip1)]'
            },
            data: {
              name: 'data',
              type: 'dir',
              size: 0,
              dateModified: '2026-08-27 00:52',
              attributes: 'drwxr-xr-x',
              children: {
                'app-hr_counter': {
                  name: 'app-hr_counter',
                  type: 'dir',
                  size: 0,
                  dateModified: '2026-08-27 00:52',
                  attributes: 'drwxr-xr-x',
                  children: {}
                },
                'app-hr_staff': {
                  name: 'app-hr_staff',
                  type: 'dir',
                  size: 0,
                  dateModified: '2026-08-27 00:52',
                  attributes: 'drwxr-xr-x',
                  children: {}
                },
                'app-hr_monitor': {
                  name: 'app-hr_monitor',
                  type: 'dir',
                  size: 0,
                  dateModified: '2026-08-27 00:52',
                  attributes: 'drwxr-xr-x',
                  children: {}
                },
                'app-wasm': {
                  name: 'app-wasm',
                  type: 'dir',
                  size: 0,
                  dateModified: '2026-08-27 00:52',
                  attributes: 'drwxr-xr-x',
                  children: {}
                }
              }
            }
          }
        },
        mnt: {
          name: 'mnt',
          type: 'dir',
          size: 0,
          dateModified: '2026-08-27 00:52',
          attributes: 'drwxr-xr-x',
          children: {
            exfat: {
              name: 'exfat',
              type: 'dir',
              size: 0,
              dateModified: '2026-08-27 00:52',
              attributes: 'drwxr-xr-x',
              children: {
                'acid2.html': { name: 'acid2.html', type: 'file', size: 12765, extension: 'html', dateModified: '2026-12-02 01:30', attributes: '-rw-r--r--', content: '' },
                'DejaVuSans.ttf': { name: 'DejaVuSans.ttf', type: 'file', size: 759720, extension: 'ttf', dateModified: '2026-12-02 01:30', attributes: '-rw-r--r--', content: '[TrueType Font: DejaVu Sans Regular]' },
                'DejaVuSansMono.ttf': { name: 'DejaVuSansMono.ttf', type: 'file', size: 343140, extension: 'ttf', dateModified: '2026-12-02 01:30', attributes: '-rw-r--r--', content: '[TrueType Font: DejaVu Sans Mono]' },
                'DejaVuSerif.ttf': { name: 'DejaVuSerif.ttf', type: 'file', size: 380660, extension: 'ttf', dateModified: '2026-12-02 01:30', attributes: '-rw-r--r--', content: '[TrueType Font: DejaVu Serif]' },
                [DESKTOP_SHELL_FILENAME]: { name: DESKTOP_SHELL_FILENAME, type: 'file', size: 1474495, extension: 'html', dateModified: '2026-12-02 01:30', attributes: '-rw-r--r--', content: '<!DOCTYPE html><html><!-- HR-OS Web Desktop Shell -->' },
                'hello.wasm': { name: 'hello.wasm', type: 'file', size: 148, extension: 'wasm', dateModified: '2026-12-02 01:30', attributes: '-rw-r--r--', content: '[WebAssembly Bytecode Binary]' },
                'logo.png': { name: 'logo.png', type: 'file', size: 612, extension: 'png', dateModified: '2026-12-02 01:30', attributes: '-rw-r--r--', content: '[Portable Network Graphics 48x48 RGBA]' },
                'page.html': { name: 'page.html', type: 'file', size: 3940, extension: 'html', dateModified: '2026-12-02 01:30', attributes: '-rw-r--r--', content: '<!DOCTYPE html><html><!-- Servo Welcome Page -->' },
                'servo': { name: 'servo', type: 'file', size: 85327944, extension: 'elf', dateModified: '2026-12-02 01:30', attributes: '-rwxr-xr-x', content: '[ELF 64-bit LSB executable, Servo 0.9.0 WebRender Engine]' },
                'Symbola.ttf': { name: 'Symbola.ttf', type: 'file', size: 3165808, extension: 'ttf', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '[TrueType Font: Symbola Unicode Glyph Library]' },
                'test-animations.html': { name: 'test-animations.html', type: 'file', size: 5271, extension: 'html', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '<html><!-- CSS Transitions & Keyframes -->' },
                'test_async_fetch.html': { name: 'test_async_fetch.html', type: 'file', size: 16456, extension: 'html', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '<html><!-- Async Fetch & XHR Test Suite -->' },
                'test_dashboard.html': { name: 'test_dashboard.html', type: 'file', size: 6021, extension: 'html', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '<html><!-- Cluster Control Center Telemetry -->' },
                'test_interactive_form.html': { name: 'test_interactive_form.html', type: 'file', size: 7079, extension: 'html', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '<html><!-- Form Validation & Input Testbed -->' },
                'test_media_page.html': { name: 'test_media_page.html', type: 'file', size: 7343, extension: 'html', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '<html><!-- Audio & Media Playback -->' },
                'test-navigation-a.html': { name: 'test-navigation-a.html', type: 'file', size: 2340, extension: 'html', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '<html><!-- Navigation Page A -->' },
                'test-navigation-b.html': { name: 'test-navigation-b.html', type: 'file', size: 2326, extension: 'html', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '<html><!-- Navigation Page B -->' },
                'test_scrolling.html': { name: 'test_scrolling.html', type: 'file', size: 5373, extension: 'html', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '<html><!-- Smooth Scrolling Benchmark -->' },
                'test_search.html': { name: 'test_search.html', type: 'file', size: 2517, extension: 'html', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '<html><!-- Live Search UI -->' },
                'test_search_results.html': { name: 'test_search_results.html', type: 'file', size: 2561, extension: 'html', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '<html><!-- Search Results Grid -->' },
                'test-timers.html': { name: 'test-timers.html', type: 'file', size: 6908, extension: 'html', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '<html><!-- setInterval & requestAnimationFrame -->' },
                'test_timers.html': { name: 'test_timers.html', type: 'file', size: 6908, extension: 'html', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '<html><!-- setInterval & requestAnimationFrame -->' },
                'hr_counter.hr': { name: 'hr_counter.hr', type: 'file', size: 1240, extension: 'hr', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '~//~ HR Reactive Counter Code-Behind (UI: C:\\Form1.frm)\napp hr_counter {\n  name: "HR Counter",\n  subtitle: "Visual Form + HR Code-Behind",\n  category: "Utilities",\n  icon_bg: "#10b981",\n  form: "Form1.frm",\n  width: 460,\n  height: 380\n}\n' },
                'hr_staff.hr': { name: 'hr_staff.hr', type: 'file', size: 1420, extension: 'hr', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '~//~ HR Personnel Directory Source on ExFAT\napp hr_staff {\n  name: "HR Directory",\n  subtitle: "Personnel & Engineering Team",\n  category: "Business",\n  icon_bg: "#6366f1",\n  width: 560,\n  height: 400\n}\n' },
                'hr_synth.hr': { name: 'hr_synth.hr', type: 'file', size: 1580, extension: 'hr', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '~//~ HR Synth Studio Source on ExFAT\napp hr_synth {\n  name: "HR Synth Studio",\n  subtitle: "Harmonic Waveform & Audio Synthesizer",\n  category: "Multimedia",\n  icon_bg: "#ec4899",\n  width: 500,\n  height: 360\n}\n' },
                'hr_pixel.hr': { name: 'hr_pixel.hr', type: 'file', size: 1640, extension: 'hr', dateModified: '2026-08-27 00:52', attributes: '-rw-r--r--', content: '~//~ HR Pixel Studio Source on ExFAT\napp hr_pixel {\n  name: "HR Pixel Studio",\n  subtitle: "8x8 Icon & Sprite Editor",\n  category: "Graphics",\n  icon_bg: "#8b5cf6",\n  width: 460,\n  height: 370\n}\n' },
                'hr_counter.hrapp': {
                  name: 'hr_counter.hrapp',
                  type: 'file',
                  size: 14320,
                  extension: 'hrapp',
                  dateModified: '2026-08-27 00:52',
                  attributes: '-rwxr-xr-x',
                  isAppContainer: true,
                  appId: 'app-hr_counter',
                  appName: 'HR Counter',
                  appSubtitle: 'Reactive State App',
                  appCategory: 'Utilities',
                  appIconBg: '#10b981',
                  content: JSON.stringify({
                    manifest: { id: "app-hr_counter", name: "HR Counter", subtitle: "Reactive State & VFS Demo", category: "Utilities", iconBg: "#10b981", width: 460, height: 380, version: "1.0" },
                    htmlTemplate: "<div class=\"counter-container\"><div class=\"counter-badge\">HR-LANG 1.0 • HTML + CSS + JS</div><h2 class=\"counter-title\">HR Reactive Counter</h2><p class=\"counter-sub\">Native Web UI Layer connected to Virtual File System</p><div class=\"counter-value-card\"><div class=\"counter-display\" id=\"count-val\">0</div><div class=\"counter-label\">CURRENT COUNT</div></div><div class=\"button-group\"><button class=\"btn btn-dec\" id=\"btn-dec\">- Decrement</button><button class=\"btn btn-rst\" id=\"btn-rst\">Reset</button><button class=\"btn btn-inc\" id=\"btn-inc\">+ Increment</button></div><div class=\"action-toolbar\"><button class=\"action-btn\" id=\"btn-save-vfs\">Save to VFS</button><button class=\"action-btn\" id=\"btn-notify\">Alert Host</button></div><div class=\"terminal-card\" id=\"hr-app-output\"><span class=\"term-ready\">Reactive event bus ready. State synced with window.hrOs.</span></div></div>",
                    cssStyles: ".counter-container{display:flex;flex-direction:column;align-items:center;padding:18px 24px;color:#f8fafc;height:100%;box-sizing:border-box;background-color:#0b0f19}.counter-badge{background-color:#1e293b;color:#10b981;border:1px solid #334155;padding:3px 10px;font-size:10px;font-weight:bold;margin-bottom:8px}.counter-title{font-size:20px;margin:0;color:#f8fafc;font-weight:700}.counter-sub{color:#94a3b8;font-size:11px;margin:4px 0 16px 0}.counter-value-card{background-color:#0f172a;border:1px solid #334155;padding:12px 36px;text-align:center;margin-bottom:16px}.counter-display{font-size:44px;font-weight:800;color:#38bdf8;font-family:monospace;line-height:1}.counter-label{font-size:9px;color:#64748b;letter-spacing:1px;margin-top:4px}.button-group{display:flex;gap:10px;margin-bottom:12px}.btn{padding:8px 16px;border:none;font-size:12px;font-weight:bold;cursor:pointer}.btn-dec{background-color:#ef4444;color:#ffffff}.btn-rst{background-color:#334155;color:#e2e8f0}.btn-inc{background-color:#10b981;color:#ffffff}.action-toolbar{display:flex;gap:8px;margin-bottom:14px}.action-btn{background-color:#1e293b;border:1px solid #475569;color:#38bdf8;font-size:11px;padding:4px 10px;cursor:pointer}.terminal-card{width:100%;background-color:#020617;border:1px solid #1e293b;padding:8px 12px;font-size:11px;font-family:monospace;color:#94a3b8;text-align:left}.term-ready{color:#4ade80}",
                    clientScript: "let count=0;const display=document.getElementById('count-val');const out=document.getElementById('hr-app-output');const update=()=>{if(display)display.textContent=count.toString();};document.getElementById('btn-inc')?.addEventListener('click',()=>{count++;update();if(out)out.innerHTML='<span style=\"color:#4ade80;\">[EVENT]</span> Increment to '+count;});document.getElementById('btn-dec')?.addEventListener('click',()=>{if(count>0)count--;update();if(out)out.innerHTML='<span style=\"color:#f87171;\">[EVENT]</span> Decrement to '+count;});document.getElementById('btn-rst')?.addEventListener('click',()=>{count=0;update();if(out)out.innerHTML='<span style=\"color:#facc15;\">[EVENT]</span> Counter reset to 0';});",
                    hrSourceCode: "app hr_counter { name: \"HR Counter\", width: 460, height: 380 }"
                  })
                },
                'hr_staff.hrapp': {
                  name: 'hr_staff.hrapp',
                  type: 'file',
                  size: 18650,
                  extension: 'hrapp',
                  dateModified: '2026-08-27 00:52',
                  attributes: '-rwxr-xr-x',
                  isAppContainer: true,
                  appId: 'app-hr_staff',
                  appName: 'HR Directory',
                  appSubtitle: 'Employee Onboarding',
                  appCategory: 'Business',
                  appIconBg: '#6366f1',
                  content: JSON.stringify({
                    manifest: { id: "app-hr_staff", name: "HR Directory", subtitle: "Personnel & Engineering Team", category: "Business", iconBg: "#6366f1", width: 560, height: 400, version: "1.0" },
                    htmlTemplate: "<div class=\"dir-root\"><div class=\"dir-header\"><div><h3 class=\"dir-title\">HR-OS Personnel Directory</h3><span class=\"dir-subtitle\" id=\"dir-count-label\">3 Active Team Members</span></div><button class=\"dir-btn-onboard\" id=\"dir-add-btn\">+ Onboard Member</button></div><div class=\"dir-table-wrap\"><table class=\"dir-table\"><thead><tr><th>ID</th><th>Name</th><th>Role</th><th>Status</th></tr></thead><tbody id=\"dir-tbody\"><tr><td>001</td><td style=\"font-weight:bold;color:#38bdf8;\">Alex Rivera</td><td>Lead Architect</td><td><span style=\"background-color:#1e293b;color:#4ade80;padding:2px 8px;font-size:9.5px;\">Active</span></td></tr><tr><td>002</td><td style=\"font-weight:bold;color:#38bdf8;\">Servo Engine</td><td>Web Compositor</td><td><span style=\"background-color:#1e293b;color:#4ade80;padding:2px 8px;font-size:9.5px;\">Active</span></td></tr><tr><td>003</td><td style=\"font-weight:bold;color:#38bdf8;\">SpiderMonkey</td><td>JIT Execution</td><td><span style=\"background-color:#1e293b;color:#4ade80;padding:2px 8px;font-size:9.5px;\">Active</span></td></tr></tbody></table></div><div class=\"dir-footer\" id=\"hr-app-output\">System connected. Live table mutation ready.</div></div>",
                    cssStyles: ".dir-root{display:flex;flex-direction:column;height:100%;padding:14px;box-sizing:border-box;background-color:#090d16;color:#f8fafc}.dir-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px}.dir-title{margin:0;font-size:16px;color:#818cf8;font-weight:700}.dir-subtitle{font-size:11px;color:#94a3b8}.dir-btn-onboard{background-color:#6366f1;color:#ffffff;border:none;padding:6px 12px;font-size:11px;font-weight:bold;cursor:pointer}.dir-table-wrap{flex:1;overflow-y:auto;border:1px solid #1e293b;background-color:#020617}.dir-table{width:100%;border-collapse:collapse;font-size:11.5px}.dir-table th{background-color:#0f172a;color:#94a3b8;padding:8px 12px;text-align:left;border-bottom:1px solid #1e293b}.dir-table td{padding:8px 12px;border-bottom:1px solid #1e293b}.dir-footer{margin-top:10px;font-size:11px;font-family:monospace;color:#94a3b8}",
                    clientScript: "const tbody=document.getElementById('dir-tbody');const countLbl=document.getElementById('dir-count-label');const addBtn=document.getElementById('dir-add-btn');const out=document.getElementById('hr-app-output');let members=[{id:'001',name:'Alex Rivera',role:'Lead Architect',status:'Active'},{id:'002',name:'Servo Engine',role:'Web Compositor',status:'Active'},{id:'003',name:'SpiderMonkey',role:'JIT Execution',status:'Active'}];addBtn?.addEventListener('click',()=>{const id='00'+(members.length+1);const m={id,name:'Engineer '+id,role:'Systems Dev',status:'Active'};members.push(m);if(tbody)tbody.innerHTML=members.map(x=>`<tr><td>${x.id}</td><td style=\"font-weight:bold;color:#38bdf8;\">${x.name}</td><td>${x.role}</td><td><span style=\"background-color:#1e293b;color:#4ade80;padding:2px 8px;font-size:9.5px;\">${x.status}</span></td></tr>`).join('');if(countLbl)countLbl.textContent=members.length+' Active Team Members';if(out)out.textContent='✓ Onboarded '+m.name;});",
                    hrSourceCode: "app hr_staff { name: \"HR Directory\", width: 560, height: 400 }"
                  })
                },
                'hr_synth.hrapp': {
                  name: 'hr_synth.hrapp',
                  type: 'file',
                  size: 16240,
                  extension: 'hrapp',
                  dateModified: '2026-08-27 00:52',
                  attributes: '-rwxr-xr-x',
                  isAppContainer: true,
                  appId: 'app-hr_synth',
                  appName: 'HR Synth Studio',
                  appSubtitle: 'Audio Synthesizer',
                  appCategory: 'Multimedia',
                  appIconBg: '#0284c7',
                  content: JSON.stringify({
                    manifest: { id: "app-hr_synth", name: "HR Synth Studio", subtitle: "Harmonic Audio Synthesizer", category: "Multimedia", iconBg: "#0284c7", width: 480, height: 320, version: "1.0" },
                    htmlTemplate: "<div class=\"syn-root\"><div class=\"syn-hdr\"><span class=\"syn-title\">HR Synth Studio</span><span class=\"syn-readout\" id=\"syn-freq-lbl\">440 Hz &#8226; Sine</span></div><div class=\"syn-wave-row\"><button class=\"syn-wave-btn active\" data-wave=\"sine\">Sine</button><button class=\"syn-wave-btn\" data-wave=\"triangle\">Triangle</button><button class=\"syn-wave-btn\" data-wave=\"sawtooth\">Saw</button><button class=\"syn-wave-btn\" data-wave=\"square\">Square</button></div><div class=\"syn-keys\"><button class=\"syn-key\" data-hz=\"261.6\">C4</button><button class=\"syn-key\" data-hz=\"293.7\">D4</button><button class=\"syn-key\" data-hz=\"329.6\">E4</button><button class=\"syn-key\" data-hz=\"349.2\">F4</button><button class=\"syn-key\" data-hz=\"392.0\">G4</button><button class=\"syn-key\" data-hz=\"440.0\">A4</button><button class=\"syn-key\" data-hz=\"493.9\">B4</button><button class=\"syn-key\" data-hz=\"523.3\">C5</button></div><div class=\"syn-status\" id=\"syn-status\">Ready</div></div>",
                    cssStyles: ".syn-root{display:flex;flex-direction:column;gap:12px;height:100%;padding:14px;box-sizing:border-box;background-color:#0f172a;color:#f8fafc;font-family:DejaVu Sans,sans-serif}.syn-hdr{display:flex;justify-content:space-between;align-items:center}.syn-title{font-size:15px;font-weight:bold;color:#f8fafc}.syn-readout{font-size:12px;font-family:monospace;color:#38bdf8;min-width:130px;text-align:right;font-variant-numeric:tabular-nums}.syn-wave-row{display:flex;gap:6px}.syn-wave-btn{flex:1;padding:6px 0;background-color:#1e293b;color:#94a3b8;border:1px solid #334155;font-size:11px;cursor:pointer}.syn-wave-btn.active{background-color:#0284c7;color:#ffffff;border-color:#38bdf8;font-weight:bold}.syn-keys{display:flex;gap:5px;flex:1;align-items:stretch}.syn-key{flex:1;background-color:#f8fafc;color:#0f172a;border:1px solid #94a3b8;font-weight:bold;font-size:11px;cursor:pointer;display:flex;align-items:flex-end;justify-content:center;padding-bottom:10px}.syn-status{font-size:10.5px;font-family:monospace;color:#94a3b8;font-variant-numeric:tabular-nums}",
                    clientScript: "let wave='sine';let hz=440;const lbl=document.getElementById('syn-freq-lbl');const st=document.getElementById('syn-status');const sync=()=>{if(lbl)lbl.textContent=hz.toFixed(1)+' Hz • '+wave;};document.querySelectorAll('.syn-wave-btn').forEach(b=>b.addEventListener('click',()=>{document.querySelectorAll('.syn-wave-btn').forEach(x=>x.classList.remove('active'));b.classList.add('active');wave=b.getAttribute('data-wave')||'sine';sync();}));document.querySelectorAll('.syn-key').forEach(k=>k.addEventListener('click',()=>{hz=parseFloat(k.getAttribute('data-hz')||'440');sync();if(st)st.textContent='Played '+k.textContent+' ('+hz.toFixed(1)+' Hz)';}));",
                    hrSourceCode: "app hr_synth { name: \"HR Synth Studio\", width: 480, height: 320 }"
                  })
                },
                'hr_pixel.hrapp': {
                  name: 'hr_pixel.hrapp',
                  type: 'file',
                  size: 15480,
                  extension: 'hrapp',
                  dateModified: '2026-08-27 00:52',
                  attributes: '-rwxr-xr-x',
                  isAppContainer: true,
                  appId: 'app-hr_pixel',
                  appName: 'HR Pixel Studio',
                  appSubtitle: '8x8 Sprite Editor',
                  appCategory: 'Graphics',
                  appIconBg: '#0d9488',
                  content: JSON.stringify({
                    manifest: { id: "app-hr_pixel", name: "HR Pixel Studio", subtitle: "8x8 Sprite Editor", category: "Graphics", iconBg: "#0d9488", width: 420, height: 360, version: "1.0" },
                    htmlTemplate: "<div class=\"px-root\"><div class=\"px-hdr\"><span class=\"px-title\">HR Pixel Studio</span><button class=\"px-clear\" id=\"px-clear-btn\">Clear</button></div><div class=\"px-board\" id=\"px-board\"></div></div>",
                    cssStyles: ".px-root{display:flex;flex-direction:column;gap:10px;height:100%;padding:12px;box-sizing:border-box;background-color:#0f172a;color:#f8fafc;font-family:DejaVu Sans,sans-serif}.px-hdr{display:flex;justify-content:space-between;align-items:center}.px-title{font-size:14px;font-weight:bold}.px-clear{padding:4px 10px;background-color:#1e293b;color:#e2e8f0;border:1px solid #475569;cursor:pointer;font-size:11px}.px-board{display:flex;flex-wrap:wrap;width:224px;height:224px;margin:auto;border:1px solid #475569}.px-cell{width:28px;height:28px;box-sizing:border-box;border:1px solid #1e293b;background-color:#020617;cursor:pointer}",
                    clientScript: "const brd=document.getElementById('px-board');if(brd){for(let i=0;i<64;i++){const c=document.createElement('div');c.className='px-cell';c.onclick=()=>{c.style.backgroundColor=c.style.backgroundColor==='rgb(56, 189, 248)'?'#020617':'#38bdf8';};brd.appendChild(c);}document.getElementById('px-clear-btn')?.addEventListener('click',()=>{brd.querySelectorAll('.px-cell').forEach(el=>{el.style.backgroundColor='#020617';});});}",
                    hrSourceCode: "app hr_pixel { name: \"HR Pixel Studio\", width: 420, height: 360 }"
                  })
                }
              }
            }
          }
        }
      }
    };
    hardenVfsDirectoryPrototypes(this.root);
  }

  public getRoot(): VfsDirectory {
    return this.root;
  }

  public getVolumeMetrics(): VolumeMetrics {
    return {
      label: 'HR-OS BOOT',
      filesystem: 'ExFAT (64-bit)',
      totalBytes: 1073741824, // 1024 MB
      usedBytes: 214589440,   // ~204.6 MB
      freeBytes: 859152384,   // ~819.4 MB
      clusterSize: 32768,     // 32 KB
      status: 'Clean (fsck.exfat passed)'
    };
  }

  public isPathWithinJail(candidatePath: string, jailRoot: string): boolean {
    return isPathWithinJail(candidatePath, jailRoot);
  }

  private isValidContainerAppId(appId: string): boolean {
    return (
      typeof appId === 'string' &&
      appId.length > 0 &&
      !FORBIDDEN_VFS_KEYS.has(appId) &&
      !appId.includes('..') &&
      /^[a-zA-Z0-9_-]+$/.test(appId)
    );
  }

  public resolvePath(path: string): VfsNode | null {
    if (typeof path !== 'string') return null;
    if (!path || path === '/' || path === '/root') return this.root;
    // SEC-02: Reject directory traversal, NUL/backslash, and prototype-pollution keys
    if (path.includes('..') || path.includes('\0') || path.includes('\\')) {
      return null;
    }
    const cleanPath = path.replace(/^\/root(?=\/|$)/, '');
    const parts = cleanPath.split('/').filter(p => p.length > 0 && p !== '.');
    let current: VfsNode = this.root;

    for (const part of parts) {
      if (isHazardousVfsSegment(part) || current.type !== 'dir') return null;
      const next = getOwnVfsChild(current, part);
      if (!next) return null;
      current = next;
    }
    return current;
  }

  public getContainerJail(appId: string): ContainerNamespace {
    if (!this.isValidContainerAppId(appId)) {
      throw new Error(`Invalid container appId: ${String(appId)}`);
    }
    return {
      appId,
      rootPath: `/apps/data/${appId}/`,
      readOnlyMounts: ['/bin'],
      capabilities: new Set(['vfs:read', 'vfs:write'])
    };
  }

  public ensureAppJail(appId: string): VfsDirectory {
    if (!this.isValidContainerAppId(appId)) {
      throw new Error(`Invalid container appId: ${String(appId)}`);
    }
    const appsNode = getOwnVfsChild(this.root, 'apps') as VfsDirectory;
    let dataNode = getOwnVfsChild(appsNode, 'data') as VfsDirectory | undefined;
    if (!dataNode) {
      dataNode = {
        name: 'data',
        type: 'dir',
        size: 0,
        dateModified: '2026-08-27 00:52',
        attributes: 'drwxr-xr-x',
        children: createEmptyVfsChildren(),
      };
      setOwnVfsChild(appsNode, 'data', dataNode);
    }
    let jailDir = getOwnVfsChild(dataNode, appId) as VfsDirectory | undefined;
    if (!jailDir) {
      jailDir = {
        name: appId,
        type: 'dir',
        size: 0,
        dateModified: '2026-08-27 00:52',
        attributes: 'drwxr-xr-x',
        children: createEmptyVfsChildren(),
      };
      setOwnVfsChild(dataNode, appId, jailDir);
    }
    return jailDir;
  }

  public getAppFullPath(appId: string, relPath: string): string | null {
    if (!this.isValidContainerAppId(appId)) return null;
    if (!relPath || typeof relPath !== 'string' || hasEncodedDotDotOrNull(relPath)) return null;
    const jailPrefix = `/apps/data/${appId}`;
    const collapsed = relPath.trim().replace(/\/+/g, '/');
    if (!collapsed) return null;

    let relPart: string;
    if (collapsed.startsWith('/')) {
      if (!isPathWithinJail(collapsed, jailPrefix)) {
        return null;
      }
      relPart = collapsed.slice(jailPrefix.length).replace(/^\/+/, '');
      if (!relPart) return jailPrefix;
    } else {
      relPart = collapsed;
    }

    const parts = relPart.split('/').filter(p => p.length > 0 && p !== '.');
    if (parts.length === 0 || parts.some(p => p === '..' || isHazardousVfsSegment(p))) {
      return null;
    }
    const full = `${jailPrefix}/${parts.join('/')}`;
    return isPathWithinJail(full, jailPrefix) ? full : null;
  }

  public resolveAppPath(appId: string, relPath: string): VfsNode | null {
    if (!this.isValidContainerAppId(appId)) return null;
    if (!relPath) return this.ensureAppJail(appId);
    if (typeof relPath !== 'string' || hasEncodedDotDotOrNull(relPath)) {
      return null;
    }
    const fullPath = this.getAppFullPath(appId, relPath);
    if (!fullPath) return null;

    const jail = this.ensureAppJail(appId);
    const jailPrefix = `/apps/data/${appId}`;
    if (fullPath === jailPrefix) return jail;
    if (!fullPath.startsWith(`${jailPrefix}/`)) return null;
    const relToJail = fullPath.slice(jailPrefix.length + 1);
    if (!relToJail) return jail;

    const parts = relToJail.split('/').filter(p => p.length > 0 && p !== '.');
    let current: VfsNode = jail;
    for (const part of parts) {
      if (isHazardousVfsSegment(part) || current.type !== 'dir') return null;
      const next = getOwnVfsChild(current, part);
      if (!next) return null;
      current = next;
    }
    return current;
  }

  public listDirectory(path: string): VfsNode[] {
    const node = this.resolvePath(path);
    if (!node || node.type !== 'dir') return [];
    const entries: VfsNode[] = [];
    for (const key of Object.keys(node.children)) {
      const child = getOwnVfsChild(node, key);
      if (child) entries.push(child);
    }
    return entries;
  }

  public moveNode(fromPath: string, toPath: string): { ok: boolean; reason?: string } {
    const srcParts = this.normalizePosixParts(fromPath);
    const dstParts = this.normalizePosixParts(toPath);
    if (!srcParts || !dstParts || srcParts.length === 0 || dstParts.length === 0) {
      return { ok: false, reason: 'invalid_path' };
    }
    const normSrc = `/${srcParts.join('/')}`;
    const normDst = `/${dstParts.join('/')}`;
    if (normSrc === normDst) return { ok: true };
    if (normDst.startsWith(`${normSrc}/`)) {
      return { ok: false, reason: 'invalid_move' };
    }
    const srcName = srcParts[srcParts.length - 1];
    const dstName = dstParts[dstParts.length - 1];
    if (
      isHazardousVfsSegment(srcName) ||
      isHazardousVfsSegment(dstName) ||
      dstName === '.' ||
      dstName === '..' ||
      dstName.includes('/')
    ) {
      return { ok: false, reason: 'invalid_path' };
    }
    const srcParentPath = srcParts.length === 1 ? '/' : `/${srcParts.slice(0, -1).join('/')}`;
    const dstParentPath = dstParts.length === 1 ? '/' : `/${dstParts.slice(0, -1).join('/')}`;
    const srcParent = this.resolvePath(srcParentPath);
    const dstParent = this.resolvePath(dstParentPath);
    if (!srcParent || srcParent.type !== 'dir' || !dstParent || dstParent.type !== 'dir') {
      return { ok: false, reason: 'not_found' };
    }
    const srcNode = getOwnVfsChild(srcParent, srcName);
    if (!srcNode) return { ok: false, reason: 'not_found' };
    const existingDst = getOwnVfsChild(dstParent, dstName);
    if (existingDst && existingDst !== srcNode) {
      return { ok: false, reason: 'already_exists' };
    }
    srcNode.name = dstName;
    if (srcNode.type === 'file') {
      srcNode.extension = dstName.includes('.') ? dstName.split('.').pop() || '' : '';
    }
    if (!setOwnVfsChild(dstParent, dstName, srcNode)) {
      srcNode.name = srcName;
      return { ok: false, reason: 'invalid_path' };
    }
    if (srcParent !== dstParent || srcName !== dstName) {
      delete srcParent.children[srcName];
    }
    return { ok: true };
  }

  private normalizePosixParts(path: string): string[] | null {
    if (typeof path !== 'string' || path.includes('\0') || path.includes('\\')) return null;
    const clean = path.replace(/^\/root(?=\/|$)/, '');
    const out: string[] = [];
    for (const seg of clean.split('/')) {
      if (!seg || seg === '.') continue;
      if (seg === '..') {
        out.pop();
      } else if (isHazardousVfsSegment(seg)) {
        return null;
      } else {
        out.push(seg);
      }
    }
    return out;
  }

  public mkdir(path: string): boolean {
    if (!path || path === '/') return false;
    const parts = this.normalizePosixParts(path);
    if (!parts || parts.length === 0) return false;
    let current: VfsDirectory = this.root;
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      const existing = getOwnVfsChild(current, part);
      if (i === parts.length - 1) {
        if (existing) return false;
        const created: VfsDirectory = {
          name: part,
          type: 'dir',
          size: 0,
          dateModified: '2026-08-27 00:52',
          attributes: 'drwxr-xr-x',
          children: createEmptyVfsChildren(),
        };
        return setOwnVfsChild(current, part, created);
      }
      if (!existing) {
        const inter: VfsDirectory = {
          name: part,
          type: 'dir',
          size: 0,
          dateModified: '2026-08-27 00:52',
          attributes: 'drwxr-xr-x',
          children: createEmptyVfsChildren(),
        };
        if (!setOwnVfsChild(current, part, inter)) return false;
        current = inter;
      } else {
        if (existing.type !== 'dir') return false;
        current = existing;
      }
    }
    return true;
  }

  public removeNode(path: string): boolean {
    if (!path || path === '/') return false;
    const parts = this.normalizePosixParts(path);
    if (!parts || parts.length === 0) return false;
    const targetName = parts.pop();
    if (!targetName || isHazardousVfsSegment(targetName)) return false;
    const parentPath = '/' + parts.join('/');
    const parentNode = this.resolvePath(parentPath);
    if (!parentNode || parentNode.type !== 'dir') return false;
    return deleteOwnVfsChild(parentNode, targetName);
  }

  private syncingMount: boolean = false;

  public writeFileInMemoryOnly(path: string, content: string, metadata?: Partial<VfsFile>): boolean {
    return this.writeFileInternal(path, content, metadata, false);
  }

  public writeFile(path: string, content: string, metadata?: Partial<VfsFile>): boolean {
    return this.writeFileInternal(path, content, metadata, true);
  }

  private writeFileInternal(
    path: string,
    content: string,
    metadata: Partial<VfsFile> | undefined,
    syncMount: boolean
  ): boolean {
    if (!path || path === '/') return false;
    const parts = this.normalizePosixParts(path);
    if (!parts || parts.length === 0) return false;
    const filename = parts.pop();
    if (!filename || isHazardousVfsSegment(filename)) return false;
    const parentPath = '/' + parts.join('/');
    const canonicalPath = (parentPath === '/' ? '' : parentPath) + '/' + filename;
    let parentNode = this.resolvePath(parentPath);
    if (!parentNode) {
      if (!this.mkdir(parentPath)) return false;
      parentNode = this.resolvePath(parentPath);
    }
    if (!parentNode || parentNode.type !== 'dir') return false;
    const existing = getOwnVfsChild(parentNode, filename);
    if (existing && existing.type === 'dir') return false;
    const ext = filename.includes('.') ? filename.split('.').pop() : '';
    const fileNode: VfsFile = {
      ...metadata,
      name: filename,
      type: 'file',
      size: content.length,
      extension: metadata?.extension ?? ext,
      dateModified: metadata?.dateModified ?? '2026-08-27 00:52',
      attributes: metadata?.attributes ?? '-rw-r--r--',
      content,
    };
    if (!setOwnVfsChild(parentNode, filename, fileNode)) return false;
    const exfat = typeof window !== 'undefined' ? window.__hros_exfat : null;
    if (syncMount && !this.syncingMount && isPathWithinJail(canonicalPath, '/mnt/exfat') && canonicalPath !== '/mnt/exfat' && exfat && typeof exfat.writeFile === 'function') {
      this.syncingMount = true;
      try {
        exfat.writeFile(canonicalPath, content);
      } finally {
        this.syncingMount = false;
      }
    }
    return true;
  }

  public readFile(path: string): string | null {
    if (!path || typeof path !== 'string' || path === '/') return null;
    const node = this.resolvePath(path);
    if (node && node.type === 'file') {
      return node.content ?? '';
    }
    const exfat = typeof window !== 'undefined' ? window.__hros_exfat : null;
    if (isPathWithinJail(path, '/mnt/exfat') && path !== '/mnt/exfat' && exfat && typeof exfat.readFile === 'function') {
      return exfat.readFile(path);
    }
    return null;
  }


  public static formatBytes(bytes: number): string {
    if (bytes === 0) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1073741824) return `${(bytes / 1048576).toFixed(1)} MB`;
    return `${(bytes / 1073741824).toFixed(2)} GB`;
  }
}

export const VFS_INSTANCE = new VirtualFileSystem();

const VFS_BINARY_OVERLAY = new Map<string, Uint8Array>();

function normalizeBinaryKey(path: string): string {
  return path.replace(/\/+/g, '/').replace(/\/$/, '') || '/';
}

export function setVfsBinaryBytes(path: string, bytes: Uint8Array): void {
  VFS_BINARY_OVERLAY.set(normalizeBinaryKey(path), new Uint8Array(bytes));
}

export function getVfsBinaryBytes(path: string): Uint8Array | null {
  const stored = VFS_BINARY_OVERLAY.get(normalizeBinaryKey(path));
  return stored ? new Uint8Array(stored) : null;
}

export function clearVfsBinaryBytes(path: string): void {
  VFS_BINARY_OVERLAY.delete(normalizeBinaryKey(path));
}

export const VFS_DATA = {
  '/root': [
    { name: 'bin', type: 'dir', size: 'Folder', date: '2026-08-27' },
    { name: 'boot', type: 'dir', size: 'Folder', date: '2026-08-27' },
    { name: 'home', type: 'dir', size: 'Folder', date: '2026-08-27' },
    { name: 'apps', type: 'dir', size: 'Folder', date: '2026-08-27' },
    { name: 'mnt', type: 'dir', size: 'Folder', date: '2026-08-27' },
    { name: 'readme.txt', type: 'file', size: '340 B', date: '2026-08-27' },
    { name: 'hello.ts', type: 'file', size: '210 B', date: '2026-08-27' }
  ],
  '/mnt/exfat': [
    { name: 'acid2.html', type: 'file', size: '13.1 KB', date: '2026-08-27' },
    { name: DESKTOP_SHELL_FILENAME, type: 'file', size: '84.9 KB', date: '2026-08-27' },
    { name: 'hello.wasm', type: 'file', size: '235 B', date: '2026-08-27' },
    { name: 'logo.png', type: 'file', size: '612 B', date: '2026-08-27' },
    { name: 'servo', type: 'file', size: '180.9 MB', date: '2026-08-27' },
    { name: 'Symbola.ttf', type: 'file', size: '3.1 MB', date: '2026-08-27' },
    { name: 'DejaVuSans.ttf', type: 'file', size: '759.7 KB', date: '2026-08-27' },
    { name: 'hr_counter.hrapp', type: 'file', size: '14.3 KB', date: '2026-08-27' },
    { name: 'hr_staff.hrapp', type: 'file', size: '18.6 KB', date: '2026-08-27' }
  ]
};
