/**
 * Built-in HR-OS Sample Applications (.hr / .hrapp)
 * UI layouts live in separate `.frm` form files (`Form1.frm`), editable in the Visual Form Designer.
 */
export const EXTRA_SAMPLE_HR_APPS: Record<string, string> = {
  counter: [
    '~//~ ══════════════════════════════════════════════════',
    '~//~  HR-OS Application Code-Behind: Reactive Counter',
    '~//~  UI Form File: C:\\Form1.frm (edit in Form Designer)',
    '~//~ ══════════════════════════════════════════════════',
    '',
    'app hr_counter {',
    '  name: "HR Counter",',
    '  subtitle: "Visual Form + HR Code-Behind",',
    '  category: "Utilities",',
    '  icon_bg: "#10b981",',
    '  form: "Form1.frm",',
    '  width: 420,',
    '  height: 310',
    '}',
    '',
    'jk state_count ~> 0 >_<',
    '',
    'cook CommandInc_Click |$_$ sender| ~> d-_-b {uwu}',
    '  jk next_val ~> state_count +_+ 1 >_<',
    '  state_count ~> next_val >_<',
    '  ui_set_text {{count-val}} / state_count // >_<',
    '  cooked state_count >_<',
    '{owo}',
    '',
    'cook CommandDec_Click |$_$ sender| ~> d-_-b {uwu}',
    '  jk next_val ~> state_count -_- 1 >_<',
    '  state_count ~> next_val >_<',
    '  ui_set_text {{count-val}} / state_count // >_<',
    '  cooked state_count >_<',
    '{owo}',
    '',
    'cook CommandReset_Click |$_$ sender| ~> d-_-b {uwu}',
    '  state_count ~> 0 >_<',
    '  ui_set_text {{count-val}} / 0 // >_<',
    '  cooked 0 >_<',
    '{owo}',
    '',
    'cook CommandSaveVfs_Click |$_$ sender| ~> d-_-b {uwu}',
    '  vfs_sync {{/mnt/usb/hr_counter.hrapp}} / state_count // >_<',
    '  ui_notify {{Saved counter state to ExFAT/USB}} // >_<',
    '  cooked state_count >_<',
    '{owo}',
    '',
    'cook CommandNotify_Click |$_$ sender| ~> d-_-b {uwu}',
    '  ui_notify {{Hello from Form1.frm + HR Code-Behind!}} // >_<',
    '  cooked state_count >_<',
    '{owo}',
    '',
    'cook rizz_counter_dispatch |$_$ action| ~> d-_-b {uwu}',
    '  cooked 0 >_<',
    '{owo}',
  ].join('\n'),
  directory: `~//~ ══════════════════════════════════════════════════════════════
~//~  HR-OS Staff Onboarding & Directory Application
~//~  HTML5 Table + CSS3 Card Layout + TypeScript Filtering Engine
~//~ ══════════════════════════════════════════════════════════════

app hr_staff {
  name: "HR Directory",
  subtitle: "Personnel & Engineering Team",
  category: "Business",
  icon_bg: "#6366f1",
  width: 560,
  height: 400,

  ui: \`
    <div class="dir-root">
      <div class="dir-header">
        <div>
          <h3 class="dir-title">HR-OS Personnel Directory</h3>
          <span class="dir-subtitle" id="dir-count-label">3 Active Team Members</span>
        </div>
        <button class="dir-btn-onboard" id="dir-add-btn">+ Onboard Member</button>
      </div>
      <div class="dir-filter-bar">
        <input type="text" class="dir-search" id="dir-search-input" placeholder="Filter by name or role..." />
      </div>
      <div class="dir-table-wrap">
        <table class="dir-table">
          <thead><tr><th>ID</th><th>Name</th><th>Role</th><th>Status</th></tr></thead>
          <tbody id="dir-tbody">
            <tr><td>001</td><td class="name-cell">Alex Rivera</td><td>Lead Architect</td><td><span class="badge badge-active">Active</span></td></tr>
            <tr><td>002</td><td class="name-cell">Servo Engine</td><td>Web Compositor</td><td><span class="badge badge-active">Active</span></td></tr>
            <tr><td>003</td><td class="name-cell">SpiderMonkey</td><td>JIT Execution</td><td><span class="badge badge-active">Active</span></td></tr>
          </tbody>
        </table>
      </div>
      <div class="dir-footer" id="hr-app-output">System connected. Search and live table mutation ready.</div>
    </div>
  \`,

  style: \`
    .dir-root { display: flex; flex-direction: column; height: 100%; padding: 14px; box-sizing: border-box; background: #090d16; color: #f8fafc; }
    .dir-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
    .dir-title { margin: 0; font-size: 16px; color: #818cf8; font-weight: 700; }
    .dir-subtitle { font-size: 11px; color: #94a3b8; }
    .dir-btn-onboard { background: #6366f1; color: #fff; border: none; padding: 6px 12px; border-radius: 0; font-size: 11px; font-weight: bold; cursor: pointer; }
    .dir-filter-bar { margin-bottom: 10px; }
    .dir-search { width: 100%; background: #020617; border: 1px solid #1e293b; padding: 6px 10px; color: #f8fafc; font-size: 11.5px; outline: none; }
    .dir-table-wrap { flex: 1; overflow-y: auto; border: 1px solid #1e293b; background: #020617; }
    .dir-table { width: 100%; border-collapse: collapse; font-size: 11.5px; }
    .dir-table th { background: #0f172a; color: #94a3b8; padding: 8px 12px; text-align: left; border-bottom: 1px solid #1e293b; }
    .dir-table td { padding: 8px 12px; border-bottom: 1px solid #1e293b; }
    .name-cell { font-weight: bold; color: #38bdf8; }
    .badge { display: inline-block; padding: 2px 8px; font-size: 9.5px; font-weight: bold; }
    .badge-active { background: #888888; color: #4ade80; border: 1px solid #888888; }
    .dir-footer { margin-top: 10px; font-size: 11px; font-family: monospace; color: #94a3b8; }
  \`,

  script: \`
    const searchInput = document.getElementById('dir-search-input');
    const tbody = document.getElementById('dir-tbody');
    const countLabel = document.getElementById('dir-count-label');
    const addBtn = document.getElementById('dir-add-btn');
    const out = document.getElementById('hr-app-output');
    let members = [
      { id: '001', name: 'Alex Rivera', role: 'Lead Architect', status: 'Active' },
      { id: '002', name: 'Servo Engine', role: 'Web Compositor', status: 'Active' },
      { id: '003', name: 'SpiderMonkey', role: 'JIT Execution', status: 'Active' }
    ];
    const render = (items) => {
      if (!tbody) return;
      tbody.innerHTML = items.map(m => '<tr><td>' + m.id + '</td><td class="name-cell">' + m.name + '</td><td>' + m.role + '</td><td><span class="badge badge-active">' + m.status + '</span></td></tr>').join('');
      if (countLabel) countLabel.textContent = items.length + ' Active Team Members';
    };
    searchInput?.addEventListener('input', () => {
      const q = searchInput.value.toLowerCase().trim();
      const filtered = members.filter(m => m.name.toLowerCase().includes(q) || m.role.toLowerCase().includes(q));
      render(filtered);
      if (out) out.textContent = 'Filtered to ' + filtered.length + ' members';
    });
    addBtn?.addEventListener('click', () => {
      const nextId = '00' + (members.length + 1);
      const newMember = { id: nextId, name: 'Engineer ' + nextId, role: 'Full-Stack Developer', status: 'Active' };
      members.push(newMember);
      render(members);
      if (out) out.textContent = '✓ Onboarded ' + newMember.name + ' successfully';
    });
  \`
}
`,

  dashboard: `~//~ ══════════════════════════════════════════════════════════════
~//~  HR-OS Live System Gauges & Telemetry Dashboard
~//~  HTML5 Gauges + Modern CSS3 Flex + TypeScript Telemetry Loop
~//~ ══════════════════════════════════════════════════════════════

app hr_dashboard {
  name: "System Gauges",
  subtitle: "Real-time Telemetry Dashboard",
  category: "System",
  icon_bg: "#0284c7",
  width: 520,
  height: 380,

  ui: \`
    <div class="dash-root">
      <div class="dash-header">
        <h3 class="dash-title">⚡ Real-Time System Telemetry</h3>
        <span class="dash-status-pill">● LIVE KERNEL METRICS</span>
      </div>

      <div class="gauge-grid">
        <div class="gauge-card">
          <div class="gauge-title">CPU Utilization</div>
          <div class="gauge-meter-wrap">
            <div class="gauge-meter-bar cpu-bar" id="cpu-bar" style="width: 24%;"></div>
          </div>
          <div class="gauge-num" id="cpu-num">24%</div>
          <div class="gauge-sub">x86_64 SMP (4 Cores)</div>
        </div>

        <div class="gauge-card">
          <div class="gauge-title">Physical RAM</div>
          <div class="gauge-meter-wrap">
            <div class="gauge-meter-bar mem-bar" id="mem-bar" style="width: 38%;"></div>
          </div>
          <div class="gauge-num" id="mem-num">388 MB / 1024 MB</div>
          <div class="gauge-sub">Page Buddy Allocator</div>
        </div>

        <div class="gauge-card">
          <div class="gauge-title">Compositor Rate</div>
          <div class="gauge-meter-wrap">
            <div class="gauge-meter-bar fps-bar" id="fps-bar" style="width: 100%;"></div>
          </div>
          <div class="gauge-num" id="fps-num">60.0 FPS</div>
          <div class="gauge-sub">WebRender + SWGL</div>
        </div>

        <div class="gauge-card">
          <div class="gauge-title">Buffer Cache Hits</div>
          <div class="gauge-meter-wrap">
            <div class="gauge-meter-bar vfs-bar" id="vfs-bar" style="width: 97%;"></div>
          </div>
          <div class="gauge-num" id="vfs-num">97.4%</div>
          <div class="gauge-sub">ExFAT Driver v1.0</div>
        </div>
      </div>

      <div class="dash-footer" id="hr-app-output">
        Telemetry stream polling via window.hrOs.system.
      </div>
    </div>
  \`,

  style: \`
    .dash-root {
      display: flex;
      flex-direction: column;
      height: 100%;
      padding: 16px;
      box-sizing: border-box;
      background: #0b0f19;
      color: #f8fafc;
    }
    .dash-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 14px;
    }
    .dash-title { margin: 0; font-size: 16px; color: #38bdf8; font-weight: 700; }
    .dash-status-pill {
      background: #0f172a;
      color: #e0f2fe;
      border: 1px solid #1e293b;
      padding: 2px 8px;
      border-radius: 0;
      font-size: 9.5px;
      font-weight: bold;
    }
    .gauge-grid { display: flex; flex-wrap: wrap; gap: 10px; flex: 1; }
    .gauge-card {
      width: calc(50% - 6px);
      box-sizing: border-box;
      background: #020617;
      border: 1px solid #1e293b;
      border-radius: 0;
      padding: 10px 12px;
      display: flex;
      flex-direction: column;
      justify-content: center;
    }
    .gauge-title { font-size: 11px; color: #94a3b8; font-weight: 600; margin-bottom: 6px; }
    .gauge-meter-wrap { height: 6px; background: #1e293b; border-radius: 0; overflow: hidden; margin-bottom: 8px; }
    .gauge-meter-bar { height: 100%; }
    .cpu-bar { background: #38bdf8; }
    .mem-bar { background: #a855f7; }
    .fps-bar { background: #10b981; }
    .vfs-bar { background: #f59e0b; }
    .gauge-num { font-size: 15px; font-weight: bold; color: #f8fafc; font-family: monospace; }
    .gauge-sub { font-size: 9.5px; color: #64748b; margin-top: 2px; }
    .dash-footer { margin-top: 12px; font-size: 10.5px; font-family: monospace; color: #94a3b8; }
  \`,

  script: \`
    const cpuBar = document.getElementById('cpu-bar');
    const cpuNum = document.getElementById('cpu-num');
    const out = document.getElementById('hr-app-output');
    let tick = 0;
    setInterval(() => {
      tick++;
      const cpu = Math.floor(18 + Math.sin(tick * 0.4) * 12);
      if (cpuBar && cpuNum) {
        cpuBar.style.width = cpu + '%';
        cpuNum.textContent = cpu + '%';
      }
      if (window.hrOs && window.hrOs.system && tick % 2 === 0) {
        window.hrOs.system.getStats().then(stats => {
          if (out) out.textContent = 'Telemetry synced: ' + stats.os + ' • ' + stats.memory;
        }).catch((err) => { console.debug('[HR Monitor] Stats sync deferred:', err); });
      }
    }, 1500);
  \`
}
`,

  notes: `~//~ ══════════════════════════════════════════════════════════════
~//~  HR-OS Notes & VFS Scratchpad Application
~//~  HTML5 Textarea + CSS3 Slate Theme + TypeScript VFS Integration
~//~ ══════════════════════════════════════════════════════════════

app hr_notes {
  name: "HR Notes",
  subtitle: "VFS Document Scratchpad",
  category: "Utilities",
  icon_bg: "#d97706",
  width: 480,
  height: 360,

  ui: \`
    <div class="notes-root">
      <div class="notes-toolbar">
        <span class="notes-title">notes.md</span>
        <button class="notes-btn" id="notes-save-btn">Save</button>
        <button class="notes-btn" id="notes-reload-btn">Reload</button>
      </div>
      <textarea class="notes-area" id="notes-content" placeholder="Type notes here..."></textarea>
      <div class="notes-footer" id="hr-app-output">Reading notes from VFS...</div>
    </div>
  \`,

  style: \`
    .notes-root { display: flex; flex-direction: column; height: 100%; background: #0f172a; color: #f8fafc; }
    .notes-toolbar { background: #1e293b; padding: 6px 10px; display: flex; align-items: center; gap: 8px; border-bottom: 1px solid #334155; }
    .notes-title { font-size: 11.5px; font-weight: bold; color: #f59e0b; flex: 1; }
    .notes-btn { background: #334155; border: 1px solid #475569; color: #f8fafc; padding: 3px 8px; border-radius: 0; font-size: 11px; cursor: pointer; }
    .notes-btn:hover { background: #475569; }
    .notes-area { flex: 1; background: #020617; color: #e2e8f0; border: none; padding: 12px; font-family: monospace; font-size: 11.5px; line-height: 1.5; resize: none; outline: none; }
    .notes-footer { padding: 6px 10px; font-size: 10.5px; font-family: monospace; color: #94a3b8; background: #090d16; border-top: 1px solid #1e293b; }
  \`,

  script: \`
    const area = document.getElementById('notes-content');
    const saveBtn = document.getElementById('notes-save-btn');
    const reloadBtn = document.getElementById('notes-reload-btn');
    const out = document.getElementById('hr-app-output');
    const NOTE_PATH = 'notes.md';
    const loadNote = () => {
      if (window.hrOs && window.hrOs.vfs) {
        window.hrOs.vfs.readFile(NOTE_PATH).then(text => {
          if (area) area.value = text || '# HR Notes\\n\\nStart typing here...';
          if (out) out.textContent = '✓ Loaded from ' + NOTE_PATH;
        }).catch(() => {
          if (out) out.textContent = 'Notice: New file will be created on save';
        });
      }
    };
    saveBtn?.addEventListener('click', () => {
      if (window.hrOs && window.hrOs.vfs && area) {
        window.hrOs.vfs.writeFile(NOTE_PATH, area.value).then(() => {
          if (out) out.textContent = '✓ Saved successfully to ' + NOTE_PATH;
          if (window.hrOs.ui) window.hrOs.ui.notify('Saved ' + NOTE_PATH, 'success');
        }).catch(err => {
          if (out) out.textContent = '✗ Error saving: ' + err.message;
        });
      }
    });
    reloadBtn?.addEventListener('click', loadNote);
    loadNote();
  \`
}
`,

  synth: `~//~ ══════════════════════════════════════════════════════════════
~//~  HR-OS Web Audio & Waveform Studio (.hrapp)
~//~  Interactive Chime Synthesizer + Harmonic Bar Visualizer
~//~ ══════════════════════════════════════════════════════════════

app hr_synth {
  name: "HR Synth Studio",
  subtitle: "Harmonic Waveform & Audio Synthesizer",
  category: "Multimedia",
  icon_bg: "#ec4899",
  width: 500,
  height: 360,

  ui: \`
    <div class="synth-root">
      <div class="synth-header">
        <div>
          <div class="synth-title">HR-OS Harmonic Synthesizer</div>
          <div class="synth-sub">Ring 3 Audio &amp; Waveform Generator</div>
        </div>
        <span class="synth-badge" id="synth-freq-readout">440 Hz (A4)</span>
      </div>

      <div class="synth-bars" id="synth-bars">
        <div class="s-bar" style="height:35%;background-color:#38bdf8;"></div>
        <div class="s-bar" style="height:65%;background-color:#818cf8;"></div>
        <div class="s-bar" style="height:90%;background-color:#c084fc;"></div>
        <div class="s-bar" style="height:75%;background-color:#e879f9;"></div>
        <div class="s-bar" style="height:55%;background-color:#f472b6;"></div>
        <div class="s-bar" style="height:80%;background-color:#fb7185;"></div>
        <div class="s-bar" style="height:45%;background-color:#38bdf8;"></div>
        <div class="s-bar" style="height:60%;background-color:#4ade80;"></div>
      </div>

      <div class="synth-keys">
        <button class="note-btn" data-note="C4" data-hz="261.6">C4 (262Hz)</button>
        <button class="note-btn" data-note="E4" data-hz="329.6">E4 (330Hz)</button>
        <button class="note-btn" data-note="G4" data-hz="392.0">G4 (392Hz)</button>
        <button class="note-btn" data-note="A4" data-hz="440.0">A4 (440Hz)</button>
        <button class="note-btn" data-note="C5" data-hz="523.3">C5 (523Hz)</button>
      </div>

      <div class="synth-footer" id="hr-app-output">
        Click any harmonic note key to trigger waveform synthesis.
      </div>
    </div>
  \`,

  style: \`
    .synth-root {
      display: flex;
      flex-direction: column;
      height: 100%;
      padding: 14px;
      background-color: #0b0f19;
      color: #f8fafc;
      box-sizing: border-box;
    }
    .synth-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 12px;
    }
    .synth-title { font-size: 15px; font-weight: bold; color: #f472b6; }
    .synth-sub { font-size: 10.5px; color: #94a3b8; }
    .synth-badge {
      background-color: #1e293b;
      color: #38bdf8;
      border: 1px solid #334155;
      padding: 3px 8px;
      font-family: monospace;
      font-size: 11px;
      font-weight: bold;
    }
    .synth-bars {
      display: flex;
      align-items: flex-end;
      justify-content: space-between;
      gap: 6px;
      height: 110px;
      background-color: #020617;
      border: 1px solid #1e293b;
      padding: 10px 14px;
      margin-bottom: 12px;
      box-sizing: border-box;
    }
    .s-bar {
      flex: 1;
      border: 1px solid #ffffff;
    }
    .synth-keys {
      display: flex;
      gap: 6px;
      margin-bottom: 12px;
    }
    .note-btn {
      flex: 1;
      background-color: #1e293b;
      color: #f8fafc;
      border: 1px solid #475569;
      padding: 8px 4px;
      font-size: 11px;
      font-weight: bold;
      cursor: pointer;
    }
    .note-btn:hover { background-color: #ec4899; border-color: #f472b6; }
    .synth-footer {
      background-color: #020617;
      border: 1px solid #1e293b;
      padding: 6px 10px;
      font-family: monospace;
      font-size: 10.5px;
      color: #4ade80;
    }
  \`,

  script: \`
    const readout = document.getElementById('synth-freq-readout');
    const out = document.getElementById('hr-app-output');
    const bars = document.querySelectorAll('.s-bar');

    document.querySelectorAll('.note-btn').forEach((btn, idx) => {
      btn.addEventListener('click', () => {
        const note = btn.getAttribute('data-note') || 'A4';
        const hz = btn.getAttribute('data-hz') || '440.0';
        if (readout) readout.textContent = hz + ' Hz (' + note + ')';
        bars.forEach((b, bIdx) => {
          const h = 25 + ((idx * 19 + bIdx * 23) % 70);
          b.style.height = h + '%';
        });
        if (out) out.textContent = '[SYNTH] Triggered harmonic oscillator: ' + note + ' @ ' + hz + ' Hz';
      });
    });
  \`
}

cook synth_oscillator |d-_-b freq_hz| ~> d-_-b {uwu}
  cooked freq_hz >_<
{owo}
`,

  pixel: `~//~ ══════════════════════════════════════════════════════════════
~//~  HR-OS Pixel Art & Sprite Designer (.hrapp)
~//~  8x8 Sprite Matrix + ExFAT VFS Export
~//~ ══════════════════════════════════════════════════════════════

app hr_pixel {
  name: "HR Pixel Studio",
  subtitle: "8x8 Icon & Sprite Editor",
  category: "Graphics",
  icon_bg: "#8b5cf6",
  width: 460,
  height: 370,

  ui: \`
    <div class="px-root">
      <div class="px-top">
        <span class="px-title">HR Pixel Art Studio (8x8 Sprite)</span>
        <button class="px-btn" id="px-save-btn">Export to VFS</button>
      </div>
      <div class="px-palette" id="px-palette">
        <span class="px-swatch" data-color="#38bdf8" style="background-color:#38bdf8;"></span>
        <span class="px-swatch" data-color="#4ade80" style="background-color:#4ade80;"></span>
        <span class="px-swatch" data-color="#facc15" style="background-color:#facc15;"></span>
        <span class="px-swatch" data-color="#f43f5e" style="background-color:#f43f5e;"></span>
        <span class="px-swatch" data-color="#a855f7" style="background-color:#a855f7;"></span>
        <span class="px-swatch" data-color="#ffffff" style="background-color:#ffffff;"></span>
        <span class="px-swatch" data-color="#0f172a" style="background-color:#0f172a;"></span>
      </div>
      <div class="px-board" id="px-board"></div>
      <div class="px-status" id="hr-app-output">Select a swatch and click cells to paint sprite.</div>
    </div>
  \`,

  style: \`
    .px-root {
      display: flex;
      flex-direction: column;
      height: 100%;
      padding: 12px;
      background-color: #0b0f19;
      color: #f8fafc;
      box-sizing: border-box;
    }
    .px-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 8px;
    }
    .px-title { font-size: 14px; font-weight: bold; color: #c084fc; }
    .px-btn {
      background-color: #7c3aed;
      color: #ffffff;
      border: 1px solid #6d28d9;
      padding: 4px 10px;
      font-size: 11px;
      font-weight: bold;
      cursor: pointer;
    }
    .px-palette {
      display: flex;
      gap: 6px;
      margin-bottom: 10px;
    }
    .px-swatch {
      width: 22px;
      height: 18px;
      border: 2px solid #cbd5e1;
      cursor: pointer;
      display: inline-block;
    }
    .px-board {
      display: flex;
      flex-wrap: wrap;
      width: 192px;
      height: 192px;
      border: 1px solid #475569;
      margin: 0 auto 10px auto;
      background-color: #0f172a;
    }
    .px-cell {
      width: 24px;
      height: 24px;
      border: 1px solid #1e293b;
      box-sizing: border-box;
      cursor: pointer;
    }
    .px-status {
      font-family: monospace;
      font-size: 10.5px;
      color: #38bdf8;
      background-color: #020617;
      border: 1px solid #1e293b;
      padding: 5px 8px;
    }
  \`,

  script: \`
    let activeColor = '#38bdf8';
    const board = document.getElementById('px-board');
    const out = document.getElementById('hr-app-output');
    const cells = [];

    document.querySelectorAll('.px-swatch').forEach(sw => {
      sw.addEventListener('click', () => {
        activeColor = sw.getAttribute('data-color') || '#38bdf8';
        if (out) out.textContent = 'Selected brush color: ' + activeColor;
      });
    });

    if (board) {
      const smiley = [
        0,0,1,1,1,1,0,0,
        0,1,0,0,0,0,1,0,
        1,0,1,0,0,1,0,1,
        1,0,0,0,0,0,0,1,
        1,0,1,0,0,1,0,1,
        1,0,0,1,1,0,0,1,
        0,1,0,0,0,0,1,0,
        0,0,1,1,1,1,0,0
      ];
      for (let i = 0; i < 64; i++) {
        const c = document.createElement('div');
        c.className = 'px-cell';
        const initCol = smiley[i] ? '#38bdf8' : '#0f172a';
        c.style.backgroundColor = initCol;
        c.addEventListener('click', () => {
          c.style.backgroundColor = activeColor;
          cells[i] = activeColor;
        });
        cells.push(initCol);
        board.appendChild(c);
      }
    }

    document.getElementById('px-save-btn')?.addEventListener('click', async () => {
      if (window.hrOs && window.hrOs.vfs) {
        try {
          await window.hrOs.vfs.writeFile('sprite_8x8.json', JSON.stringify({ grid: cells }));
          if (out) out.textContent = '✓ Saved 8x8 sprite matrix to VFS sprite_8x8.json';
        } catch (err) {
          console.warn('[HR Pixel Studio] VFS write failed:', err);
          if (out) out.textContent = '✗ Error saving sprite: ' + (err && err.message ? err.message : String(err));
        }
      }
    });
  \`
}
`
};
