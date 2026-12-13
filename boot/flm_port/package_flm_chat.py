#!/usr/bin/env python3
"""Package the optional dual-target 2000s-style HR-Chat `.hrapp` container.

On native HR-OS, `backend.kind = "native-elf"` routes all RPC calls directly through the
origin-gated `/api/kernel/app/flm-chat/*` gateway to the compiled native Rust + HR-Lang backend
(`flm_user.elf` / `libhros_flm.a`) with zero WASM execution. In standard web browsers, the
same `.hrapp` falls back cleanly to its compiled HR-Lang `hr-wasm` code-behind.
"""

from __future__ import annotations

import json
import pathlib
import sys

sys.dont_write_bytecode = True

PORT_DIR = pathlib.Path(__file__).resolve().parent
DEFAULT_OUTPUT = PORT_DIR / "flm-chat.hrapp"
DEFAULT_HR_SOURCE = PORT_DIR / "flm_chat.hr"
DEFAULT_HR_BACKEND = PORT_DIR / "flm_chat_backend.hr"

APP_ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24">
  <rect x="2" y="3" width="20" height="14" rx="5" fill="#2563eb"/>
  <path d="M7 17 L6 21 L11 17 Z" fill="#2563eb"/>
  <circle cx="8.5" cy="10" r="1.5" fill="#ffffff"/>
  <circle cx="12" cy="10" r="1.5" fill="#dbeafe"/>
  <circle cx="15.5" cy="10" r="1.5" fill="#93c5fd"/>
  <circle cx="19" cy="5" r="3" fill="#22c55e" stroke="#ffffff" stroke-width="1"/>
</svg>"""

HR_BACKEND_CODE = """~//~ HR-Chat canonical HR-Lang backend helpers (shared across native hr-lang & browser hr-wasm)
cook hr_chat_ping |d-_-b a, d-_-b b| ~> d-_-b {uwu}
    cooked a +_+ b +_+ 1 >_<
{owo}

cook hr_chat_bump_turn |d-_-b current, d-_-b delta| ~> d-_-b {uwu}
    cooked current +_+ delta >_<
{owo}
"""

HR_SOURCE_CODE = (
    """~//~ HR-Chat optional local model messenger backend (HR-Lang + native Rust hros-flm)
~//~ On native HR-OS, routes execute directly against /api/kernel/app/flm-chat (native-elf, no WASM).
~//~ In browser preview mode, HR-Lang compiles these session counters to hr-wasm.

app flm-chat {
  name: "HR-Chat"
  subtitle: "Local Model Messenger"
  category: "Internet"
  version: "0.1.0"
  width: 640
  height: 460
  permissions: ["api", "wasm", "fs"]
  backend: {
    kind: "native-elf"
    nativeBinary: "/mnt/exfat/flm_user.elf"
    nativeApiPrefix: "/api/kernel/app/flm-chat"
    wasmFallback: "hr-wasm"
    routes: {
      "GET /session/ping": "hr_chat_ping"
      "POST /session/bump": "hr_chat_bump_turn"
    }
  }
}

"""
    + HR_BACKEND_CODE
)

HTML_TEMPLATE = """<div class="chat-shell">
  <header class="chat-header">
    <div class="chat-brand">
      <span class="status-dot" id="flm-dot"></span>
      <div>
        <div class="chat-title">HR-Chat</div>
        <div class="chat-sub" id="flm-backend-label">Checking local runtime...</div>
      </div>
    </div>
    <nav class="chat-tabs" aria-label="Views">
      <button type="button" class="tab-btn" id="reset-btn">New Chat</button>
      <button type="button" class="tab-btn active" id="tab-chat">Chat</button>
      <button type="button" class="tab-btn" id="tab-models">Models</button>
    </nav>
  </header>

  <div class="chat-body" id="view-chat">
    <aside class="buddy-pane">
      <div class="pane-heading">Local Models</div>
      <div class="buddy-list" id="buddy-list"></div>
      <div class="pane-meta">
        <div class="meta-row"><span>Turns</span><span class="mono-num" id="turn-count">0</span></div>
        <div class="meta-row"><span>KV Cache</span><span class="mono-num" id="kv-readout">0 tok</span></div>
        <div class="meta-row"><span>VRAM</span><span class="mono-num" id="vram-readout">—</span></div>
      </div>
    </aside>

    <section class="thread-pane">
      <div class="thread-log" id="thread-log"></div>
      <form class="composer" id="chat-form">
        <input type="text" id="chat-input" placeholder="Send a message..." autocomplete="off" />
        <button type="submit" id="send-btn">Send</button>
        <button type="button" class="stop-btn hidden" id="stop-btn">Stop</button>
      </form>
    </section>
  </div>

  <div class="models-body hidden" id="view-models">
    <form class="hub-search-bar" id="hub-search-form">
      <input type="text" id="hub-query" placeholder="Search or enter repo id (owner/name)..." autocomplete="off" />
      <button type="submit" id="hub-search-btn">Search</button>
      <button type="button" id="hub-pull-btn">Download</button>
    </form>
    <div class="hub-status" id="hub-status"></div>
    <table class="hub-table">
      <thead>
        <tr>
          <th>Model</th>
          <th>Format / Type</th>
          <th>Size / Downloads</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody id="hub-rows"></tbody>
    </table>
  </div>
</div>"""

CSS_STYLES = """* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  height: 100%;
  font-family: 'DejaVu Sans', sans-serif;
  font-size: 12px;
  color: #1e293b;
  background: #f5f2e9;
}
.chat-shell {
  display: flex;
  flex-direction: column;
  height: 100%;
  background: #f5f2e9;
}
.chat-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 14px;
  background: linear-gradient(180deg, #dbeafe 0%, #c7d9f7 100%);
  color: #172554;
}
.chat-brand {
  display: flex;
  align-items: center;
  gap: 10px;
}
.status-dot {
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: #94a3b8;
  flex-shrink: 0;
}
.status-dot.online { background: #16a34a; }
.status-dot.wasm { background: #d97706; }
.chat-title {
  font-size: 13px;
  font-weight: 700;
  line-height: 1.2;
}
.chat-sub {
  font-size: 10.5px;
  color: #334155;
}
.chat-tabs {
  display: flex;
  gap: 6px;
}
.tab-btn {
  border: none;
  background: transparent;
  color: #475569;
  padding: 5px 11px;
  border-radius: 6px;
  font-size: 11.5px;
  cursor: pointer;
}
.tab-btn.active {
  background: #2563eb;
  color: #ffffff;
  font-weight: 600;
}
.chat-body {
  display: flex;
  flex: 1;
  min-height: 0;
}
.buddy-pane {
  width: 176px;
  display: flex;
  flex-direction: column;
  padding: 10px;
  background: #ece8dc;
  flex-shrink: 0;
}
.pane-heading {
  font-size: 10.5px;
  font-weight: 700;
  color: #475569;
  margin-bottom: 8px;
}
.buddy-list {
  flex: 1;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.buddy-item {
  border: none;
  background: transparent;
  text-align: left;
  padding: 6px 8px;
  border-radius: 6px;
  cursor: pointer;
  color: #334155;
  font-size: 11.5px;
  display: flex;
  align-items: center;
  gap: 6px;
}
.buddy-item.selected {
  background: #dbeafe;
  color: #1d4ed8;
  font-weight: 600;
}
.buddy-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #22c55e;
  flex-shrink: 0;
}
.pane-meta {
  padding-top: 8px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 10.5px;
  color: #475569;
}
.meta-row {
  display: flex;
  justify-content: space-between;
}
.mono-num {
  font-variant-numeric: tabular-nums;
  min-width: 52px;
  text-align: right;
  font-weight: 600;
}
.thread-pane {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-width: 0;
  background: #fbf9f4;
}
.thread-log {
  flex: 1;
  overflow-y: auto;
  padding: 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.msg {
  max-width: 82%;
  padding: 8px 12px;
  border-radius: 10px;
  line-height: 1.4;
  white-space: pre-wrap;
  word-break: break-word;
}
.msg.user {
  align-self: flex-end;
  background: #dbeafe;
  color: #172554;
}
.msg.assistant {
  align-self: flex-start;
  background: #eeeae0;
  color: #1e293b;
}
.msg.notice {
  align-self: center;
  background: transparent;
  color: #64748b;
  font-size: 11px;
}
.composer {
  display: flex;
  gap: 8px;
  padding: 10px 12px;
  background: #f0ece2;
}
.composer input, .hub-search-bar input {
  flex: 1;
  border: none;
  border-radius: 8px;
  padding: 8px 10px;
  background: #ffffff;
  color: #0f172a;
  font-size: 12px;
  outline: none;
}
.composer button, .hub-search-bar button, .row-btn {
  border: none;
  border-radius: 8px;
  padding: 7px 14px;
  background: #2563eb;
  color: #ffffff;
  font-weight: 600;
  font-size: 11.5px;
  cursor: pointer;
}
.hub-search-bar button#hub-pull-btn {
  background: #15803d;
}
.composer button.stop-btn {
  background: #b91c1c;
}
.models-body {
  flex: 1;
  display: flex;
  flex-direction: column;
  padding: 12px 14px;
  gap: 10px;
  overflow-y: auto;
  background: #fbf9f4;
}
.hub-search-bar {
  display: flex;
  gap: 8px;
}
.hub-status {
  font-size: 11px;
  color: #475569;
  min-height: 16px;
}
.hub-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 11.5px;
}
.hub-table th {
  text-align: left;
  padding: 6px 8px;
  color: #475569;
  font-weight: 600;
  background: #ece8dc;
}
.hub-table td {
  padding: 7px 8px;
  background: #ffffff;
  font-variant-numeric: tabular-nums;
}
.hidden { display: none; }
"""

CLIENT_SCRIPT = """(function () {
  var sdk = window.hrOs;
  var dot = document.getElementById('flm-dot');
  var backendLabel = document.getElementById('flm-backend-label');
  var vramReadout = document.getElementById('vram-readout');
  var kvReadout = document.getElementById('kv-readout');
  var turnCountEl = document.getElementById('turn-count');
  var buddyList = document.getElementById('buddy-list');
  var threadLog = document.getElementById('thread-log');
  var chatForm = document.getElementById('chat-form');
  var chatInput = document.getElementById('chat-input');
  var sendBtn = document.getElementById('send-btn');
  var stopBtn = document.getElementById('stop-btn');
  var resetBtn = document.getElementById('reset-btn');
  var tabChat = document.getElementById('tab-chat');
  var tabModels = document.getElementById('tab-models');
  var viewChat = document.getElementById('view-chat');
  var viewModels = document.getElementById('view-models');
  var hubForm = document.getElementById('hub-search-form');
  var hubQuery = document.getElementById('hub-query');
  var hubPullBtn = document.getElementById('hub-pull-btn');
  var hubStatus = document.getElementById('hub-status');
  var hubRows = document.getElementById('hub-rows');

  var state = {
    nativeReady: false,
    flmGetEnabled: false,
    models: [],
    selectedPath: '/mnt/exfat',
    turns: 0,
    stopRequested: false,
  };

  function addMessage(role, text) {
    var div = document.createElement('div');
    div.className = 'msg ' + role;
    div.textContent = text;
    threadLog.appendChild(div);
    threadLog.scrollTop = threadLog.scrollHeight;
    return div;
  }

  function formatBytes(n) {
    if (!n || n <= 0) return '—';
    if (n < 1024 * 1024) return (n / 1024).toFixed(0) + ' KB';
    return (n / (1024 * 1024)).toFixed(1) + ' MB';
  }

  function renderBuddies() {
    buddyList.innerHTML = '';
    if (state.models.length === 0) {
      var empty = document.createElement('div');
      empty.className = 'msg notice';
      empty.textContent = state.nativeReady ? 'No local models yet' : 'Browser WASM mode';
      buddyList.appendChild(empty);
      return;
    }
    state.models.forEach(function (m) {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'buddy-item' + (m.path === state.selectedPath ? ' selected' : '');
      var d = document.createElement('span');
      d.className = 'buddy-dot';
      var lbl = document.createElement('span');
      lbl.textContent = m.id;
      btn.appendChild(d);
      btn.appendChild(lbl);
      btn.onclick = function () {
        state.selectedPath = m.path;
        renderBuddies();
        addMessage('notice', 'Switched active model to ' + m.id);
      };
      buddyList.appendChild(btn);
    });
  }

  function renderLocalModelRows() {
    hubRows.innerHTML = '';
    state.models.forEach(function (m) {
      var tr = document.createElement('tr');
      var tdName = document.createElement('td');
      tdName.textContent = m.id;
      var tdFmt = document.createElement('td');
      tdFmt.textContent = m.weight_format || 'local';
      var tdSize = document.createElement('td');
      tdSize.textContent = formatBytes(m.total_bytes);
      var tdAct = document.createElement('td');
      var useBtn = document.createElement('button');
      useBtn.type = 'button';
      useBtn.className = 'row-btn';
      useBtn.textContent = 'Use';
      useBtn.onclick = function () {
        state.selectedPath = m.path;
        renderBuddies();
        switchTab('chat');
      };
      tdAct.appendChild(useBtn);
      tr.appendChild(tdName);
      tr.appendChild(tdFmt);
      tr.appendChild(tdSize);
      tr.appendChild(tdAct);
      hubRows.appendChild(tr);
    });
  }

  function switchTab(which) {
    var isChat = which === 'chat';
    tabChat.className = isChat ? 'tab-btn active' : 'tab-btn';
    tabModels.className = isChat ? 'tab-btn' : 'tab-btn active';
    viewChat.className = isChat ? 'chat-body' : 'chat-body hidden';
    viewModels.className = isChat ? 'models-body hidden' : 'models-body';
  }

  tabChat.onclick = function () { switchTab('chat'); };
  tabModels.onclick = function () { switchTab('models'); };

  async function refreshStatusAndModels() {
    if (!sdk || !sdk.api) {
      backendLabel.textContent = 'SDK unavailable';
      return;
    }
    var st = await sdk.api.get('/api/kernel/app/flm-chat/status');
    if (st && st.ok && st.data && st.data.available) {
      state.nativeReady = true;
      state.flmGetEnabled = Boolean(st.data.flm_get_enabled);
      state.turns = Number(st.data.turns || 0);
      turnCountEl.textContent = String(state.turns);
      kvReadout.textContent = String(st.data.kv_tokens || 0) + ' tok';
      dot.className = 'status-dot online';
      backendLabel.textContent = st.data.device_name + ' (' + st.data.backend + ')';
      vramReadout.textContent = st.data.vram_mib > 0 ? st.data.vram_mib + ' MB' : 'CPU';
      var mods = await sdk.api.get('/api/kernel/app/flm-chat/models');
      if (mods && mods.ok && mods.data && Array.isArray(mods.data.models)) {
        state.models = mods.data.models;
        if (state.models.length > 0) {
          state.selectedPath = state.models[0].path;
        }
      }
      hubStatus.textContent = state.flmGetEnabled
        ? 'flm-get ready — search or enter a repository id to download.'
        : 'Showing local models (build hros-flm with --features flm-get to download from Hub).';
      renderBuddies();
      renderLocalModelRows();
      return;
    }
    state.nativeReady = false;
    dot.className = 'status-dot wasm';
    var pingRes = await sdk.api.get('/session/ping', { args: [40, 2] });
    var pingTag = pingRes && pingRes.ok && pingRes.data ? ' #' + pingRes.data.returnValue : '';
    backendLabel.textContent = 'Browser WASM preview' + pingTag;
    vramReadout.textContent = 'WASM';
    hubStatus.textContent = 'Native flm-get runs on bare-metal HR-OS when enabled.';
    renderBuddies();
    addMessage('notice', 'Running in browser WASM mode. Boot HR-OS with optional flm_port for local GPU/CPU inference.');
  }

  stopBtn.onclick = async function () {
    state.stopRequested = true;
    if (state.nativeReady) {
      await sdk.api.post('/api/kernel/app/flm-chat/cancel', {});
    }
  };

  resetBtn.onclick = async function () {
    state.stopRequested = true;
    threadLog.innerHTML = '';
    state.turns = 0;
    turnCountEl.textContent = '0';
    kvReadout.textContent = '0 tok';
    if (state.nativeReady) {
      await sdk.api.post('/api/kernel/app/flm-chat/reset', {});
    }
    addMessage('notice', 'Started a new conversation.');
  };

  chatForm.onsubmit = async function (ev) {
    ev.preventDefault();
    var text = chatInput.value.trim();
    if (!text) return;
    chatInput.value = '';
    addMessage('user', text);
    sendBtn.disabled = true;
    state.stopRequested = false;
    stopBtn.className = 'stop-btn';
    try {
      if (state.nativeReady) {
        var bubble = addMessage('assistant', '');
        var res = await sdk.api.post('/api/kernel/app/flm-chat/stream/start', {
          model_dir: state.selectedPath,
          prompt: text,
          max_tokens: 128,
          step_tokens: 4,
        });
        while (res && res.ok && res.data && res.data.ok) {
          bubble.textContent = res.data.text || bubble.textContent;
          threadLog.scrollTop = threadLog.scrollHeight;
          if (typeof res.data.kv_cached_tokens === 'number') {
            kvReadout.textContent = String(res.data.kv_cached_tokens) + ' tok';
          }
          if (res.data.done || state.stopRequested) {
            if (typeof res.data.turn === 'number') {
              state.turns = res.data.turn;
              turnCountEl.textContent = String(state.turns);
            }
            break;
          }
          res = await sdk.api.post('/api/kernel/app/flm-chat/stream/step', { step_tokens: 4 });
        }
        if (!res || !res.ok || !res.data || !res.data.ok) {
          bubble.remove();
          addMessage('notice', 'Error: ' + ((res && res.data && res.data.error) || (res && res.error) || 'generation failed'));
        } else {
          var stAfter = await sdk.api.get('/api/kernel/app/flm-chat/status');
          if (stAfter && stAfter.ok && stAfter.data) {
            kvReadout.textContent = String(stAfter.data.kv_tokens || 0) + ' tok';
          }
        }
      } else {
        var bump = await sdk.api.post('/session/bump', { args: [state.turns, 1] });
        var count = bump && bump.ok && bump.data ? bump.data.returnValue : state.turns + 1;
        state.turns = count;
        turnCountEl.textContent = String(count);
        addMessage('assistant', '[WASM backend turn ' + count + '] Native model runtime is optional and not active here.');
      }
    } finally {
      stopBtn.className = 'stop-btn hidden';
      sendBtn.disabled = false;
      chatInput.focus();
    }
  };

  hubForm.onsubmit = async function (ev) {
    ev.preventDefault();
    var q = hubQuery.value.trim();
    if (!q || !state.nativeReady) return;
    hubStatus.textContent = 'Searching Hub for "' + q + '"...';
    var res = await sdk.api.post('/api/kernel/app/flm-chat/search', { query: q, limit: 12 });
    if (!res || !res.ok || !res.data || !res.data.ok) {
      hubStatus.textContent = (res && res.data && res.data.error) || (res && res.error) || 'Search failed';
      return;
    }
    hubRows.innerHTML = '';
    res.data.items.forEach(function (item) {
      var tr = document.createElement('tr');
      var tdId = document.createElement('td');
      tdId.textContent = item.id;
      var tdType = document.createElement('td');
      tdType.textContent = item.model_type || '—';
      var tdDl = document.createElement('td');
      tdDl.textContent = String(item.downloads || 0) + ' dl';
      var tdAct = document.createElement('td');
      var pullBtn = document.createElement('button');
      pullBtn.type = 'button';
      pullBtn.className = 'row-btn';
      pullBtn.textContent = 'Pull';
      pullBtn.onclick = function () { pullModel(item.id); };
      tdAct.appendChild(pullBtn);
      tr.appendChild(tdId);
      tr.appendChild(tdType);
      tr.appendChild(tdDl);
      tr.appendChild(tdAct);
      hubRows.appendChild(tr);
    });
    hubStatus.textContent = 'Found ' + res.data.items.length + ' result(s).';
  };

  async function pullModel(spec) {
    if (!spec || !state.nativeReady) return;
    hubStatus.textContent = 'Downloading ' + spec + ' via flm-get...';
    var res = await sdk.api.post('/api/kernel/app/flm-chat/pull', {
      spec: spec,
      dest_dir: '/mnt/exfat/models',
    });
    if (res && res.ok && res.data && res.data.ok) {
      hubStatus.textContent = 'Downloaded to ' + res.data.local_path;
      await refreshStatusAndModels();
    } else {
      hubStatus.textContent = (res && res.data && res.data.error) || (res && res.error) || 'Download failed';
    }
  }

  hubPullBtn.onclick = function () {
    var spec = hubQuery.value.trim();
    if (spec) pullModel(spec);
  };

  refreshStatusAndModels();
})();
"""


def build_package() -> dict[str, object]:
    """Construct the dual-target `flm-chat.hrapp` dictionary."""
    return {
        "manifest": {
            "id": "app-flm-chat",
            "name": "HR-Chat",
            "subtitle": "Local Model Messenger",
            "category": "Internet",
            "iconSvg": APP_ICON_SVG,
            "iconBg": "#2563eb",
            "width": 640,
            "height": 460,
            "version": "0.1.0",
            "permissions": ["api", "wasm", "fs"],
            "backend": {
                "kind": "native-elf",
                "nativeBinary": "/mnt/exfat/flm_user.elf",
                "nativeApiPrefix": "/api/kernel/app/flm-chat",
                "wasmFallback": "hr-wasm",
                "routes": {
                    "GET /session/ping": "hr_chat_ping",
                    "POST /session/bump": "hr_chat_bump_turn",
                },
            },
        },
        "htmlTemplate": HTML_TEMPLATE,
        "cssStyles": CSS_STYLES,
        "clientScript": CLIENT_SCRIPT,
        "hrSourceCode": HR_SOURCE_CODE,
    }


def main(argv: list[str]) -> int:
    out_path = pathlib.Path(argv[0]) if argv else DEFAULT_OUTPUT
    DEFAULT_HR_BACKEND.write_text(HR_BACKEND_CODE, encoding="utf-8")
    DEFAULT_HR_SOURCE.write_text(HR_SOURCE_CODE, encoding="utf-8")
    pkg = build_package()
    out_path.write_text(json.dumps(pkg, indent=2) + "\n", encoding="utf-8")
    print(f"[FLM-CHAT] Packaged {out_path} ({out_path.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
