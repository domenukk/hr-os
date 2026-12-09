"""
Browser UI Driver & Coordinate Mapping Module
==============================================
Provides high-level automation for window chrome, tab management, omnibox,
bookmarks, and in-DOM viewport event dispatching.
"""
import sys
sys.dont_write_bytecode = True

import time
from typing import Dict, Optional, Tuple, Union
from .qemu import QemuMonitorClient

# Standard HMP Keycode translation map
KEY_MAP: Dict[str, str] = {
    ":": "shift-semicolon",
    "/": "slash",
    ".": "dot",
    "-": "minus",
    "_": "shift-minus",
    "?": "shift-slash",
    "=": "equal",
    "+": "shift-equal",
    "&": "shift-7",
    "%": "shift-5",
    "#": "shift-3",
    "@": "shift-2",
    "!": "shift-1",
    "~": "shift-grave_accent",
    " ": "spc",
    "\n": "ret",
    "\t": "tab",
    "\b": "backspace",
    "0": "0", "1": "1", "2": "2", "3": "3", "4": "4",
    "5": "5", "6": "6", "7": "7", "8": "8", "9": "9",
}

class UIElementCoordinates:
    """Standard HR-OS browser chrome bounding boxes and click target points."""
    # Multi-Tab Strip (y in [2..24])
    TAB_0 = (59, 13)       # [#1] Web App (x: 4..114)
    TAB_1 = (173, 13)      # [#2] Login (x: 118..228)
    TAB_2 = (287, 13)      # [#3] Storage (x: 232..342)
    TAB_3 = (401, 13)      # [#4] Wiki (x: 346..456)
    NEW_TAB = (472, 13)    # [+] Button (x: 460..484)

    # Navigation Toolbar (y in [25..50])
    BTN_BACK = (26, 38)    # [< Back] (x: 4..49)
    BTN_FWD = (72, 38)     # [> Fwd] (x: 52..92)
    BTN_REFRESH = (123, 38)# [Refresh] (x: 95..151)
    BTN_HOME = (175, 38)   # [Home] (x: 154..196)
    ADDRESS_BAR = (450, 38)# Omnibox (x: 200..794)

    # Bookmarks Bar (y in [52..72])
    BM_WIKI = (106, 62)        # [Wiki] (x: 80..132)
    BM_PORTAL = (166, 62)      # [Portal] (x: 136..196)
    BM_INTERACTIVE = (242, 62) # [Interactive] (x: 200..285)
    BM_STORAGE = (324, 62)     # [Storage] (x: 289..359)

    # Content Viewport
    VIEWPORT_ORIGIN = (4, 74)
    VIEWPORT_WIDTH = 792
    VIEWPORT_HEIGHT = 504


class BrowserDriver:
    """High-level automation controller for the HR-OS Browser UI."""

    def __init__(self, monitor: QemuMonitorClient):
        self.mon = monitor
        self.cur_x = 400
        self.cur_y = 300
        self.calibrated = False

    # ── Mouse Interaction Primitives ──────────────────────────────────────────

    def _move_relative_chunked(
        self,
        dx: int,
        dy: int,
        max_chunk: int = 60,
        pace: float = 0.05,
    ) -> None:
        """Step relative mouse deltas in <= 60px chunks so QEMU's PS/2 FIFO/0xC0 never overflows."""
        rem_x = dx
        rem_y = dy
        while rem_x != 0 or rem_y != 0:
            step_x = max(-max_chunk, min(max_chunk, rem_x))
            step_y = max(-max_chunk, min(max_chunk, rem_y))
            self.mon.mouse_move(step_x, step_y, pace=pace)
            rem_x -= step_x
            rem_y -= step_y

    def calibrate_origin(self) -> None:
        """Calibrate guest PS/2 mouse from boot (400, 300) cleanly to (0, 0) without overflow."""
        self._move_relative_chunked(-420, -320, max_chunk=50, pace=0.06)
        time.sleep(0.5)
        self.cur_x = 0
        self.cur_y = 0
        self.calibrated = True

    def mouse_move(self, x: int, y: int) -> None:
        """Move mouse to clamped [0..799, 0..599] coordinates via exact relative delta."""
        if not self.calibrated:
            self.calibrate_origin()
        tx = max(0, min(799, int(x)))
        ty = max(0, min(599, int(y)))
        dx = tx - self.cur_x
        dy = ty - self.cur_y
        if dx != 0 or dy != 0:
            self._move_relative_chunked(dx, dy, max_chunk=60, pace=0.05)
            time.sleep(0.25)
        self.cur_x = tx
        self.cur_y = ty

    def mouse_click(self, x: int, y: int, button: str = "left", hold: float = 0.12) -> None:
        """Move mouse and perform a clean click down & release (QEMU HMP: 1=L, 2=R, 4=M)."""
        btn_mask = 1 if button == "left" else (2 if button == "right" else 4)
        self.mouse_move(x, y)
        time.sleep(0.1)
        self.mon.mouse_button(0, pace=0.03)
        self.mon.mouse_button(btn_mask, pace=0.08)
        if hold > 0:
            time.sleep(hold)
        self.mon.mouse_button(0, pace=0.08)
        time.sleep(0.12)

    def mouse_drag(self, x1: int, y1: int, x2: int, y2: int, steps: int = 5) -> None:
        """Drag mouse from (x1, y1) to (x2, y2) with left button held in <= 60px PS/2 chunks."""
        _ = steps
        self.mouse_move(x1, y1)
        time.sleep(0.3)
        self.mon.mouse_button(0, pace=0.03)
        self.mon.mouse_button(1, pace=0.1)
        time.sleep(1.5)
        tx2 = max(0, min(799, int(x2)))
        ty2 = max(0, min(599, int(y2)))
        rem_dx = tx2 - self.cur_x
        rem_dy = ty2 - self.cur_y
        if abs(rem_dx) >= 8 or abs(rem_dy) >= 8:
            s1x = max(-8, min(8, rem_dx))
            s1y = max(-8, min(8, rem_dy))
            self._move_relative_chunked(s1x, s1y, max_chunk=60, pace=0.05)
            self.cur_x += s1x
            self.cur_y += s1y
            time.sleep(0.25)
        self.mouse_move(tx2, ty2)
        time.sleep(1.0)
        self.mon.mouse_button(0, pace=0.1)
        time.sleep(0.5)

    def mouse_hover(self, x: int, y: int, duration: float = 1.0) -> None:
        """Hover mouse over an element to trigger CSS :hover states."""
        self.mouse_move(x, y)
        time.sleep(duration)

    # ── Keyboard Interaction Primitives ───────────────────────────────────────

    def send_key(self, key_code: str, pace: float = 0.05) -> None:
        """Send raw keycode."""
        self.mon.sendkey(key_code, pace=pace)

    def type_text(self, text: str, pace: float = 0.04) -> None:
        """Types string by translating characters to HMP keycodes."""
        for ch in text:
            if ch in KEY_MAP:
                self.mon.sendkey(KEY_MAP[ch], pace=pace)
            elif ch.isalpha():
                if ch.isupper():
                    self.mon.sendkey(f"shift-{ch.lower()}", pace=pace)
                else:
                    self.mon.sendkey(ch, pace=pace)
            else:
                self.mon.sendkey(ch, pace=pace)

    def send_hotkey(self, hotkey: str, pace: float = 0.1) -> None:
        """Sends standard hotkeys (e.g. ctrl-t, ctrl-w, ctrl-tab, f6)."""
        self.mon.sendkey(hotkey, pace=pace)

    # ── Window Chrome & Tab Actions ───────────────────────────────────────────

    def click_tab(self, tab_index: int) -> None:
        """Click tab by index (0..3)."""
        targets = [
            UIElementCoordinates.TAB_0,
            UIElementCoordinates.TAB_1,
            UIElementCoordinates.TAB_2,
            UIElementCoordinates.TAB_3,
        ]
        if 0 <= tab_index < len(targets):
            x, y = targets[tab_index]
            self.mouse_click(x, y)

    def click_new_tab(self) -> None:
        """Click the [+] button in the tab strip."""
        x, y = UIElementCoordinates.NEW_TAB
        self.mouse_click(x, y)

    def click_back(self) -> None:
        """Click [< Back] button."""
        x, y = UIElementCoordinates.BTN_BACK
        self.mouse_click(x, y)

    def click_forward(self) -> None:
        """Click [> Fwd] button."""
        x, y = UIElementCoordinates.BTN_FWD
        self.mouse_click(x, y)

    def click_refresh(self) -> None:
        """Click [Refresh] button."""
        x, y = UIElementCoordinates.BTN_REFRESH
        self.mouse_click(x, y)

    def click_home(self) -> None:
        """Click [Home] button."""
        x, y = UIElementCoordinates.BTN_HOME
        self.mouse_click(x, y)

    def click_bookmark(self, name_or_idx: Union[int, str]) -> None:
        """Click bookmark by name or index."""
        bms = {
            0: UIElementCoordinates.BM_WIKI,
            1: UIElementCoordinates.BM_PORTAL,
            2: UIElementCoordinates.BM_INTERACTIVE,
            3: UIElementCoordinates.BM_STORAGE,
            "wiki": UIElementCoordinates.BM_WIKI,
            "portal": UIElementCoordinates.BM_PORTAL,
            "interactive": UIElementCoordinates.BM_INTERACTIVE,
            "storage": UIElementCoordinates.BM_STORAGE,
        }
        key = name_or_idx.lower() if isinstance(name_or_idx, str) else name_or_idx
        if key in bms:
            x, y = bms[key]
            self.mouse_click(x, y)

    # ── Address Bar / Omnibox Actions ─────────────────────────────────────────

    def focus_address_bar(self) -> None:
        """Focus the URL input bar."""
        x, y = UIElementCoordinates.ADDRESS_BAR
        self.mouse_click(x, y)

    def clear_address_bar(self) -> None:
        """Focus and clear address bar."""
        self.focus_address_bar()
        self.send_key("esc", pace=0.08)
        # Extra backspaces to be completely sure
        for _ in range(5):
            self.send_key("backspace", pace=0.02)

    def navigate_to(self, url: str, wait_reflow: float = 4.0) -> None:
        """Focus address bar, clear, type URL, and press Enter."""
        self.clear_address_bar()
        time.sleep(0.1)
        self.type_text(url, pace=0.03)
        time.sleep(0.1)
        self.send_key("ret", pace=0.2)
        if wait_reflow > 0:
            time.sleep(wait_reflow)

    # ── In-Viewport Web Content Actions ───────────────────────────────────────

    def click_in_content(self, content_x: int, content_y: int) -> None:
        """Translate in-page content coordinates (cx, cy) to screen space and click."""
        screen_x = UIElementCoordinates.VIEWPORT_ORIGIN[0] + content_x
        screen_y = UIElementCoordinates.VIEWPORT_ORIGIN[1] + content_y
        self.mouse_click(screen_x, screen_y)

    def hover_in_content(self, content_x: int, content_y: int, duration: float = 1.5) -> None:
        """Translate in-page content coordinates and hover."""
        screen_x = UIElementCoordinates.VIEWPORT_ORIGIN[0] + content_x
        screen_y = UIElementCoordinates.VIEWPORT_ORIGIN[1] + content_y
        self.mouse_hover(screen_x, screen_y, duration=duration)

    def type_in_content(self, text: str) -> None:
        """Type text into focused in-page input element."""
        self.type_text(text, pace=0.03)

    def submit_in_content(self) -> None:
        """Send Enter key to submit active form."""
        self.send_key("ret", pace=0.1)

    def scroll_down(self, steps: int = 1) -> None:
        """Scroll down viewport."""
        for _ in range(steps):
            self.send_key("down", pace=0.08)

    def scroll_up(self, steps: int = 1) -> None:
        """Scroll up viewport."""
        for _ in range(steps):
            self.send_key("up", pace=0.08)

    def page_down(self) -> None:
        """Page down viewport."""
        self.send_key("pgdn", pace=0.1)

    def page_up(self) -> None:
        """Page up viewport."""
        self.send_key("pgup", pace=0.1)
