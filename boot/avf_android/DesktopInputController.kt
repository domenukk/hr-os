package dev.hros.fold

import android.os.Handler
import android.text.InputType
import android.view.HapticFeedbackConstants
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import dev.hros.avf.AvfHidKind
import dev.hros.avf.AvfImeAction
import dev.hros.avf.AvfImeKind
import dev.hros.avf.AvfProtocol
import java.nio.charset.StandardCharsets
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.roundToInt

internal const val MOUSE_BTN_NONE = 0
internal const val MOUSE_BTN_LEFT = 1
internal const val MOUSE_BTN_RIGHT = 2
internal const val MOUSE_BTN_MIDDLE = 4

private const val TX_QUEUE_CAPACITY = 256
private const val LONG_PRESS_DELAY_MS = 420L
private const val RIGHT_CLICK_RELEASE_MS = 35L
private const val TWO_FINGER_TAP_MAX_MS = 260L
private const val TOUCH_SCROLL_MULTIPLIER = 1.45f
private const val WHEEL_PIXELS_PER_DETENT = 54f
private const val MAX_WHEEL_DELTA_PX = 1600
private const val SCROLL_LOCK_TRAVEL_DP = 10f
private const val PINCH_MIN_SPAN_DP = 24f
private const val PINCH_LOCK_SPAN_DELTA_DP = 14f
private const val PINCH_SPAN_DOMINANCE_RATIO = 1.35f
private const val PINCH_EMIT_DEADBAND_MILLI = 8
private const val PINCH_SCALE_UNIT_FLOAT = 1.0f
private const val PINCH_SCALE_MILLI_FLOAT = 1000f
private const val MAX_TEXT_CHUNK_BYTES = 240
private const val MIN_MOVE_INTERVAL_MS = 8L

private const val PS2_EXT_PREFIX = 0xE0
private const val PS2_BREAK_BIT = 0x80
private const val SC_ESC = 0x01
private const val SC_BACKSPACE = 0x0E
private const val SC_TAB = 0x0F
private const val SC_ENTER = 0x1C
private const val SC_LCTRL = 0x1D
private const val SC_LSHIFT = 0x2A
private const val SC_LALT = 0x38
private const val SC_HOME = 0x47
private const val SC_ARROW_UP = 0x48
private const val SC_PAGE_UP = 0x49
private const val SC_ARROW_LEFT = 0x4B
private const val SC_ARROW_RIGHT = 0x4D
private const val SC_END = 0x4F
private const val SC_ARROW_DOWN = 0x50
private const val SC_PAGE_DOWN = 0x51
private const val SC_INSERT = 0x52
private const val SC_DELETE = 0x53
private const val SC_LMETA = 0x5B
private const val SC_F1 = 0x3B
private const val SC_F10 = 0x44
private const val SC_F11 = 0x57
private const val SC_F12 = 0x58

/**
 * Single-writer ordered FIFO HID queue with pure-move coalescing so 120 Hz touch drags
 * never race out of order or spawn unbounded per-event threads.
 */
internal class OrderedHidDispatcher(
    private val sendNow: (ByteArray) -> Unit,
) {
    private val queue = ArrayBlockingQueue<ByteArray>(TX_QUEUE_CAPACITY)
    private val moveLock = Any()
    private var pendingMove: ByteArray? = null
    private val alive = AtomicBoolean(true)
    private val worker: Thread

    init {
        worker = Thread {
            while (alive.get()) {
                val pkt = try {
                    queue.take()
                } catch (err: InterruptedException) {
                    if (!alive.get()) {
                        break
                    }
                    System.err.println("[OrderedHidDispatcher] interrupted: ${err.message}")
                    continue
                }
                if (pkt.isEmpty()) {
                    val coalesced = synchronized(moveLock) {
                        val m = pendingMove
                        pendingMove = null
                        m
                    }
                    if (coalesced != null) {
                        sendNow(coalesced)
                    }
                } else {
                    sendNow(pkt)
                }
            }
        }
        worker.isDaemon = true
        worker.name = "hros-hid-tx"
        worker.start()
    }

    fun enqueue(payload: ByteArray) {
        if (!alive.get() || payload.isEmpty()) {
            return
        }
        if (!queue.offer(payload)) {
            queue.poll()
            queue.offer(payload)
        }
    }

    fun enqueueCoalescedMove(buttons: Int, gx: Int, gy: Int) {
        if (!alive.get()) {
            return
        }
        val pkt = AvfProtocol.buildHidPayload(AvfHidKind.MOUSE_MOVE, buttons = buttons, x = gx, y = gy)
        val shouldSignal = synchronized(moveLock) {
            val wasEmpty = pendingMove == null
            pendingMove = pkt
            wasEmpty
        }
        if (shouldSignal) {
            queue.offer(ByteArray(0))
        }
    }

    fun enqueueWheel(dx: Int, dy: Int) {
        val cdx = dx.coerceIn(-MAX_WHEEL_DELTA_PX, MAX_WHEEL_DELTA_PX)
        val cdy = dy.coerceIn(-MAX_WHEEL_DELTA_PX, MAX_WHEEL_DELTA_PX)
        if (cdx == 0 && cdy == 0) {
            return
        }
        enqueue(AvfProtocol.buildHidPayload(AvfHidKind.WHEEL, x = cdx, y = cdy))
    }

    fun enqueuePinchZoom(scaleDeltaMilli: Int, centerX: Int, centerY: Int) {
        val clamped = scaleDeltaMilli.coerceIn(
            AvfProtocol.PINCH_ZOOM_SCALE_MIN_MILLI,
            AvfProtocol.PINCH_ZOOM_SCALE_MAX_MILLI,
        )
        if (clamped == AvfProtocol.PINCH_ZOOM_SCALE_NEUTRAL_MILLI) {
            return
        }
        enqueue(AvfProtocol.buildPinchZoomPayload(clamped, centerX, centerY))
    }

    fun enqueueText(text: String) {
        if (text.isEmpty()) {
            return
        }
        val normalized = normalizeInputText(text)
        if (normalized.isEmpty()) {
            return
        }
        val bytes = normalized.toByteArray(StandardCharsets.UTF_8)
        var off = 0
        while (off < bytes.size) {
            var len = minOf(MAX_TEXT_CHUNK_BYTES, bytes.size - off)
            while (len > 1 && off + len < bytes.size && (bytes[off + len].toInt() and 0xC0) == 0x80) {
                len -= 1
            }
            val slice = bytes.copyOfRange(off, off + len)
            enqueue(AvfProtocol.buildHidPayload(AvfHidKind.TEXT_UTF8, extra = slice))
            off += len
        }
    }

    private fun normalizeInputText(raw: String): String {
        val sb = StringBuilder(raw.length)
        for (ch in raw) {
            when (ch) {
                '\u2018', '\u2019', '\u201A', '\u2032' -> sb.append('\'')
                '\u201C', '\u201D', '\u201E', '\u2033' -> sb.append('"')
                in '\u2010'..'\u2015', '\u2212' -> sb.append('-')
                '\u00A0', in '\u2000'..'\u200A', '\u202F' -> sb.append(' ')
                '\u2026' -> sb.append("...")
                '\u00D7' -> sb.append('*')
                '\u00F7' -> sb.append('/')
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    fun enqueueScancode(code: Int, extended: Boolean = false, isRelease: Boolean = false) {
        if (extended) {
            enqueue(AvfProtocol.buildHidPayload(AvfHidKind.SCANCODE, code = PS2_EXT_PREFIX))
        }
        val wire = if (isRelease) (code or PS2_BREAK_BIT) else (code and 0x7F)
        enqueue(AvfProtocol.buildHidPayload(AvfHidKind.SCANCODE, code = wire))
    }

    fun enqueueScancodeTap(code: Int, extended: Boolean = false) {
        enqueueScancode(code, extended = extended, isRelease = false)
        enqueueScancode(code, extended = extended, isRelease = true)
    }

    fun shutdown() {
        alive.set(false)
        worker.interrupt()
    }
}

/**
 * Translates Android hardware/software `KeyEvent`s to guest PS/2 Set-1 scancodes and UTF-8 text.
 */
internal object AndroidKeyTranslator {
    private const val MOD_BIT_SHIFT = 1
    private const val MOD_BIT_CTRL = 2
    private const val MOD_BIT_ALT = 4
    private const val MOD_BIT_META = 8

    @Volatile
    private var physicalModMask: Int = 0

    private fun mapSpecialKey(keyCode: Int): Pair<Int, Boolean>? = when (keyCode) {
        KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_NUMPAD_ENTER -> SC_ENTER to false
        KeyEvent.KEYCODE_DEL -> SC_BACKSPACE to false
        KeyEvent.KEYCODE_FORWARD_DEL -> SC_DELETE to true
        KeyEvent.KEYCODE_TAB -> SC_TAB to false
        KeyEvent.KEYCODE_ESCAPE -> SC_ESC to false
        KeyEvent.KEYCODE_DPAD_UP -> SC_ARROW_UP to true
        KeyEvent.KEYCODE_DPAD_DOWN -> SC_ARROW_DOWN to true
        KeyEvent.KEYCODE_DPAD_LEFT -> SC_ARROW_LEFT to true
        KeyEvent.KEYCODE_DPAD_RIGHT -> SC_ARROW_RIGHT to true
        KeyEvent.KEYCODE_MOVE_HOME -> SC_HOME to true
        KeyEvent.KEYCODE_MOVE_END -> SC_END to true
        KeyEvent.KEYCODE_PAGE_UP -> SC_PAGE_UP to true
        KeyEvent.KEYCODE_PAGE_DOWN -> SC_PAGE_DOWN to true
        KeyEvent.KEYCODE_INSERT -> SC_INSERT to true
        in KeyEvent.KEYCODE_F1..KeyEvent.KEYCODE_F10 ->
            (SC_F1 + (keyCode - KeyEvent.KEYCODE_F1)) to false
        KeyEvent.KEYCODE_F11 -> SC_F11 to false
        KeyEvent.KEYCODE_F12 -> SC_F12 to false
        else -> null
    }

    private fun mapModifierKey(keyCode: Int): Triple<Int, Boolean, Int>? = when (keyCode) {
        KeyEvent.KEYCODE_SHIFT_LEFT, KeyEvent.KEYCODE_SHIFT_RIGHT -> Triple(SC_LSHIFT, false, MOD_BIT_SHIFT)
        KeyEvent.KEYCODE_CTRL_LEFT, KeyEvent.KEYCODE_CTRL_RIGHT -> Triple(SC_LCTRL, false, MOD_BIT_CTRL)
        KeyEvent.KEYCODE_ALT_LEFT, KeyEvent.KEYCODE_ALT_RIGHT -> Triple(SC_LALT, false, MOD_BIT_ALT)
        KeyEvent.KEYCODE_META_LEFT, KeyEvent.KEYCODE_META_RIGHT -> Triple(SC_LMETA, true, MOD_BIT_META)
        else -> null
    }

    private fun comboKeyScancode(keyCode: Int): Int? = when (keyCode) {
        KeyEvent.KEYCODE_A -> 0x1E
        KeyEvent.KEYCODE_B -> 0x30
        KeyEvent.KEYCODE_C -> 0x2E
        KeyEvent.KEYCODE_D -> 0x20
        KeyEvent.KEYCODE_E -> 0x12
        KeyEvent.KEYCODE_F -> 0x21
        KeyEvent.KEYCODE_G -> 0x22
        KeyEvent.KEYCODE_H -> 0x23
        KeyEvent.KEYCODE_I -> 0x17
        KeyEvent.KEYCODE_J -> 0x24
        KeyEvent.KEYCODE_K -> 0x25
        KeyEvent.KEYCODE_L -> 0x26
        KeyEvent.KEYCODE_M -> 0x32
        KeyEvent.KEYCODE_N -> 0x31
        KeyEvent.KEYCODE_O -> 0x18
        KeyEvent.KEYCODE_P -> 0x19
        KeyEvent.KEYCODE_Q -> 0x10
        KeyEvent.KEYCODE_R -> 0x13
        KeyEvent.KEYCODE_S -> 0x1F
        KeyEvent.KEYCODE_T -> 0x14
        KeyEvent.KEYCODE_U -> 0x16
        KeyEvent.KEYCODE_V -> 0x2F
        KeyEvent.KEYCODE_W -> 0x11
        KeyEvent.KEYCODE_X -> 0x2D
        KeyEvent.KEYCODE_Y -> 0x15
        KeyEvent.KEYCODE_Z -> 0x2C
        KeyEvent.KEYCODE_1 -> 0x02
        KeyEvent.KEYCODE_2 -> 0x03
        KeyEvent.KEYCODE_3 -> 0x04
        KeyEvent.KEYCODE_4 -> 0x05
        KeyEvent.KEYCODE_5 -> 0x06
        KeyEvent.KEYCODE_6 -> 0x07
        KeyEvent.KEYCODE_7 -> 0x08
        KeyEvent.KEYCODE_8 -> 0x09
        KeyEvent.KEYCODE_9 -> 0x0A
        KeyEvent.KEYCODE_0 -> 0x0B
        KeyEvent.KEYCODE_MINUS, KeyEvent.KEYCODE_NUMPAD_SUBTRACT -> 0x0C
        KeyEvent.KEYCODE_EQUALS, KeyEvent.KEYCODE_PLUS, KeyEvent.KEYCODE_NUMPAD_ADD -> 0x0D
        KeyEvent.KEYCODE_LEFT_BRACKET -> 0x1A
        KeyEvent.KEYCODE_RIGHT_BRACKET -> 0x1B
        KeyEvent.KEYCODE_SEMICOLON -> 0x27
        KeyEvent.KEYCODE_APOSTROPHE -> 0x28
        KeyEvent.KEYCODE_GRAVE -> 0x29
        KeyEvent.KEYCODE_BACKSLASH -> 0x2B
        KeyEvent.KEYCODE_COMMA -> 0x33
        KeyEvent.KEYCODE_PERIOD, KeyEvent.KEYCODE_NUMPAD_DOT -> 0x34
        KeyEvent.KEYCODE_SLASH, KeyEvent.KEYCODE_NUMPAD_DIVIDE -> 0x35
        KeyEvent.KEYCODE_SPACE -> 0x39
        else -> null
    }

    private fun fallbackSymbolText(keyCode: Int, shifted: Boolean): String? = when (keyCode) {
        KeyEvent.KEYCODE_AT -> "@"
        KeyEvent.KEYCODE_POUND -> "#"
        KeyEvent.KEYCODE_STAR, KeyEvent.KEYCODE_NUMPAD_MULTIPLY -> "*"
        KeyEvent.KEYCODE_PLUS, KeyEvent.KEYCODE_NUMPAD_ADD -> "+"
        KeyEvent.KEYCODE_NUMPAD_SUBTRACT -> "-"
        KeyEvent.KEYCODE_NUMPAD_DIVIDE -> "/"
        KeyEvent.KEYCODE_NUMPAD_DOT -> "."
        KeyEvent.KEYCODE_NUMPAD_COMMA -> ","
        KeyEvent.KEYCODE_NUMPAD_EQUALS -> "="
        KeyEvent.KEYCODE_NUMPAD_LEFT_PAREN -> "("
        KeyEvent.KEYCODE_NUMPAD_RIGHT_PAREN -> ")"
        KeyEvent.KEYCODE_MINUS -> if (shifted) "_" else "-"
        KeyEvent.KEYCODE_EQUALS -> if (shifted) "+" else "="
        KeyEvent.KEYCODE_LEFT_BRACKET -> if (shifted) "{" else "["
        KeyEvent.KEYCODE_RIGHT_BRACKET -> if (shifted) "}" else "]"
        KeyEvent.KEYCODE_BACKSLASH -> if (shifted) "|" else "\\"
        KeyEvent.KEYCODE_SEMICOLON -> if (shifted) ":" else ";"
        KeyEvent.KEYCODE_APOSTROPHE -> if (shifted) "\"" else "'"
        KeyEvent.KEYCODE_GRAVE -> if (shifted) "~" else "`"
        KeyEvent.KEYCODE_COMMA -> if (shifted) "<" else ","
        KeyEvent.KEYCODE_PERIOD -> if (shifted) ">" else "."
        KeyEvent.KEYCODE_SLASH -> if (shifted) "?" else "/"
        else -> null
    }

    private fun withSyntheticModifiers(event: KeyEvent, dispatcher: OrderedHidDispatcher, body: () -> Unit) {
        var desired = 0
        if (event.isShiftPressed) desired = desired or MOD_BIT_SHIFT
        if (event.isCtrlPressed) desired = desired or MOD_BIT_CTRL
        if (event.isAltPressed) desired = desired or MOD_BIT_ALT
        if (event.isMetaPressed) desired = desired or MOD_BIT_META
        val missing = desired and physicalModMask.inv()
        if ((missing and MOD_BIT_CTRL) != 0) dispatcher.enqueueScancode(SC_LCTRL, isRelease = false)
        if ((missing and MOD_BIT_ALT) != 0) dispatcher.enqueueScancode(SC_LALT, isRelease = false)
        if ((missing and MOD_BIT_META) != 0) dispatcher.enqueueScancode(SC_LMETA, extended = true, isRelease = false)
        if ((missing and MOD_BIT_SHIFT) != 0) dispatcher.enqueueScancode(SC_LSHIFT, isRelease = false)
        body()
        if ((missing and MOD_BIT_SHIFT) != 0) dispatcher.enqueueScancode(SC_LSHIFT, isRelease = true)
        if ((missing and MOD_BIT_META) != 0) dispatcher.enqueueScancode(SC_LMETA, extended = true, isRelease = true)
        if ((missing and MOD_BIT_ALT) != 0) dispatcher.enqueueScancode(SC_LALT, isRelease = true)
        if ((missing and MOD_BIT_CTRL) != 0) dispatcher.enqueueScancode(SC_LCTRL, isRelease = true)
    }

    private fun fireCtrlCombo(scancode: Int, dispatcher: OrderedHidDispatcher) {
        val addCtrl = (physicalModMask and MOD_BIT_CTRL) == 0
        if (addCtrl) dispatcher.enqueueScancode(SC_LCTRL, isRelease = false)
        dispatcher.enqueueScancodeTap(scancode)
        if (addCtrl) dispatcher.enqueueScancode(SC_LCTRL, isRelease = true)
    }

    fun dispatchKeyEvent(event: KeyEvent, dispatcher: OrderedHidDispatcher): Boolean {
        val code = event.keyCode
        if (code == KeyEvent.KEYCODE_VOLUME_UP ||
            code == KeyEvent.KEYCODE_VOLUME_DOWN ||
            code == KeyEvent.KEYCODE_VOLUME_MUTE ||
            code == KeyEvent.KEYCODE_POWER
        ) {
            return false
        }
        val isUp = event.action == KeyEvent.ACTION_UP
        val isDown = event.action == KeyEvent.ACTION_DOWN
        if (!isDown && !isUp) {
            return false
        }
        val modMapped = mapModifierKey(code)
        if (modMapped != null) {
            physicalModMask = if (isUp) {
                physicalModMask and modMapped.third.inv()
            } else {
                physicalModMask or modMapped.third
            }
            dispatcher.enqueueScancode(modMapped.first, extended = modMapped.second, isRelease = isUp)
            return true
        }
        if (isDown) {
            when (code) {
                KeyEvent.KEYCODE_COPY -> {
                    fireCtrlCombo(0x2E, dispatcher)
                    return true
                }
                KeyEvent.KEYCODE_CUT -> {
                    fireCtrlCombo(0x2D, dispatcher)
                    return true
                }
                KeyEvent.KEYCODE_PASTE -> {
                    fireCtrlCombo(0x2F, dispatcher)
                    return true
                }
            }
        }
        val special = mapSpecialKey(code)
        if (special != null) {
            if (isDown) {
                withSyntheticModifiers(event, dispatcher) {
                    dispatcher.enqueueScancodeTap(special.first, extended = special.second)
                }
            }
            return true
        }
        if (isUp) {
            return true
        }
        if (event.isCtrlPressed || event.isAltPressed || event.isMetaPressed) {
            val csc = comboKeyScancode(code)
            if (csc != null) {
                withSyntheticModifiers(event, dispatcher) {
                    dispatcher.enqueueScancodeTap(csc)
                }
                return true
            }
        }
        val unicode = event.unicodeChar
        if (unicode > 0 && unicode != '\u0000'.code && (unicode and KeyCharacterMapMask.COMBINING_ACCENT) == 0) {
            val ch = unicode.toChar()
            if (ch == '\r' || ch == '\n') {
                dispatcher.enqueueScancodeTap(SC_ENTER)
            } else if (ch.code >= 0x20) {
                dispatcher.enqueueText(ch.toString())
            }
            return true
        }
        val sym = fallbackSymbolText(code, event.isShiftPressed)
        if (sym != null) {
            dispatcher.enqueueText(sym)
            return true
        }
        return false
    }
}

private object KeyCharacterMapMask {
    const val COMBINING_ACCENT: Int = Int.MIN_VALUE
}

/**
 * Full Android `InputConnection` supporting Gboard/IME `commitText`, swipe-typing
 * `setComposingText` prefix diffs, `deleteSurroundingText`, editor actions, and key events.
 */
internal class GuestInputConnection(
    targetView: View,
    private val dispatcher: OrderedHidDispatcher,
) : BaseInputConnection(targetView, false) {
    private var composingText: String = ""

    fun configureEditorInfo(outAttrs: EditorInfo, kind: AvfImeKind, action: AvfImeAction) {
        outAttrs.inputType = when (kind) {
            AvfImeKind.URL -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            AvfImeKind.EMAIL -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
            AvfImeKind.PASSWORD -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            AvfImeKind.NUMBER -> InputType.TYPE_CLASS_NUMBER
            AvfImeKind.SEARCH, AvfImeKind.TEXT, AvfImeKind.NONE ->
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        }
        val imeAct = when (action) {
            AvfImeAction.GO -> EditorInfo.IME_ACTION_GO
            AvfImeAction.SEARCH -> EditorInfo.IME_ACTION_SEARCH
            AvfImeAction.SEND -> EditorInfo.IME_ACTION_SEND
            AvfImeAction.NEXT -> EditorInfo.IME_ACTION_NEXT
            AvfImeAction.DONE -> EditorInfo.IME_ACTION_DONE
        }
        outAttrs.imeOptions = imeAct or EditorInfo.IME_FLAG_NO_EXTRACT_UI or EditorInfo.IME_FLAG_NO_FULLSCREEN
        outAttrs.initialSelStart = -1
        outAttrs.initialSelEnd = -1
    }

    private fun replaceComposingWith(next: String) {
        var common = 0
        val minLen = minOf(composingText.length, next.length)
        while (common < minLen && composingText[common] == next[common]) {
            common += 1
        }
        val toDelete = composingText.length - common
        for (i in 0 until toDelete) {
            dispatcher.enqueueScancodeTap(SC_BACKSPACE)
        }
        if (common < next.length) {
            dispatcher.enqueueText(next.substring(common))
        }
    }

    override fun setComposingText(text: CharSequence?, newCursorPosition: Int): Boolean {
        val next = text?.toString().orEmpty()
        replaceComposingWith(next)
        composingText = next
        return true
    }

    override fun finishComposingText(): Boolean {
        composingText = ""
        return true
    }

    override fun commitText(text: CharSequence?, newCursorPosition: Int): Boolean {
        val committed = text?.toString().orEmpty()
        if (composingText.isNotEmpty()) {
            replaceComposingWith(committed)
            composingText = ""
        } else if (committed.isNotEmpty()) {
            dispatcher.enqueueText(committed)
        }
        return true
    }

    override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
        if (composingText.isNotEmpty()) {
            val drop = minOf(beforeLength.coerceAtLeast(0), composingText.length)
            composingText = composingText.dropLast(drop)
        }
        for (i in 0 until beforeLength.coerceIn(0, 64)) {
            dispatcher.enqueueScancodeTap(SC_BACKSPACE)
        }
        for (i in 0 until afterLength.coerceIn(0, 64)) {
            dispatcher.enqueueScancodeTap(SC_DELETE, extended = true)
        }
        return true
    }

    override fun performEditorAction(editorAction: Int): Boolean {
        composingText = ""
        if (editorAction == EditorInfo.IME_ACTION_NEXT) {
            dispatcher.enqueueScancodeTap(SC_TAB)
        } else {
            dispatcher.enqueueScancodeTap(SC_ENTER)
        }
        return true
    }

    override fun sendKeyEvent(event: KeyEvent?): Boolean {
        val ev = event ?: return false
        composingText = ""
        return AndroidKeyTranslator.dispatchKeyEvent(ev, dispatcher)
    }
}

/**
 * Multi-touch, drag, long-press right-click, 2-finger scroll/pinch-zoom/tap, 3-finger console
 * swipe, and physical mouse wheel/hover gesture handler mapped into guest framebuffer coordinates.
 */
internal class GuestTouchGestureHandler(
    private val view: View,
    private val mainHandler: Handler,
    private val density: Float,
    private val dispatcher: OrderedHidDispatcher,
    private val mapToGuest: (Float, Float) -> Pair<Int, Int>,
    private val mapDeltaToGuest: (Float, Float) -> Pair<Float, Float>,
    private val onToggleConsole: () -> Unit,
) {
    private enum class Mode {
        IDLE,
        SINGLE_POINTER,
        LONG_PRESSED,
        TWO_FINGER,
        THREE_FINGER,
    }

    private enum class TwoFingerGesture {
        UNDECIDED,
        SCROLL,
        PINCH,
    }

    private val touchSlopPx = 9f * density
    private val twoFingerTapSlopPx = 14f * density
    private val scrollLockTravelPx = SCROLL_LOCK_TRAVEL_DP * density
    private val pinchMinSpanPx = PINCH_MIN_SPAN_DP * density
    private val pinchLockSpanDeltaPx = PINCH_LOCK_SPAN_DELTA_DP * density
    private val threeFingerSwipePx = 68f * density

    private var mode = Mode.IDLE
    private var primaryPointerId = MotionEvent.INVALID_POINTER_ID
    private var downRawX = 0f
    private var downRawY = 0f
    private var lastGuestX = 0
    private var lastGuestY = 0
    private var activeButtons = MOUSE_BTN_NONE
    private var lastMoveTimeMs = 0L

    private var twoGesture = TwoFingerGesture.UNDECIDED
    private var twoMidStartX = 0f
    private var twoMidStartY = 0f
    private var twoMidLastX = 0f
    private var twoMidLastY = 0f
    private var twoStartSpan = 0f
    private var twoLastSpan = 0f
    private var twoStartTimeMs = 0L
    private var twoMovedFar = false
    private var accumWheelX = 0f
    private var accumWheelY = 0f
    private var accumPinchScale = PINCH_SCALE_UNIT_FLOAT

    private var threeStartY = 0f
    private var threeTriggered = false
    private var longPressStartRawX = 0f
    private var longPressStartRawY = 0f
    private var longPressDragged = false

    private val longPressRunnable = Runnable {
        if (mode == Mode.SINGLE_POINTER && activeButtons == MOUSE_BTN_LEFT) {
            mode = Mode.LONG_PRESSED
            longPressStartRawX = downRawX
            longPressStartRawY = downRawY
            longPressDragged = false
            view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
            // Cancel held primary button, then fire clean right-click at pointer.
            dispatcher.enqueue(
                AvfProtocol.buildHidPayload(
                    AvfHidKind.TOUCH_UP,
                    buttons = MOUSE_BTN_NONE,
                    x = lastGuestX,
                    y = lastGuestY,
                ),
            )
            activeButtons = MOUSE_BTN_NONE
            fireRightClick(lastGuestX, lastGuestY)
        }
    }

    private fun cancelLongPress() {
        mainHandler.removeCallbacks(longPressRunnable)
    }

    private fun resetTwoFingerState() {
        twoGesture = TwoFingerGesture.UNDECIDED
        twoStartSpan = 0f
        twoLastSpan = 0f
        twoMovedFar = false
        accumWheelX = 0f
        accumWheelY = 0f
        accumPinchScale = PINCH_SCALE_UNIT_FLOAT
    }

    private fun computeTwoFingerSpan(event: MotionEvent): Float =
        hypot(
            (event.getX(1) - event.getX(0)).toDouble(),
            (event.getY(1) - event.getY(0)).toDouble(),
        ).toFloat()

    private fun handleTwoFingerMove(event: MotionEvent) {
        if (event.pointerCount < 2) {
            return
        }
        val mx = (event.getX(0) + event.getX(1)) * 0.5f
        val my = (event.getY(0) + event.getY(1)) * 0.5f
        val span = computeTwoFingerSpan(event)
        val centroidTravel = hypot((mx - twoMidStartX).toDouble(), (my - twoMidStartY).toDouble()).toFloat()
        val totalSpanDelta = abs(span - twoStartSpan)
        if (centroidTravel > twoFingerTapSlopPx || totalSpanDelta > pinchLockSpanDeltaPx) {
            twoMovedFar = true
        }
        if (twoGesture == TwoFingerGesture.UNDECIDED) {
            val canPinch = twoStartSpan >= pinchMinSpanPx || span >= pinchMinSpanPx
            val pinchDominant = canPinch &&
                totalSpanDelta >= pinchLockSpanDeltaPx &&
                totalSpanDelta >= centroidTravel * PINCH_SPAN_DOMINANCE_RATIO
            val scrollDominant = centroidTravel >= scrollLockTravelPx &&
                centroidTravel >= totalSpanDelta * PINCH_SPAN_DOMINANCE_RATIO
            if (pinchDominant) {
                twoGesture = TwoFingerGesture.PINCH
                twoLastSpan = twoStartSpan.coerceAtLeast(pinchMinSpanPx)
                accumPinchScale = PINCH_SCALE_UNIT_FLOAT
            } else if (scrollDominant) {
                twoGesture = TwoFingerGesture.SCROLL
            } else if (centroidTravel > twoFingerTapSlopPx || totalSpanDelta > pinchLockSpanDeltaPx) {
                if (canPinch && totalSpanDelta > centroidTravel) {
                    twoGesture = TwoFingerGesture.PINCH
                    twoLastSpan = twoStartSpan.coerceAtLeast(pinchMinSpanPx)
                    accumPinchScale = PINCH_SCALE_UNIT_FLOAT
                } else {
                    twoGesture = TwoFingerGesture.SCROLL
                }
            } else {
                return
            }
        }
        when (twoGesture) {
            TwoFingerGesture.PINCH -> {
                val safeSpan = span.coerceAtLeast(pinchMinSpanPx)
                val safePrev = twoLastSpan.coerceAtLeast(pinchMinSpanPx)
                accumPinchScale *= safeSpan / safePrev
                twoLastSpan = safeSpan
                val scaleMilli = (accumPinchScale * PINCH_SCALE_MILLI_FLOAT)
                    .roundToInt()
                    .coerceIn(
                        AvfProtocol.PINCH_ZOOM_SCALE_MIN_MILLI,
                        AvfProtocol.PINCH_ZOOM_SCALE_MAX_MILLI,
                    )
                if (abs(scaleMilli - AvfProtocol.PINCH_ZOOM_SCALE_NEUTRAL_MILLI) >= PINCH_EMIT_DEADBAND_MILLI) {
                    val (gx, gy) = mapToGuest(mx, my)
                    lastGuestX = gx
                    lastGuestY = gy
                    accumPinchScale = PINCH_SCALE_UNIT_FLOAT
                    dispatcher.enqueuePinchZoom(scaleMilli, gx, gy)
                }
                twoMidLastX = mx
                twoMidLastY = my
            }
            TwoFingerGesture.SCROLL -> {
                val (gdx, gdy) = mapDeltaToGuest(mx - twoMidLastX, my - twoMidLastY)
                twoMidLastX = mx
                twoMidLastY = my
                // Natural touch scrolling: dragging fingers up scrolls content down (positive dy).
                accumWheelX += -gdx * TOUCH_SCROLL_MULTIPLIER
                accumWheelY += -gdy * TOUCH_SCROLL_MULTIPLIER
                val sendDx = accumWheelX.roundToInt()
                val sendDy = accumWheelY.roundToInt()
                if (abs(sendDx) >= 2 || abs(sendDy) >= 2) {
                    accumWheelX -= sendDx
                    accumWheelY -= sendDy
                    dispatcher.enqueueWheel(sendDx, sendDy)
                }
            }
            TwoFingerGesture.UNDECIDED -> {}
        }
    }

    private fun fireRightClick(gx: Int, gy: Int) {
        dispatcher.enqueue(
            AvfProtocol.buildHidPayload(AvfHidKind.TOUCH_DOWN, buttons = MOUSE_BTN_RIGHT, x = gx, y = gy),
        )
        mainHandler.postDelayed(
            {
                dispatcher.enqueue(
                    AvfProtocol.buildHidPayload(AvfHidKind.TOUCH_UP, buttons = MOUSE_BTN_NONE, x = gx, y = gy),
                )
            },
            RIGHT_CLICK_RELEASE_MS,
        )
    }

    private fun releaseHeldButton(gx: Int, gy: Int) {
        if (activeButtons != MOUSE_BTN_NONE) {
            activeButtons = MOUSE_BTN_NONE
            dispatcher.enqueue(
                AvfProtocol.buildHidPayload(AvfHidKind.TOUCH_UP, buttons = MOUSE_BTN_NONE, x = gx, y = gy),
            )
        }
    }

    private fun pointerMaskFromMouseEvent(event: MotionEvent): Int {
        var mask = MOUSE_BTN_NONE
        val bs = event.buttonState
        if ((bs and MotionEvent.BUTTON_PRIMARY) != 0) mask = mask or MOUSE_BTN_LEFT
        if ((bs and MotionEvent.BUTTON_SECONDARY) != 0) mask = mask or MOUSE_BTN_RIGHT
        if ((bs and MotionEvent.BUTTON_TERTIARY) != 0) mask = mask or MOUSE_BTN_MIDDLE
        if (mask == MOUSE_BTN_NONE && event.actionMasked == MotionEvent.ACTION_DOWN) {
            mask = MOUSE_BTN_LEFT
        }
        return mask
    }

    fun onGenericMotionEvent(event: MotionEvent): Boolean {
        val (gx, gy) = mapToGuest(event.x, event.y)
        lastGuestX = gx
        lastGuestY = gy
        return when (event.actionMasked) {
            MotionEvent.ACTION_SCROLL -> {
                val hScroll = event.getAxisValue(MotionEvent.AXIS_HSCROLL)
                val vScroll = event.getAxisValue(MotionEvent.AXIS_VSCROLL)
                // Android positive AXIS_VSCROLL means scroll up; Servo WheelDelta positive y scrolls down.
                val dx = (hScroll * WHEEL_PIXELS_PER_DETENT).roundToInt()
                val dy = (-vScroll * WHEEL_PIXELS_PER_DETENT).roundToInt()
                dispatcher.enqueueCoalescedMove(MOUSE_BTN_NONE, gx, gy)
                dispatcher.enqueueWheel(dx, dy)
                true
            }
            MotionEvent.ACTION_HOVER_MOVE -> {
                val now = event.eventTime
                if (now - lastMoveTimeMs >= MIN_MOVE_INTERVAL_MS) {
                    lastMoveTimeMs = now
                    dispatcher.enqueueCoalescedMove(MOUSE_BTN_NONE, gx, gy)
                }
                true
            }
            else -> false
        }
    }

    fun onTouchEvent(event: MotionEvent): Boolean {
        val isMouse = event.getToolType(0) == MotionEvent.TOOL_TYPE_MOUSE
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                cancelLongPress()
                primaryPointerId = event.getPointerId(0)
                downRawX = event.x
                downRawY = event.y
                val (gx, gy) = mapToGuest(event.x, event.y)
                lastGuestX = gx
                lastGuestY = gy
                val mask = if (isMouse) pointerMaskFromMouseEvent(event) else MOUSE_BTN_LEFT
                activeButtons = mask
                mode = Mode.SINGLE_POINTER
                dispatcher.enqueue(
                    AvfProtocol.buildHidPayload(AvfHidKind.TOUCH_DOWN, buttons = mask, x = gx, y = gy),
                )
                if (!isMouse) {
                    mainHandler.postDelayed(longPressRunnable, LONG_PRESS_DELAY_MS)
                }
                return true
            }
            MotionEvent.ACTION_POINTER_DOWN -> {
                cancelLongPress()
                releaseHeldButton(lastGuestX, lastGuestY)
                if (event.pointerCount >= 3) {
                    resetTwoFingerState()
                    mode = Mode.THREE_FINGER
                    threeStartY = (event.getY(0) + event.getY(1) + event.getY(2)) / 3f
                    threeTriggered = false
                } else if (event.pointerCount == 2) {
                    resetTwoFingerState()
                    mode = Mode.TWO_FINGER
                    val mx = (event.getX(0) + event.getX(1)) * 0.5f
                    val my = (event.getY(0) + event.getY(1)) * 0.5f
                    val span = computeTwoFingerSpan(event)
                    twoMidStartX = mx
                    twoMidStartY = my
                    twoMidLastX = mx
                    twoMidLastY = my
                    twoStartSpan = span
                    twoLastSpan = span
                    twoStartTimeMs = event.eventTime
                    val (gx, gy) = mapToGuest(mx, my)
                    lastGuestX = gx
                    lastGuestY = gy
                    dispatcher.enqueueCoalescedMove(MOUSE_BTN_NONE, gx, gy)
                }
                return true
            }
            MotionEvent.ACTION_MOVE -> {
                when (mode) {
                    Mode.SINGLE_POINTER -> {
                        val pIdx = event.findPointerIndex(primaryPointerId)
                        if (pIdx < 0) {
                            return true
                        }
                        val rx = event.getX(pIdx)
                        val ry = event.getY(pIdx)
                        if (hypot((rx - downRawX).toDouble(), (ry - downRawY).toDouble()) > touchSlopPx) {
                            cancelLongPress()
                        }
                        val (gx, gy) = mapToGuest(rx, ry)
                        if (gx != lastGuestX || gy != lastGuestY) {
                            lastGuestX = gx
                            lastGuestY = gy
                            val mask = if (isMouse) pointerMaskFromMouseEvent(event) else activeButtons
                            activeButtons = mask
                            dispatcher.enqueueCoalescedMove(mask, gx, gy)
                        }
                    }
                    Mode.TWO_FINGER -> {
                        handleTwoFingerMove(event)
                    }
                    Mode.THREE_FINGER -> {
                        if (event.pointerCount >= 3 && !threeTriggered) {
                            val avgY = (event.getY(0) + event.getY(1) + event.getY(2)) / 3f
                            if (avgY - threeStartY > threeFingerSwipePx) {
                                threeTriggered = true
                                view.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                                onToggleConsole()
                            }
                        }
                    }
                    Mode.LONG_PRESSED -> {
                        val pIdx = event.findPointerIndex(primaryPointerId)
                        if (pIdx >= 0) {
                            val rx = event.getX(pIdx)
                            val ry = event.getY(pIdx)
                            if (hypot((rx - longPressStartRawX).toDouble(), (ry - longPressStartRawY).toDouble()) > touchSlopPx) {
                                longPressDragged = true
                            }
                            val (gx, gy) = mapToGuest(rx, ry)
                            if (gx != lastGuestX || gy != lastGuestY) {
                                lastGuestX = gx
                                lastGuestY = gy
                                dispatcher.enqueueCoalescedMove(MOUSE_BTN_NONE, gx, gy)
                            }
                        }
                    }
                    Mode.IDLE -> {}
                }
                return true
            }
            MotionEvent.ACTION_POINTER_UP -> {
                if (mode == Mode.TWO_FINGER && event.pointerCount == 2) {
                    val elapsed = event.eventTime - twoStartTimeMs
                    if (!twoMovedFar && elapsed <= TWO_FINGER_TAP_MAX_MS) {
                        view.performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
                        fireRightClick(lastGuestX, lastGuestY)
                    }
                    resetTwoFingerState()
                }
                return true
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                cancelLongPress()
                if (mode == Mode.SINGLE_POINTER) {
                    val pIdx = event.findPointerIndex(primaryPointerId)
                    val (gx, gy) = if (pIdx >= 0) mapToGuest(event.getX(pIdx), event.getY(pIdx)) else (lastGuestX to lastGuestY)
                    lastGuestX = gx
                    lastGuestY = gy
                    releaseHeldButton(gx, gy)
                } else if (mode == Mode.LONG_PRESSED && longPressDragged && event.actionMasked == MotionEvent.ACTION_UP) {
                    val pIdx = event.findPointerIndex(primaryPointerId)
                    val (gx, gy) = if (pIdx >= 0) mapToGuest(event.getX(pIdx), event.getY(pIdx)) else (lastGuestX to lastGuestY)
                    lastGuestX = gx
                    lastGuestY = gy
                    dispatcher.enqueueCoalescedMove(MOUSE_BTN_NONE, gx, gy)
                    dispatcher.enqueue(
                        AvfProtocol.buildHidPayload(AvfHidKind.TOUCH_DOWN, buttons = MOUSE_BTN_LEFT, x = gx, y = gy),
                    )
                    dispatcher.enqueue(
                        AvfProtocol.buildHidPayload(AvfHidKind.TOUCH_UP, buttons = MOUSE_BTN_NONE, x = gx, y = gy),
                    )
                }
                resetTwoFingerState()
                longPressDragged = false
                primaryPointerId = MotionEvent.INVALID_POINTER_ID
                mode = Mode.IDLE
                return true
            }
        }
        return false
    }
}
