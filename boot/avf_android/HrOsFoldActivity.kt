package dev.hros.fold

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager as AndroidClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Rect
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import dev.hros.avf.AvfChannel
import dev.hros.avf.AvfHidKind
import dev.hros.avf.AvfImeAction
import dev.hros.avf.AvfImeKind
import dev.hros.avf.AvfProtocol
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

private const val LOG_TAG = "HrOsFold"
private const val PREFS_NAME = "hros_avf_prefs"
private const val KEY_TOKEN = "bridge_token"
private const val KEY_PORT = "bridge_port"
private const val MAX_TERMINAL_SCROLLBACK_CHARS = 2_000_000
private const val RECONNECT_DELAY_MS = 1000L
private const val SOCKET_CONNECT_TIMEOUT_MS = 3000
private const val SOCKET_BUFFER_BYTES = 128 * 1024
private const val MAX_ACK_LINE_BYTES = 64
private const val VIEWPORT_DEBOUNCE_MS = 110L
private const val ASCII_NEWLINE = 10

private const val TERM_HEADER_PREFIX = "HR-OS Serial Console"
private const val TERM_INIT_TEXT = "Waiting for HR-OS pKVM bridge...\n"
private const val HINT_CONSOLE_CMD = "HR> shell command..."
private const val BTN_CLOSE_CONSOLE = "Hide"

// Cobalt-themed backing colors so even transient resize frames match HR-OS cleanly.
private val COL_BG_COBALT_BACKDROP = Color.parseColor("#1D4E9E")
private val COL_CONSOLE_PANEL = Color.parseColor("#E6ECE9D8")
private val COL_CONSOLE_HEADER = Color.parseColor("#245EDB")
private val COL_CONSOLE_WELL = Color.parseColor("#0F172A")
private val COL_CONSOLE_TEXT = Color.parseColor("#D1FAE5")
private val COL_TEXT_WHITE = Color.parseColor("#FFFFFF")
private val COL_TEXT_HINT = Color.parseColor("#94A3B8")

private class DesktopCanvasView(
    context: Context,
    private val mainHandler: Handler,
    private val bitmapLock: Any,
    private val bitmapProvider: () -> Bitmap,
    private val dispatcher: OrderedHidDispatcher,
    private val onViewportChanged: (Int, Int) -> Unit,
    private val onToggleConsole: () -> Unit,
) : View(context) {
    private val paint = Paint(Paint.FILTER_BITMAP_FLAG)
    private val bgPaint = Paint().apply { color = COL_BG_COBALT_BACKDROP }
    private val srcRect = Rect(0, 0, AvfProtocol.DESKTOP_WIDTH, AvfProtocol.DESKTOP_HEIGHT)
    private val dstRect = RectF()
    private val inputConn = GuestInputConnection(this, dispatcher)
    private var imeKind = AvfImeKind.TEXT
    private var imeAction = AvfImeAction.DONE
    private var imeInsetBottomPx = 0
    private var focusedFieldBottomGuestY = 0
    private var pendingViewportTask: Runnable? = null

    private val gestureHandler = GuestTouchGestureHandler(
        view = this,
        mainHandler = mainHandler,
        density = resources.displayMetrics.density,
        dispatcher = dispatcher,
        mapToGuest = ::mapViewPointToGuest,
        mapDeltaToGuest = ::mapViewDeltaToGuest,
        onToggleConsole = onToggleConsole,
    )

    init {
        isFocusable = true
        isFocusableInTouchMode = true
        isClickable = true
    }

    fun updateImeConfig(kind: AvfImeKind, action: AvfImeAction, fieldY: Int, fieldH: Int) {
        imeKind = kind
        imeAction = action
        focusedFieldBottomGuestY = fieldY + fieldH
        invalidate()
    }

    fun setImeInsetBottom(insetPx: Int) {
        if (imeInsetBottomPx != insetPx) {
            imeInsetBottomPx = insetPx.coerceAtLeast(0)
            invalidate()
        }
    }

    override fun onCheckIsTextEditor(): Boolean = true

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection {
        inputConn.configureEditorInfo(outAttrs, imeKind, imeAction)
        return inputConn
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (w <= 0 || h <= 0) {
            return
        }
        pendingViewportTask?.let { mainHandler.removeCallbacks(it) }
        val task = Runnable {
            val (gw, gh) = AvfProtocol.computeAdaptiveViewport(w, h)
            onViewportChanged(gw, gh)
        }
        pendingViewportTask = task
        mainHandler.postDelayed(task, VIEWPORT_DEBOUNCE_MS)
    }

    private fun computeVerticalPanPx(drawH: Float, fbH: Int): Float {
        if (imeInsetBottomPx <= 0 || focusedFieldBottomGuestY <= 0 || fbH <= 0) {
            return 0f
        }
        val visibleBottom = (height - imeInsetBottomPx).toFloat()
        val fieldBottomOnScreen = (focusedFieldBottomGuestY.toFloat() / fbH.toFloat()) * drawH
        val marginPx = 18f * resources.displayMetrics.density
        val overflow = (fieldBottomOnScreen + marginPx) - visibleBottom
        return overflow.coerceIn(0f, imeInsetBottomPx.toFloat())
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        if (width <= 0 || height <= 0) {
            return
        }
        synchronized(bitmapLock) {
            val bmp = bitmapProvider()
            val bw = bmp.width.coerceAtLeast(1)
            val bh = bmp.height.coerceAtLeast(1)
            srcRect.set(0, 0, bw, bh)
            val panY = computeVerticalPanPx(height.toFloat(), bh)
            // Aspect ratio is matched dynamically via SET_VIEWPORT, so edge-to-edge fill has <0.8% distortion.
            dstRect.set(0f, -panY, width.toFloat(), height.toFloat() - panY)
            if (panY > 0f) {
                canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), bgPaint)
            }
            canvas.drawBitmap(bmp, srcRect, dstRect, paint)
        }
    }

    private fun mapViewPointToGuest(vx: Float, vy: Float): Pair<Int, Int> {
        val (bw, bh) = synchronized(bitmapLock) {
            val bmp = bitmapProvider()
            bmp.width.coerceAtLeast(1) to bmp.height.coerceAtLeast(1)
        }
        val dw = dstRect.width().takeIf { it > 1f } ?: width.toFloat().coerceAtLeast(1f)
        val dh = dstRect.height().takeIf { it > 1f } ?: height.toFloat().coerceAtLeast(1f)
        val gx = (((vx - dstRect.left) / dw) * bw).toInt().coerceIn(0, bw - 1)
        val gy = (((vy - dstRect.top) / dh) * bh).toInt().coerceIn(0, bh - 1)
        return gx to gy
    }

    private fun mapViewDeltaToGuest(dvx: Float, dvy: Float): Pair<Float, Float> {
        val (bw, bh) = synchronized(bitmapLock) {
            val bmp = bitmapProvider()
            bmp.width.coerceAtLeast(1) to bmp.height.coerceAtLeast(1)
        }
        val dw = dstRect.width().takeIf { it > 1f } ?: width.toFloat().coerceAtLeast(1f)
        val dh = dstRect.height().takeIf { it > 1f } ?: height.toFloat().coerceAtLeast(1f)
        return (dvx / dw) * bw to (dvy / dh) * bh
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (event.actionMasked == MotionEvent.ACTION_DOWN && !isFocused) {
            requestFocus()
        }
        return gestureHandler.onTouchEvent(event) || super.onTouchEvent(event)
    }

    override fun onGenericMotionEvent(event: MotionEvent): Boolean {
        return gestureHandler.onGenericMotionEvent(event) || super.onGenericMotionEvent(event)
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        return AndroidKeyTranslator.dispatchKeyEvent(event, dispatcher) || super.onKeyDown(keyCode, event)
    }

    override fun onKeyUp(keyCode: Int, event: KeyEvent): Boolean {
        return AndroidKeyTranslator.dispatchKeyEvent(event, dispatcher) || super.onKeyUp(keyCode, event)
    }

    override fun onKeyMultiple(keyCode: Int, repeatCount: Int, event: KeyEvent): Boolean {
        return AndroidKeyTranslator.dispatchKeyEvent(event, dispatcher) ||
            super.onKeyMultiple(keyCode, repeatCount, event)
    }

    override fun performClick(): Boolean = super.performClick()
}

class HrOsFoldActivity : Activity() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val running = AtomicBoolean(false)
    private val txSeq = AtomicInteger(1)
    private val writeLock = Any()
    private val bitmapLock = Any()

    private var fbWidth: Int = AvfProtocol.DESKTOP_WIDTH
    private var fbHeight: Int = AvfProtocol.DESKTOP_HEIGHT
    private var argbPixels = IntArray(fbWidth * fbHeight)
    private lateinit var desktopBitmap: Bitmap
    private lateinit var desktopView: DesktopCanvasView
    private lateinit var consoleOverlay: LinearLayout
    private lateinit var consoleTitleView: TextView
    private lateinit var terminalView: TextView
    private lateinit var terminalScroll: ScrollView
    private lateinit var consoleInput: EditText
    private lateinit var dispatcher: OrderedHidDispatcher

    private var consoleVisible: Boolean = false
    private var softImeVisible: Boolean = false
    private var lastRequestedViewport: Pair<Int, Int>? = null
    @Volatile
    private var lastSyncedClipboard: String = ""
    private val terminalBuffer = StringBuilder()
    private val androidClipListener = AndroidClipboardManager.OnPrimaryClipChangedListener {
        pushAndroidClipboardToBridge()
    }

    @Volatile
    private var bridgeToken: String = ""

    @Volatile
    private var bridgePort: Int = AvfProtocol.DEFAULT_LOOPBACK_PORT

    @Volatile
    private var activeSocket: Socket? = null

    @Volatile
    private var activeOut: OutputStream? = null

    private var networkThread: Thread? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        configureImmersiveFullscreenWindow()
        loadConnectionParams(intent)

        desktopBitmap = Bitmap.createBitmap(fbWidth, fbHeight, Bitmap.Config.ARGB_8888)
        desktopBitmap.eraseColor(COL_BG_COBALT_BACKDROP)
        dispatcher = OrderedHidDispatcher(::writeHidFrameBlocking)

        setContentView(buildRootView())
        applyImmersiveSystemBars()
        val cm = getSystemService(CLIPBOARD_SERVICE) as? AndroidClipboardManager
        cm?.addPrimaryClipChangedListener(androidClipListener)
    }

    override fun onDestroy() {
        super.onDestroy()
        val cm = getSystemService(CLIPBOARD_SERVICE) as? AndroidClipboardManager
        cm?.removePrimaryClipChangedListener(androidClipListener)
        dispatcher.shutdown()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            applyImmersiveSystemBars()
            pushAndroidClipboardToBridge()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        loadConnectionParams(intent)
        reconnectNow()
    }

    override fun onStart() {
        super.onStart()
        running.set(true)
        startClientLoop()
    }

    override fun onStop() {
        super.onStop()
        running.set(false)
        closeActiveSocket()
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        applyImmersiveSystemBars()
        if (hasHardwareKeyboard(newConfig) && softImeVisible) {
            setSoftKeyboardVisible(false)
        }
    }

    private fun configureImmersiveFullscreenWindow() {
        window.isNavigationBarContrastEnforced = false
        window.attributes = window.attributes.apply {
            layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
        }
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
    }

    private fun applyImmersiveSystemBars() {
        val controller = window.insetsController ?: return
        controller.systemBarsBehavior = WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        controller.hide(WindowInsets.Type.systemBars())
    }

    private fun hasHardwareKeyboard(cfg: Configuration): Boolean {
        return cfg.keyboard != Configuration.KEYBOARD_NOKEYS &&
            cfg.hardKeyboardHidden == Configuration.HARDKEYBOARDHIDDEN_NO
    }

    private fun dp(value: Int): Int {
        return TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics,
        ).toInt()
    }

    private fun roundedBg(color: Int, radiusDp: Int): GradientDrawable {
        return GradientDrawable().apply {
            setColor(color)
            cornerRadius = dp(radiusDp).toFloat()
        }
    }

    private fun loadConnectionParams(src: Intent?) {
        val prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
        val intentToken = src?.getStringExtra(AvfProtocol.EXTRA_TOKEN)
        val intentPort = src?.getIntExtra(AvfProtocol.EXTRA_PORT, -1) ?: -1
        if (!intentToken.isNullOrEmpty()) {
            bridgeToken = intentToken
            prefs.edit().putString(KEY_TOKEN, intentToken).apply()
        } else {
            bridgeToken = prefs.getString(KEY_TOKEN, "").orEmpty()
        }
        if (intentPort in 1..65535) {
            bridgePort = intentPort
            prefs.edit().putInt(KEY_PORT, intentPort).apply()
        } else {
            bridgePort = prefs.getInt(KEY_PORT, AvfProtocol.DEFAULT_LOOPBACK_PORT)
        }
    }

    private fun buildRootView(): View {
        val root = FrameLayout(this).apply {
            setBackgroundColor(COL_BG_COBALT_BACKDROP)
            setOnApplyWindowInsetsListener { _, insets ->
                val imeBottom = insets.getInsets(WindowInsets.Type.ime()).bottom
                softImeVisible = imeBottom > 0
                desktopView.setImeInsetBottom(imeBottom)
                if (!softImeVisible) {
                    applyImmersiveSystemBars()
                }
                insets
            }
        }

        desktopView = DesktopCanvasView(
            context = this,
            mainHandler = mainHandler,
            bitmapLock = bitmapLock,
            bitmapProvider = { desktopBitmap },
            dispatcher = dispatcher,
            onViewportChanged = ::requestGuestViewport,
            onToggleConsole = ::toggleConsoleOverlay,
        ).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
        }
        root.addView(desktopView)

        // Optional serial console drawer: completely hidden unless summoned via 3-finger swipe down.
        consoleOverlay = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg(COL_CONSOLE_PANEL, 8)
            setPadding(dp(8), dp(8), dp(8), dp(8))
            visibility = View.GONE
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(260),
                Gravity.TOP,
            ).apply {
                setMargins(dp(12), dp(24), dp(12), dp(12))
            }
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = roundedBg(COL_CONSOLE_HEADER, 4)
            setPadding(dp(10), dp(6), dp(8), dp(6))
        }
        consoleTitleView = TextView(this).apply {
            text = TERM_HEADER_PREFIX
            setTextColor(COL_TEXT_WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = Typeface.DEFAULT_BOLD
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val hideBtn = Button(this).apply {
            text = BTN_CLOSE_CONSOLE
            isAllCaps = false
            setTextColor(COL_TEXT_WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            background = roundedBg(Color.TRANSPARENT, 4)
            minHeight = 0
            minimumHeight = 0
            minWidth = 0
            minimumWidth = 0
            setPadding(dp(8), dp(3), dp(8), dp(3))
            setOnClickListener { toggleConsoleOverlay() }
        }
        header.addView(consoleTitleView)
        header.addView(hideBtn)
        consoleOverlay.addView(header)

        terminalScroll = ScrollView(this).apply {
            background = roundedBg(COL_CONSOLE_WELL, 4)
            setPadding(dp(8), dp(6), dp(8), dp(6))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f,
            ).apply {
                topMargin = dp(6)
            }
        }
        terminalView = TextView(this).apply {
            text = TERM_INIT_TEXT
            setTextColor(COL_CONSOLE_TEXT)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f)
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
        }
        terminalScroll.addView(terminalView)
        consoleOverlay.addView(terminalScroll)

        consoleInput = EditText(this).apply {
            hint = HINT_CONSOLE_CMD
            setHintTextColor(COL_TEXT_HINT)
            setTextColor(COL_TEXT_WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = Typeface.MONOSPACE
            background = roundedBg(COL_CONSOLE_WELL, 4)
            setPadding(dp(8), dp(6), dp(8), dp(6))
            isSingleLine = true
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = EditorInfo.IME_ACTION_SEND
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply {
                topMargin = dp(6)
            }
            setOnEditorActionListener { _, actionId, event ->
                val isEnter = event != null && event.keyCode == KeyEvent.KEYCODE_ENTER &&
                    event.action == KeyEvent.ACTION_DOWN
                if (actionId == EditorInfo.IME_ACTION_SEND || isEnter) {
                    val cmd = consoleInput.text.toString().trim()
                    if (cmd.isNotEmpty()) {
                        consoleInput.setText("")
                        val bytes = "$cmd\n".toByteArray(StandardCharsets.UTF_8)
                        dispatcher.enqueue(AvfProtocol.buildHidPayload(AvfHidKind.COMMAND_LINE, extra = bytes))
                    }
                    true
                } else {
                    false
                }
            }
        }
        consoleOverlay.addView(consoleInput)
        root.addView(consoleOverlay)
        return root
    }

    private fun toggleConsoleOverlay() {
        consoleVisible = !consoleVisible
        consoleOverlay.visibility = if (consoleVisible) View.VISIBLE else View.GONE
        if (consoleVisible) {
            terminalView.text = if (terminalBuffer.isEmpty()) {
                TERM_INIT_TEXT
            } else {
                terminalBuffer.toString()
            }
            terminalScroll.post { terminalScroll.fullScroll(View.FOCUS_DOWN) }
        } else {
            desktopView.requestFocus()
            applyImmersiveSystemBars()
        }
    }

    private fun requestGuestViewport(gw: Int, gh: Int) {
        val pair = gw to gh
        if (lastRequestedViewport == pair && activeOut != null) {
            return
        }
        lastRequestedViewport = pair
        if (activeOut != null) {
            dispatcher.enqueue(AvfProtocol.buildHidPayload(AvfHidKind.SET_VIEWPORT, x = gw, y = gh))
        }
    }

    private fun handleGuestImeState(state: AvfProtocol.ImeState) {
        mainHandler.post {
            desktopView.updateImeConfig(state.kind, state.action, state.fieldY, state.fieldH)
            if (state.manualToggle) {
                setSoftKeyboardVisible(!softImeVisible)
                return@post
            }
            if (state.active) {
                if (!hasHardwareKeyboard(resources.configuration)) {
                    setSoftKeyboardVisible(true)
                }
            } else {
                setSoftKeyboardVisible(false)
            }
        }
    }

    private fun setSoftKeyboardVisible(show: Boolean) {
        val imm = getSystemService(INPUT_METHOD_SERVICE) as? InputMethodManager ?: return
        if (show) {
            desktopView.requestFocus()
            imm.restartInput(desktopView)
            imm.showSoftInput(desktopView, InputMethodManager.SHOW_IMPLICIT)
            window.insetsController?.show(WindowInsets.Type.ime())
        } else {
            imm.hideSoftInputFromWindow(desktopView.windowToken, 0)
            window.insetsController?.hide(WindowInsets.Type.ime())
            applyImmersiveSystemBars()
        }
    }

    private fun pushAndroidClipboardToBridge() {
        val cm = getSystemService(CLIPBOARD_SERVICE) as? AndroidClipboardManager ?: return
        val clip = cm.primaryClip ?: return
        if (clip.itemCount <= 0) {
            return
        }
        val text = clip.getItemAt(0).coerceToText(this)?.toString().orEmpty()
        if (text.isEmpty() || text == lastSyncedClipboard) {
            return
        }
        lastSyncedClipboard = text
        val payload = text.toByteArray(StandardCharsets.UTF_8)
        val out = activeOut ?: return
        val t = Thread {
            synchronized(writeLock) {
                try {
                    AvfProtocol.writeChunkedFrames(
                        out = out,
                        channelId = AvfChannel.CLIPBOARD.id,
                        nextSeq = txSeq::getAndIncrement,
                        headerPrefix = ByteArray(0),
                        body = payload,
                    )
                } catch (err: IOException) {
                    Log.w(LOG_TAG, "Failed syncing clipboard to bridge: ${err.message}")
                }
            }
        }
        t.isDaemon = true
        t.start()
    }

    private fun applyGuestClipboardToAndroid(payload: ByteArray) {
        val text = String(payload, StandardCharsets.UTF_8)
        if (text == lastSyncedClipboard) {
            return
        }
        lastSyncedClipboard = text
        mainHandler.post {
            val cm = getSystemService(CLIPBOARD_SERVICE) as? AndroidClipboardManager ?: return@post
            cm.setPrimaryClip(ClipData.newPlainText("HR-OS", text))
        }
    }

    private fun writeHidFrameBlocking(payload: ByteArray) {
        val out = activeOut ?: return
        synchronized(writeLock) {
            try {
                AvfProtocol.writeFrame(out, AvfChannel.HID_INPUT, txSeq.getAndIncrement(), payload)
            } catch (err: IOException) {
                Log.w(LOG_TAG, "Failed sending HID packet: ${err.message}")
            }
        }
    }

    private fun reconnectNow() {
        closeActiveSocket()
    }

    private fun closeActiveSocket() {
        val s = activeSocket
        activeSocket = null
        activeOut = null
        if (s != null) {
            try {
                s.close()
            } catch (err: IOException) {
                Log.w(LOG_TAG, "Socket close warning: ${err.message}")
            }
        }
    }

    private fun ensureFramebufferSizeLocked(newW: Int, newH: Int) {
        if (newW == fbWidth && newH == fbHeight && argbPixels.size >= newW * newH) {
            return
        }
        fbWidth = newW
        fbHeight = newH
        argbPixels = IntArray(newW * newH)
        desktopBitmap = Bitmap.createBitmap(newW, newH, Bitmap.Config.ARGB_8888)
        desktopBitmap.eraseColor(COL_BG_COBALT_BACKDROP)
    }

    private fun startClientLoop() {
        val existing = networkThread
        if (existing != null && existing.isAlive) {
            return
        }
        val t = Thread {
            while (running.get()) {
                val tok = bridgeToken
                if (tok.isEmpty()) {
                    sleepReconnectOrBreak()
                    continue
                }
                try {
                    val sock = Socket()
                    sock.tcpNoDelay = true
                    sock.connect(
                        InetSocketAddress(AvfProtocol.DEFAULT_LOOPBACK_HOST, bridgePort),
                        SOCKET_CONNECT_TIMEOUT_MS,
                    )
                    activeSocket = sock
                    val out = sock.getOutputStream()
                    out.write("${AvfProtocol.AUTH_PREFIX}$tok\n".toByteArray(StandardCharsets.UTF_8))
                    out.flush()

                    val input = BufferedInputStream(sock.getInputStream(), SOCKET_BUFFER_BYTES)
                    val ack = readLineAscii(input)
                    if (ack != AvfProtocol.AUTH_OK_WORD) {
                        sock.close()
                        sleepReconnectOrBreak()
                        continue
                    }
                    activeOut = out
                    mainHandler.post {
                        val w = desktopView.width
                        val h = desktopView.height
                        if (w > 0 && h > 0) {
                            val (gw, gh) = AvfProtocol.computeAdaptiveViewport(w, h)
                            lastRequestedViewport = null
                            requestGuestViewport(gw, gh)
                        }
                        pushAndroidClipboardToBridge()
                    }

                    val pendingConsole = ByteArrayOutputStream()
                    val pendingClipboard = ByteArrayOutputStream()
                    while (running.get()) {
                        val frame = AvfProtocol.readFrame(input) ?: break
                        when (AvfChannel.fromId(frame.channel)) {
                            AvfChannel.CONSOLE -> {
                                val hasMore = (frame.flags and AvfProtocol.FRAME_FLAG_MORE) != 0
                                if (!hasMore && pendingConsole.size() == 0) {
                                    appendConsole(frame.payload)
                                } else {
                                    pendingConsole.write(frame.payload)
                                    if (!hasMore) {
                                        val fullConsole = pendingConsole.toByteArray()
                                        pendingConsole.reset()
                                        appendConsole(fullConsole)
                                    }
                                }
                            }
                            AvfChannel.FB_RECT -> {
                                val updated = synchronized(bitmapLock) {
                                    val dims = AvfProtocol.peekFbDimensions(frame.payload)
                                    if (dims != null) {
                                        ensureFramebufferSizeLocked(dims.first, dims.second)
                                    }
                                    val bounds = AvfProtocol.decodeFbRectWithBounds(
                                        frame.payload,
                                        argbPixels,
                                        fbWidth,
                                        fbHeight,
                                    )
                                    if (bounds != null && bounds.width > 0 && bounds.height > 0) {
                                        desktopBitmap.setPixels(
                                            argbPixels,
                                            bounds.y * fbWidth + bounds.x,
                                            fbWidth,
                                            bounds.x,
                                            bounds.y,
                                            bounds.width,
                                            bounds.height,
                                        )
                                        true
                                    } else {
                                        false
                                    }
                                }
                                if (updated) {
                                    desktopView.postInvalidate()
                                }
                            }
                            AvfChannel.IME_STATE -> {
                                val state = AvfProtocol.decodeImeState(frame.payload)
                                if (state != null) {
                                    handleGuestImeState(state)
                                }
                            }
                            AvfChannel.CLIPBOARD -> {
                                val hasMore = (frame.flags and AvfProtocol.FRAME_FLAG_MORE) != 0
                                if (!hasMore && pendingClipboard.size() == 0) {
                                    applyGuestClipboardToAndroid(frame.payload)
                                } else {
                                    pendingClipboard.write(frame.payload)
                                    if (!hasMore) {
                                        val fullClip = pendingClipboard.toByteArray()
                                        pendingClipboard.reset()
                                        applyGuestClipboardToAndroid(fullClip)
                                    }
                                }
                            }
                            AvfChannel.TELEMETRY -> {
                                val tel = AvfProtocol.decodeTelemetry(frame.payload)
                                if (tel != null) {
                                    val summary =
                                        "$TERM_HEADER_PREFIX · CID ${tel.guestCid} · ${fbWidth}x${fbHeight} · FRM ${tel.framesSent}"
                                    mainHandler.post { consoleTitleView.text = summary }
                                }
                            }
                            AvfChannel.HID_INPUT, AvfChannel.NET_REQ, AvfChannel.NET_RESP, null -> {}
                        }
                    }
                } catch (err: IOException) {
                    if (running.get()) {
                        Log.w(LOG_TAG, "Bridge connection interrupted: ${err.message}")
                    }
                } finally {
                    closeActiveSocket()
                    if (running.get() && !sleepReconnectOrBreak()) {
                        break
                    }
                }
            }
        }
        t.isDaemon = true
        t.name = "hros-fold-bridge-client"
        networkThread = t
        t.start()
    }

    private fun sleepReconnectOrBreak(): Boolean {
        return try {
            Thread.sleep(RECONNECT_DELAY_MS)
            true
        } catch (err: InterruptedException) {
            Log.d(LOG_TAG, "Client reconnect sleep interrupted: ${err.message}")
            Thread.currentThread().interrupt()
            false
        }
    }

    private fun readLineAscii(input: BufferedInputStream): String? {
        val out = ByteArrayOutputStream()
        while (out.size() < MAX_ACK_LINE_BYTES) {
            val b = input.read()
            if (b < 0) {
                return null
            }
            if (b == ASCII_NEWLINE) {
                return out.toString(StandardCharsets.UTF_8.name()).trimEnd('\r')
            }
            out.write(b)
        }
        return null
    }

    private fun appendConsole(bytes: ByteArray) {
        val chunk = String(bytes, StandardCharsets.UTF_8).replace("\r", "")
        mainHandler.post {
            terminalBuffer.append(chunk)
            val trimmed = if (terminalBuffer.length > MAX_TERMINAL_SCROLLBACK_CHARS) {
                terminalBuffer.delete(0, terminalBuffer.length - (MAX_TERMINAL_SCROLLBACK_CHARS * 3 / 4))
                true
            } else {
                false
            }
            if (consoleVisible) {
                if (trimmed) {
                    terminalView.text = terminalBuffer.toString()
                } else {
                    terminalView.append(chunk)
                }
                terminalScroll.post { terminalScroll.fullScroll(View.FOCUS_DOWN) }
            }
        }
    }
}
