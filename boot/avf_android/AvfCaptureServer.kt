package dev.hros.avf

import android.graphics.Bitmap
import android.os.Build
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONObject

private const val CAPTURE_SERVER_BACKLOG = 8
private const val CAPTURE_THREAD_NAME = "avf-capture-http"
private const val CAPTURE_CLIENT_TIMEOUT_MS = 5000
private const val LIVE_FRAME_FRESH_MS = 500L
private const val MAX_HTTP_REQ_HEADER_BYTES = 8192
private const val PNG_QUALITY_LOSSLESS = 100

private const val ROUTE_SCREENSHOT = "/screenshot.png"
private const val ROUTE_STATUS = "/status.json"
private const val ROUTE_CONSOLE = "/console.txt"
private const val ROUTE_HID_CLICK = "/hid/click"
private const val ROUTE_HID_KEY = "/hid/key"
private const val ROUTE_HID_TEXT = "/hid/text"

private const val QUERY_TOKEN = "token"
private const val QUERY_X = "x"
private const val QUERY_Y = "y"
private const val QUERY_CODE = "code"
private const val QUERY_TEXT = "text"
private const val QUERY_REFRESH = "refresh"
private const val AUTH_HEADER_PREFIX = "authorization: bearer "

private const val MIME_PNG = "image/png"
private const val MIME_JSON = "application/json; charset=utf-8"
private const val MIME_TEXT = "text/plain; charset=utf-8"

internal data class AvfCaptureSnapshot(
    val width: Int,
    val height: Int,
    val hasDesktopPixels: Boolean,
    val pixelsCopy: IntArray,
    val guestCid: Int,
    val memoryMib: Int,
    val numCpus: Int,
    val matchHostCpus: Boolean,
    val hugePages: Boolean,
    val boostUclamp: Boolean,
    val fbRectsReceived: Long,
    val fbBytesReceived: Long,
    val fullFramesEstimated: Double,
    val uptimeMs: Long,
    val lastFrameAgeMs: Long,
    val consoleText: String,
)

internal interface AvfCaptureBackend {
    fun snapshotFramebuffer(includePixels: Boolean, includeConsole: Boolean): AvfCaptureSnapshot
    fun requestFullFrameRefresh()
    fun injectPointerClick(x: Int, y: Int)
    fun injectScancode(scancode: Int)
    fun injectTextLine(text: String)
}

/**
 * Token-authenticated local Android HTTP server (`127.0.0.1:<capturePort>`) exposing lossless
 * PNG screen capture (`GET /screenshot.png`), real-time guest/VMM performance telemetry
 * (`GET /status.json`), guest serial console (`GET /console.txt`), and HID injection
 * (`POST /hid/{click,key,text}`) directly from the HR-OS `virtio-vsock` framebuffer driver.
 */
internal class AvfCaptureServer(
    private val listenPort: Int,
    expectedTokenStr: String,
    private val running: AtomicBoolean,
    private val backend: AvfCaptureBackend,
) {
    private val expectedToken = expectedTokenStr.toByteArray(StandardCharsets.UTF_8)
    private var serverSocket: ServerSocket? = null

    fun start(): ServerSocket {
        val server = ServerSocket(
            listenPort,
            CAPTURE_SERVER_BACKLOG,
            InetAddress.getByName(AvfProtocol.DEFAULT_LOOPBACK_HOST),
        )
        serverSocket = server
        val acceptThread = Thread {
            while (running.get()) {
                val client = try {
                    server.accept()
                } catch (err: IOException) {
                    if (running.get()) {
                        System.err.println("[AvfCapture] accept ended: ${err.message}")
                    }
                    break
                }
                val worker = Thread { handleHttpClient(client) }
                worker.isDaemon = true
                worker.start()
            }
        }
        acceptThread.isDaemon = true
        acceptThread.name = CAPTURE_THREAD_NAME
        acceptThread.start()
        return server
    }

    fun close() {
        val srv = serverSocket ?: return
        try {
            srv.close()
        } catch (err: IOException) {
            System.err.println("[AvfCapture] close note: ${err.message}")
        }
    }

    private fun readHttpHeaders(input: BufferedInputStream): List<String>? {
        val raw = ByteArrayOutputStream()
        var state = 0
        while (raw.size() < MAX_HTTP_REQ_HEADER_BYTES) {
            val b = input.read()
            if (b < 0) {
                return if (raw.size() == 0) null else raw.toString(StandardCharsets.UTF_8.name()).split("\r\n")
            }
            raw.write(b)
            state = when {
                state == 0 && b == '\r'.code -> 1
                state == 1 && b == '\n'.code -> 2
                state == 2 && b == '\r'.code -> 3
                state == 3 && b == '\n'.code -> return raw.toString(StandardCharsets.UTF_8.name()).split("\r\n")
                else -> 0
            }
        }
        return null
    }

    private fun parseQuery(rawQuery: String): Map<String, String> {
        if (rawQuery.isEmpty()) {
            return emptyMap()
        }
        val out = LinkedHashMap<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            val k = URLDecoder.decode(if (eq >= 0) pair.substring(0, eq) else pair, StandardCharsets.UTF_8.name())
            val v = URLDecoder.decode(if (eq >= 0) pair.substring(eq + 1) else "", StandardCharsets.UTF_8.name())
            if (!out.containsKey(k)) {
                out[k] = v
            }
        }
        return out
    }

    private fun isAuthorized(headers: List<String>, query: Map<String, String>): Boolean {
        var candidate = query[QUERY_TOKEN].orEmpty()
        if (candidate.isEmpty()) {
            for (line in headers.drop(1)) {
                if (line.lowercase().startsWith(AUTH_HEADER_PREFIX)) {
                    candidate = line.substring(AUTH_HEADER_PREFIX.length).trim()
                    break
                }
            }
        }
        if (candidate.isEmpty()) {
            return false
        }
        return MessageDigest.isEqual(expectedToken, candidate.toByteArray(StandardCharsets.UTF_8))
    }

    private fun writeHttpResponse(
        out: OutputStream,
        statusCode: Int,
        statusText: String,
        contentType: String,
        body: ByteArray,
        extraHeaders: Map<String, String> = emptyMap(),
    ) {
        val headerText = buildString {
            append("HTTP/1.1 ").append(statusCode).append(' ').append(statusText).append("\r\n")
            append("Content-Type: ").append(contentType).append("\r\n")
            append("Content-Length: ").append(body.size).append("\r\n")
            append("Cache-Control: no-store\r\n")
            for ((k, v) in extraHeaders) {
                append(k).append(": ").append(v).append("\r\n")
            }
            append("Connection: close\r\n\r\n")
        }
        out.write(headerText.toByteArray(StandardCharsets.US_ASCII))
        out.write(body)
        out.flush()
    }

    private fun encodeArgbToPng(pixels: IntArray, width: Int, height: Int): ByteArray {
        val bmp = Bitmap.createBitmap(pixels, width, height, Bitmap.Config.ARGB_8888)
        return try {
            val out = ByteArrayOutputStream(width * height / 2)
            val ok = bmp.compress(Bitmap.CompressFormat.PNG, PNG_QUALITY_LOSSLESS, out)
            if (!ok) {
                throw IOException("Bitmap.compress(PNG) returned false")
            }
            out.toByteArray()
        } finally {
            bmp.recycle()
        }
    }

    private fun handleHttpClient(sock: Socket) {
        try {
            sock.soTimeout = CAPTURE_CLIENT_TIMEOUT_MS
            val input = BufferedInputStream(sock.getInputStream())
            val out = sock.getOutputStream()
            val lines = readHttpHeaders(input) ?: return
            val reqParts = lines.firstOrNull().orEmpty().split(' ')
            if (reqParts.size < 2) {
                writeHttpResponse(out, 400, "Bad Request", MIME_TEXT, "Bad Request\n".toByteArray())
                return
            }
            val method = reqParts[0].uppercase()
            val target = reqParts[1]
            val qIdx = target.indexOf('?')
            val path = if (qIdx >= 0) target.substring(0, qIdx) else target
            val query = try {
                parseQuery(if (qIdx >= 0) target.substring(qIdx + 1) else "")
            } catch (err: IllegalArgumentException) {
                writeHttpResponse(
                    out,
                    400,
                    "Bad Request",
                    MIME_TEXT,
                    "Invalid query encoding: ${err.message}\n".toByteArray(StandardCharsets.UTF_8),
                )
                return
            }
            if (!isAuthorized(lines, query)) {
                writeHttpResponse(out, 403, "Forbidden", MIME_TEXT, "Forbidden\n".toByteArray())
                return
            }

            when {
                method == "GET" && path == ROUTE_SCREENSHOT -> {
                    if (query[QUERY_REFRESH] == "1") {
                        val pre = backend.snapshotFramebuffer(includePixels = false, includeConsole = false)
                        if (!pre.hasDesktopPixels || pre.lastFrameAgeMs < 0L || pre.lastFrameAgeMs > LIVE_FRAME_FRESH_MS) {
                            backend.requestFullFrameRefresh()
                            Thread.sleep(80L)
                        }
                    }
                    val snap = backend.snapshotFramebuffer(includePixels = true, includeConsole = false)
                    val pngBytes = encodeArgbToPng(snap.pixelsCopy, snap.width, snap.height)
                    writeHttpResponse(
                        out,
                        200,
                        "OK",
                        MIME_PNG,
                        pngBytes,
                        mapOf(
                            "X-HROS-Cid" to snap.guestCid.toString(),
                            "X-HROS-Width" to snap.width.toString(),
                            "X-HROS-Height" to snap.height.toString(),
                            "X-HROS-Fb-Rects" to snap.fbRectsReceived.toString(),
                            "X-HROS-Has-Pixels" to snap.hasDesktopPixels.toString(),
                        ),
                    )
                }
                method == "GET" && path == ROUTE_STATUS -> {
                    val snap = backend.snapshotFramebuffer(includePixels = false, includeConsole = false)
                    val json = JSONObject()
                        .put("guestCid", snap.guestCid)
                        .put("androidRelease", Build.VERSION.RELEASE)
                        .put("androidSdk", Build.VERSION.SDK_INT)
                        .put("width", snap.width)
                        .put("height", snap.height)
                        .put("hasDesktopPixels", snap.hasDesktopPixels)
                        .put("memoryMib", snap.memoryMib)
                        .put("numCpus", snap.numCpus)
                        .put("matchHostCpus", snap.matchHostCpus)
                        .put("hugePages", snap.hugePages)
                        .put("boostUclamp", snap.boostUclamp)
                        .put("fbRectsReceived", snap.fbRectsReceived)
                        .put("fbBytesReceived", snap.fbBytesReceived)
                        .put("fullFramesEstimated", snap.fullFramesEstimated)
                        .put("uptimeMs", snap.uptimeMs)
                        .put("lastFrameAgeMs", snap.lastFrameAgeMs)
                        .toString()
                    writeHttpResponse(out, 200, "OK", MIME_JSON, json.toByteArray(StandardCharsets.UTF_8))
                }
                method == "GET" && path == ROUTE_CONSOLE -> {
                    val snap = backend.snapshotFramebuffer(includePixels = false, includeConsole = true)
                    writeHttpResponse(out, 200, "OK", MIME_TEXT, snap.consoleText.toByteArray(StandardCharsets.UTF_8))
                }
                method == "POST" && path == ROUTE_HID_CLICK -> {
                    val snap = backend.snapshotFramebuffer(includePixels = false, includeConsole = false)
                    val maxX = (snap.width - 1).coerceAtLeast(0)
                    val maxY = (snap.height - 1).coerceAtLeast(0)
                    val x = query[QUERY_X]?.toIntOrNull()?.coerceIn(0, maxX) ?: 0
                    val y = query[QUERY_Y]?.toIntOrNull()?.coerceIn(0, maxY) ?: 0
                    backend.injectPointerClick(x, y)
                    writeHttpResponse(out, 200, "OK", MIME_JSON, "{\"ok\":true}".toByteArray(StandardCharsets.UTF_8))
                }
                method == "POST" && path == ROUTE_HID_KEY -> {
                    val code = query[QUERY_CODE]?.toIntOrNull() ?: 0
                    if (code > 0) backend.injectScancode(code)
                    writeHttpResponse(out, 200, "OK", MIME_JSON, "{\"ok\":true}".toByteArray(StandardCharsets.UTF_8))
                }
                method == "POST" && path == ROUTE_HID_TEXT -> {
                    val txt = query[QUERY_TEXT].orEmpty()
                    if (txt.isNotEmpty()) backend.injectTextLine(txt)
                    writeHttpResponse(out, 200, "OK", MIME_JSON, "{\"ok\":true}".toByteArray(StandardCharsets.UTF_8))
                }
                else -> writeHttpResponse(out, 404, "Not Found", MIME_TEXT, "Not Found\n".toByteArray())
            }
        } catch (err: IOException) {
            if (running.get()) {
                System.err.println("[AvfCapture] client error: ${err.message}")
            }
        } finally {
            try {
                sock.close()
            } catch (err: IOException) {
                System.err.println("[AvfCapture] socket close note: ${err.message}")
            }
        }
    }
}
