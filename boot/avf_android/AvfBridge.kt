package dev.hros.avf

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.TimeZone
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import org.json.JSONObject

private const val DEFAULT_MEMORY_MIB = 2016
private const val DEFAULT_NUM_CPUS = 4

private const val FLAG_KERNEL = "--kernel"
private const val FLAG_DISK = "--disk"
private const val FLAG_MEMORY_MIB = "--memory-mib"
private const val FLAG_CPUS = "--cpus"
private const val FLAG_MATCH_HOST_CPUS = "--match-host-cpus"
private const val FLAG_PORT = "--port"
private const val FLAG_CAPTURE_PORT = "--capture-port"
private const val FLAG_TOKEN = "--token"
private const val FLAG_LOG_FILE = "--log-file"

private const val THREAD_ACCEPT_NAME = "avf-loopback-accept"
private const val HTTP_TIMEOUT_MS = 10_000
private const val HTTP_MAX_REDIRECTS = 20
private const val TCP_PING_TIMEOUT_MS = 5000
private const val DEFAULT_HTTPS_PORT = 443
private const val AUTH_LINE_MAX_BYTES = 192
private const val NET_REQ_HEADER_BYTES = 4
private const val TOKEN_BYTES = 32
private const val SERVER_BACKLOG = 8
private const val CONSOLE_HISTORY_MAX_BYTES = 4 * 1024 * 1024
private const val MAX_HTTP_RESPONSE_BYTES = 64 * 1024 * 1024
private const val MAX_PENDING_NET_REQS = 64
private const val MAX_NET_REQ_BYTES = 16 * 1024 * 1024

private const val HTTP_STATUS_OK = 200
private const val HTTP_STATUS_BAD_REQ = 400
private const val HTTP_STATUS_FORBIDDEN = 403
private const val HTTP_STATUS_NOT_FOUND = 404
private const val HTTP_STATUS_PAYLOAD_TOO_LARGE = 413
private const val HTTP_STATUS_TOO_MANY_REQUESTS = 429
private const val HTTP_STATUS_TOO_MANY_REDIRECTS = 310
private const val HTTP_STATUS_INTERNAL_ERR = 500

private const val DEFAULT_EXAMPLE_HOST = "example.com"
private const val SLIRP_GATEWAY_PREFIX = "http://10.0.2.2:18080"
private const val PATH_JSONP_FETCH = "/api/jsonp_fetch"
private const val PATH_PAGE_PROXY = "/api/page_proxy"
private const val PATH_MEDIA_PROXY = "/api/media_proxy"
private const val PATH_IME = "/api/ime"
private const val PATH_CLIPBOARD = "/api/clipboard"
private const val PARAM_URL = "url"
private const val PARAM_CB = "cb"
private const val PARAM_METHOD = "method"
private const val PARAM_CT = "ct"
private const val PARAM_BODY_B64 = "body_b64"
private const val PARAM_SET = "set"
private const val JSON_KEY_TEXT = "text"
private const val CT_JSON_UTF8 = "application/json; charset=utf-8"
private const val PARAM_ACTIVE = "active"
private const val PARAM_KIND = "kind"
private const val PARAM_ACTION = "action"
private const val PARAM_TOGGLE = "toggle"
private const val PARAM_FIELD_Y = "y"
private const val PARAM_FIELD_H = "h"
private const val DEFAULT_JSONP_CB = "__hros_j_0"
private val STRICT_JSONP_CB_RE = Regex("^__hros_j_[0-9]{1,8}$")
private const val CT_JAVASCRIPT_UTF8 = "application/javascript; charset=utf-8"
private const val CT_PLAIN_UTF8 = "text/plain; charset=utf-8"
private const val CT_PNG = "image/png"
private val TRANSPARENT_1X1_PNG = byteArrayOf(
    0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4.toByte(),
    0x89.toByte(), 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
    0x54, 0x78, 0x9C.toByte(), 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4.toByte(), 0x00,
    0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE.toByte(),
    0x42, 0x60, 0x82.toByte(),
)
private const val STATUS_TEXT_OK = "OK"
private const val STATUS_TEXT_BAD_REQ = "Bad Request"
private const val STATUS_TEXT_NOT_FOUND = "Not Found"
private const val JSON_KEY_STATUS = "status"
private const val JSON_KEY_BODY = "body"
private const val DEFAULT_PING_TARGET = "example.com:443"
private const val DEFAULT_FETCH_URL = "https://example.com"
private const val SCHEME_HTTP = "http://"
private const val SCHEME_HTTPS = "https://"
private const val HTTP_METHOD_GET = "GET"
private const val HTTP_METHOD_POST = "POST"
private const val HEADER_USER_AGENT = "User-Agent"
private const val HEADER_ACCEPT = "Accept"
private const val HEADER_CONTENT_TYPE = "Content-Type"
private const val HEADER_LOCATION = "Location"
private const val DEFAULT_POST_CONTENT_TYPE = "application/x-www-form-urlencoded"
private const val USER_AGENT_VALUE = "HR-OS-Servo/1.0 (Android AVF pKVM; ARM64 EL0t)"
private const val ACCEPT_VALUE = "text/html,application/xhtml+xml,text/plain,text/css,*/*"
private const val DEFAULT_CONTENT_TYPE = "text/html; charset=utf-8"

private data class BridgeConfig(
    val kernelPath: String,
    val diskPath: String?,
    val memoryMib: Int,
    val numCpus: Int,
    val matchHostCpus: Boolean,
    val listenPort: Int,
    val capturePort: Int,
    val token: String,
    val logPath: String?,
)

private fun parseArgs(args: Array<String>): BridgeConfig {
    var kernelPath = ""
    var diskPath: String? = null
    var memoryMib = DEFAULT_MEMORY_MIB
    var numCpus = DEFAULT_NUM_CPUS
    var matchHostCpus = false
    var listenPort = AvfProtocol.DEFAULT_LOOPBACK_PORT
    var capturePort = -1
    var token = ""
    var logPath: String? = null
    var idx = 0
    while (idx < args.size) {
        when (args[idx]) {
            FLAG_KERNEL -> {
                idx += 1
                kernelPath = args.getOrNull(idx).orEmpty()
            }
            FLAG_DISK -> {
                idx += 1
                diskPath = args.getOrNull(idx)?.takeIf { it.isNotEmpty() }
            }
            FLAG_MEMORY_MIB -> {
                idx += 1
                memoryMib = args.getOrNull(idx)?.toIntOrNull() ?: DEFAULT_MEMORY_MIB
            }
            FLAG_CPUS -> {
                idx += 1
                numCpus = args.getOrNull(idx)?.toIntOrNull() ?: DEFAULT_NUM_CPUS
            }
            FLAG_MATCH_HOST_CPUS -> {
                matchHostCpus = true
            }
            FLAG_PORT -> {
                idx += 1
                listenPort = args.getOrNull(idx)?.toIntOrNull() ?: AvfProtocol.DEFAULT_LOOPBACK_PORT
            }
            FLAG_CAPTURE_PORT -> {
                idx += 1
                capturePort = args.getOrNull(idx)?.toIntOrNull() ?: 0
            }
            FLAG_TOKEN -> {
                idx += 1
                token = args.getOrNull(idx).orEmpty()
            }
            FLAG_LOG_FILE -> {
                idx += 1
                logPath = args.getOrNull(idx)
            }
            else -> System.err.println("[AvfBridge] ignoring unknown arg: ${args[idx]}")
        }
        idx += 1
    }
    require(kernelPath.isNotEmpty()) { "Missing required --kernel <path>" }
    if (capturePort < 0) {
        capturePort = listenPort + 1
    }
    if (token.isEmpty()) {
        val bytes = ByteArray(TOKEN_BYTES)
        SecureRandom().nextBytes(bytes)
        token = bytes.joinToString(separator = "") { "%02x".format(it) }
    }
    return BridgeConfig(
        kernelPath = kernelPath,
        diskPath = diskPath,
        memoryMib = memoryMib,
        numCpus = numCpus,
        matchHostCpus = matchHostCpus,
        listenPort = listenPort,
        capturePort = capturePort,
        token = token,
        logPath = logPath,
    )
}

private class ClientSession(
    val socket: Socket,
    val out: OutputStream,
) {
    val writeLock = Any()
}

private fun isPublicTargetAddress(addr: InetAddress): Boolean {
    if (addr.isLoopbackAddress ||
        addr.isAnyLocalAddress ||
        addr.isLinkLocalAddress ||
        addr.isSiteLocalAddress ||
        addr.isMulticastAddress
    ) {
        return false
    }
    val raw = addr.address
    if (raw.size == 4) {
        val b0 = raw[0].toInt() and AvfProtocol.BYTE_MASK
        val b1 = raw[1].toInt() and AvfProtocol.BYTE_MASK
        // Reject RFC 6598 CGNAT 100.64.0.0/10 and benchmark/reserved blocks.
        if (b0 == 100 && (b1 and 0xC0) == 64) {
            return false
        }
        if (b0 == 0 || b0 >= 224) {
            return false
        }
    } else if (raw.size == 16) {
        val first = raw[0].toInt() and 0xFE
        // Reject IPv6 Unique Local Addresses fc00::/7.
        if (first == 0xFC) {
            return false
        }
    }
    return true
}

private fun resolveValidatedPublicHost(host: String): Pair<InetAddress?, String?> {
    if (host.isEmpty()) {
        return null to "Empty URL hostname"
    }
    val addrs = InetAddress.getAllByName(host)
    if (addrs.isEmpty()) {
        return null to "Unable to resolve hostname: $host"
    }
    for (addr in addrs) {
        if (!isPublicTargetAddress(addr)) {
            return null to "Blocked non-public address ${addr.hostAddress} for $host"
        }
    }
    return addrs[0] to null
}

private class AvfHostBridge(private val cfg: BridgeConfig) : AvfCaptureBackend {
    private val running = AtomicBoolean(true)
    private val txSeq = AtomicInteger(1)
    private val clients = CopyOnWriteArrayList<ClientSession>()
    private val netPool = Executors.newCachedThreadPool()
    private val vsockWriteLock = Any()
    private val stateLock = Any()
    private val startTimeMs = System.currentTimeMillis()

    // Strong reference preventing ART Cleaner from closing Android 14-17 virtmgr RPC socket FD.
    @Volatile
    private var virtServiceKeepAlive: Any? = null

    @Volatile
    private var activeGuestCid: Int = 0

    @Volatile
    private var hugePagesEnabled: Boolean = false

    @Volatile
    private var boostUclampEnabled: Boolean = false

    private var curFbWidth = AvfProtocol.DESKTOP_WIDTH
    private var curFbHeight = AvfProtocol.DESKTOP_HEIGHT
    private var argbPixels = IntArray(curFbWidth * curFbHeight)
    private var hasDesktopPixels = false
    private var fbRectsReceived = 0L
    private var fbBytesReceived = 0L
    private var fbPixelsUpdated = 0L
    private var lastFbUpdateMs = 0L
    private val consoleHistory = ByteArrayOutputStream()
    private var latestTelemetry: ByteArray? = null
    private var latestImeState: ByteArray? = null
    private var latestClipboardText: String = ""

    @Volatile
    private var vsockOut: OutputStream? = null

    @Volatile
    private var logStream: OutputStream? = null

    private fun logLine(msg: String) {
        val line = "$msg\n"
        System.out.print(line)
        System.out.flush()
        val ls = logStream ?: return
        synchronized(ls) {
            try {
                ls.write(line.toByteArray(StandardCharsets.UTF_8))
                ls.flush()
            } catch (err: IOException) {
                System.err.println("[AvfBridge] log write failed: ${err.message}")
            }
        }
    }

    private fun sendToGuest(channel: AvfChannel, payload: ByteArray) {
        val out = vsockOut ?: return
        synchronized(vsockWriteLock) {
            try {
                AvfProtocol.writeFrame(out, channel, txSeq.getAndIncrement(), payload)
            } catch (err: IOException) {
                System.err.println("[AvfBridge] vsock TX error on ch=${channel.name}: ${err.message}")
            }
        }
    }

    private fun sendToGuestChunked(channel: AvfChannel, headerPrefix: ByteArray, body: ByteArray) {
        val out = vsockOut ?: return
        synchronized(vsockWriteLock) {
            try {
                AvfProtocol.writeChunkedFrames(out, channel.id, txSeq::getAndIncrement, headerPrefix, body)
            } catch (err: IOException) {
                System.err.println("[AvfBridge] vsock chunked TX error on ch=${channel.name}: ${err.message}")
            }
        }
    }

    private fun broadcastToClients(channelId: Int, seq: Int, payload: ByteArray) {
        for (client in clients) {
            synchronized(client.writeLock) {
                try {
                    if (payload.size <= AvfProtocol.MAX_FRAME_BYTES) {
                        AvfProtocol.writeFrameRaw(client.out, channelId, seq, payload)
                    } else {
                        AvfProtocol.writeChunkedFrames(client.out, channelId, txSeq::getAndIncrement, ByteArray(0), payload)
                    }
                } catch (err: IOException) {
                    val removed = clients.remove(client)
                    if (removed) {
                        System.err.println("[AvfBridge] dropped disconnected client: ${err.message}")
                    }
                    try {
                        client.socket.close()
                    } catch (closeErr: IOException) {
                        System.err.println("[AvfBridge] client close error: ${closeErr.message}")
                    }
                }
            }
        }
    }

    private fun sendNetResponse(reqId: Int, status: Int, bodyBytes: ByteArray) {
        val hdr = ByteBuffer.allocate(NET_REQ_HEADER_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        hdr.putShort(status.toShort())
        hdr.putShort(reqId.toShort())
        sendToGuestChunked(AvfChannel.NET_RESP, hdr.array(), bodyBytes)
    }

    private fun handleNetRequest(payload: ByteArray) {
        if (payload.size < NET_REQ_HEADER_BYTES) {
            return
        }
        val rawOp = payload[0].toInt() and AvfProtocol.BYTE_MASK
        val reqId =
            (payload[1].toInt() and AvfProtocol.BYTE_MASK) or ((payload[2].toInt() and AvfProtocol.BYTE_MASK) shl 8)
        val arg = String(
            payload,
            NET_REQ_HEADER_BYTES,
            payload.size - NET_REQ_HEADER_BYTES,
            StandardCharsets.UTF_8,
        ).trim()
        netPool.execute {
            val (status, bodyBytes) = executeNetOpBytes(rawOp, arg)
            sendNetResponse(reqId, status, bodyBytes)
        }
    }

    private fun executeNetOpBytes(rawOp: Int, arg: String): Pair<Int, ByteArray> {
        val op = AvfNetOp.fromId(rawOp)
            ?: return HTTP_STATUS_BAD_REQ to "Unsupported network op: $rawOp\n".toByteArray(StandardCharsets.UTF_8)
        return try {
            when (op) {
                AvfNetOp.NET_INFO -> HTTP_STATUS_OK to collectNetInfo().toByteArray(StandardCharsets.UTF_8)
                AvfNetOp.DNS_LOOKUP -> HTTP_STATUS_OK to resolveDns(arg).toByteArray(StandardCharsets.UTF_8)
                AvfNetOp.TCP_PING -> HTTP_STATUS_OK to runTcpPing(arg).toByteArray(StandardCharsets.UTF_8)
                AvfNetOp.HTTP_GET -> {
                    val (code, text) = runHttpSummaryGet(arg)
                    code to text.toByteArray(StandardCharsets.UTF_8)
                }
                AvfNetOp.RAW_HTTP -> runRawHttpGet(arg)
            }
            } catch (err: Throwable) {
                logLine("[AvfBridge] NET ERROR (${err.javaClass.simpleName}): ${err.message}")
                val msg = "NET ERROR (${err.javaClass.simpleName}): ${err.message}\n"
                HTTP_STATUS_INTERNAL_ERR to msg.toByteArray(StandardCharsets.UTF_8)
            }
    }

    private fun collectNetInfo(): String {
        val sb = StringBuilder()
        val ifaces = NetworkInterface.getNetworkInterfaces()
        var count = 0
        while (ifaces != null && ifaces.hasMoreElements()) {
            val nic = ifaces.nextElement()
            if (!nic.isUp || nic.isLoopback) {
                continue
            }
            val addrs = nic.inetAddresses
            val ipList = ArrayList<String>()
            while (addrs.hasMoreElements()) {
                val addr = addrs.nextElement()
                if (addr is Inet4Address || (addr is Inet6Address && !addr.isLinkLocalAddress)) {
                    ipList.add(addr.hostAddress.orEmpty())
                }
            }
            if (ipList.isEmpty()) {
                continue
            }
            count += 1
            sb.append(nic.name).append(" (mtu=").append(nic.mtu).append("):\n")
            for (ip in ipList) {
                sb.append("  ").append(ip).append('\n')
            }
        }
        if (count == 0) {
            sb.append("No active non-loopback network interfaces found.\n")
        }
        return sb.toString()
    }

    private fun resolveDns(rawHost: String): String {
        val host = rawHost.ifEmpty { DEFAULT_EXAMPLE_HOST }
        val t0 = System.nanoTime()
        val addrs = InetAddress.getAllByName(host)
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000.0
        val sb = StringBuilder()
        sb.append("DNS ").append(host).append(" (")
            .append("%.1f".format(elapsedMs)).append(" ms):\n")
        for (addr in addrs) {
            val fam = if (addr is Inet4Address) "A" else "AAAA"
            sb.append("  ").append(fam).append(' ').append(addr.hostAddress).append('\n')
        }
        return sb.toString()
    }

    private fun runTcpPing(rawTarget: String): String {
        val target = rawTarget.ifEmpty { DEFAULT_PING_TARGET }
        val colon = target.lastIndexOf(':')
        val host: String
        val port: Int
        if (colon > 0 && !target.endsWith("]")) {
            host = target.substring(0, colon)
            port = target.substring(colon + 1).toIntOrNull() ?: DEFAULT_HTTPS_PORT
        } else {
            host = target
            port = DEFAULT_HTTPS_PORT
        }
        val (pinnedAddr, ssrfErr) = resolveValidatedPublicHost(host)
        if (pinnedAddr == null || ssrfErr != null) {
            return "Blocked: ${ssrfErr ?: "Unable to resolve hostname: $host"}\n"
        }
        val t0 = System.nanoTime()
        Socket().use { sock ->
            sock.connect(InetSocketAddress(pinnedAddr, port), TCP_PING_TIMEOUT_MS)
            val rttMs = (System.nanoTime() - t0) / 1_000_000.0
            val remote = sock.inetAddress.hostAddress ?: host
            return "TCP $host:$port ($remote) connected in %.2f ms\n".format(rttMs)
        }
    }

    private data class FetchedHttp(
        val statusCode: Int,
        val statusMessage: String,
        val contentType: String,
        val finalUrl: String,
        val body: ByteArray,
    )

    private fun performHttpFetch(
        rawUrl: String,
        method: String = HTTP_METHOD_GET,
        requestContentType: String? = null,
        requestBody: ByteArray? = null,
    ): FetchedHttp {
        var urlStr = rawUrl.ifEmpty { DEFAULT_FETCH_URL }
        if (!urlStr.startsWith(SCHEME_HTTP, ignoreCase = true) && !urlStr.startsWith(SCHEME_HTTPS, ignoreCase = true)) {
            urlStr = "$SCHEME_HTTPS$urlStr"
        }
        var currentUrl = URL(urlStr)
        var activeMethod = if (method.equals(HTTP_METHOD_POST, ignoreCase = true)) HTTP_METHOD_POST else HTTP_METHOD_GET
        var activeBody = if (activeMethod == HTTP_METHOD_POST) requestBody else null
        var hops = 0
        while (hops < HTTP_MAX_REDIRECTS) {
            val proto = currentUrl.protocol.lowercase()
            if (proto != "http" && proto != "https") {
                return FetchedHttp(
                    statusCode = HTTP_STATUS_FORBIDDEN,
                    statusMessage = "Forbidden",
                    contentType = CT_PLAIN_UTF8,
                    finalUrl = currentUrl.toString(),
                    body = "Blocked disallowed URL scheme: $proto".toByteArray(StandardCharsets.UTF_8),
                )
            }
            val (pinnedAddr, ssrfErr) = resolveValidatedPublicHost(currentUrl.host.orEmpty())
            if (pinnedAddr == null || ssrfErr != null) {
                return FetchedHttp(
                    statusCode = HTTP_STATUS_FORBIDDEN,
                    statusMessage = "Forbidden",
                    contentType = CT_PLAIN_UTF8,
                    finalUrl = currentUrl.toString(),
                    body = (ssrfErr ?: "Unable to resolve hostname").toByteArray(StandardCharsets.UTF_8),
                )
            }
            val conn = AvfProtocol.openPinnedHttpConnection(currentUrl, pinnedAddr, HTTP_TIMEOUT_MS, HTTP_TIMEOUT_MS)
            try {
                conn.requestMethod = activeMethod
                conn.instanceFollowRedirects = false
                conn.setRequestProperty(HEADER_USER_AGENT, USER_AGENT_VALUE)
                conn.setRequestProperty(HEADER_ACCEPT, ACCEPT_VALUE)
                if (activeMethod == HTTP_METHOD_POST) {
                    val payload = activeBody ?: ByteArray(0)
                    val safeCt = requestContentType?.replace("\r", "")?.replace("\n", "")?.ifEmpty { DEFAULT_POST_CONTENT_TYPE }
                        ?: DEFAULT_POST_CONTENT_TYPE
                    conn.setRequestProperty(HEADER_CONTENT_TYPE, safeCt)
                    conn.doOutput = true
                    conn.setFixedLengthStreamingMode(payload.size)
                    conn.outputStream.use { os -> os.write(payload) }
                }
                val code = conn.responseCode
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    val loc = conn.getHeaderField(HEADER_LOCATION)
                    if (loc.isNullOrEmpty()) {
                        return FetchedHttp(
                            statusCode = code,
                            statusMessage = "Redirect",
                            contentType = CT_PLAIN_UTF8,
                            finalUrl = currentUrl.toString(),
                            body = "HTTP $code redirect without Location header\n".toByteArray(StandardCharsets.UTF_8),
                        )
                    }
                    if (code in 301..303) {
                        activeMethod = HTTP_METHOD_GET
                        activeBody = null
                    }
                    currentUrl = URL(currentUrl, loc)
                    hops += 1
                    continue
                }
                val msg = conn.responseMessage?.ifEmpty { "OK" } ?: "OK"
                val contentType = conn.contentType?.ifEmpty { DEFAULT_CONTENT_TYPE } ?: DEFAULT_CONTENT_TYPE
                val stream = if (code in 200..399) conn.inputStream else conn.errorStream
                val out = ByteArrayOutputStream()
                val chunk = ByteArray(8192)
                stream?.use { s ->
                    while (out.size() < MAX_HTTP_RESPONSE_BYTES) {
                        val toRead = minOf(chunk.size, MAX_HTTP_RESPONSE_BYTES - out.size())
                        val n = s.read(chunk, 0, toRead)
                        if (n <= 0) {
                            break
                        }
                        out.write(chunk, 0, n)
                    }
                }
                return FetchedHttp(
                    statusCode = code,
                    statusMessage = msg,
                    contentType = contentType,
                    finalUrl = currentUrl.toString(),
                    body = out.toByteArray(),
                )
            } finally {
                conn.disconnect()
            }
        }
        return FetchedHttp(
            statusCode = HTTP_STATUS_TOO_MANY_REDIRECTS,
            statusMessage = "Too Many Redirects",
            contentType = "text/plain; charset=utf-8",
            finalUrl = currentUrl.toString(),
            body = "Too many HTTP redirects (> $HTTP_MAX_REDIRECTS)\n".toByteArray(StandardCharsets.UTF_8),
        )
    }

    private fun runHttpSummaryGet(rawUrl: String): Pair<Int, String> {
        val fetched = performHttpFetch(rawUrl)
        val bodyText = String(fetched.body, StandardCharsets.UTF_8).replace("\r", "")
        val summary = buildString {
            append("HTTP ").append(fetched.statusCode).append(' ').append(fetched.statusMessage).append('\n')
            append("URL: ").append(fetched.finalUrl).append('\n')
            append("Type: ").append(fetched.contentType).append('\n')
            append("Bytes: ").append(fetched.body.size).append("\n\n")
            append(bodyText).append('\n')
        }
        return fetched.statusCode to summary
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrEmpty()) {
            return emptyMap()
        }
        val out = LinkedHashMap<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isEmpty()) {
                continue
            }
            val eq = pair.indexOf('=')
            val rawK = if (eq >= 0) pair.substring(0, eq) else pair
            val rawV = if (eq >= 0) pair.substring(eq + 1) else ""
            val k = URLDecoder.decode(rawK, StandardCharsets.UTF_8.name())
            val v = URLDecoder.decode(rawV, StandardCharsets.UTF_8.name())
            if (!out.containsKey(k)) {
                out[k] = v
            }
        }
        return out
    }

    private fun sanitizeJsonpCallback(rawCb: String?): String {
        val trimmed = rawCb?.trim().orEmpty()
        return if (STRICT_JSONP_CB_RE.matches(trimmed)) trimmed else DEFAULT_JSONP_CB
    }

    private fun resolveHostGatewayFetch(rawUrl: String): FetchedHttp? {
        val trimmed = rawUrl.trim()
        if (!trimmed.startsWith(SLIRP_GATEWAY_PREFIX)) {
            return null
        }
        val parsed = try {
            URL(trimmed)
        } catch (err: Exception) {
            return FetchedHttp(
                statusCode = HTTP_STATUS_BAD_REQ,
                statusMessage = STATUS_TEXT_BAD_REQ,
                contentType = CT_PLAIN_UTF8,
                finalUrl = trimmed,
                body = ("Invalid gateway URL: ${err.message}\n").toByteArray(StandardCharsets.UTF_8),
            )
        }
        val path = parsed.path.orEmpty()
        val qs = parseQueryParams(parsed.query)
        return when {
            path.startsWith(PATH_JSONP_FETCH) -> {
                val targetUrl = qs[PARAM_URL].orEmpty().trim()
                val cb = sanitizeJsonpCallback(qs[PARAM_CB])
                val reqMethod = qs[PARAM_METHOD]?.trim()?.uppercase() ?: HTTP_METHOD_GET
                val reqCt = qs[PARAM_CT]?.trim()
                val reqBodyB64 = qs[PARAM_BODY_B64]
                val inner = if (reqMethod == HTTP_METHOD_POST && !reqBodyB64.isNullOrEmpty()) {
                    val decoded = try {
                        Base64.getUrlDecoder().decode(reqBodyB64)
                    } catch (err: IllegalArgumentException) {
                        return FetchedHttp(
                            statusCode = HTTP_STATUS_BAD_REQ,
                            statusMessage = STATUS_TEXT_BAD_REQ,
                            contentType = CT_PLAIN_UTF8,
                            finalUrl = trimmed,
                            body = "Invalid body_b64 payload: ${err.message}\n".toByteArray(StandardCharsets.UTF_8),
                        )
                    }
                    performHttpFetch(targetUrl, HTTP_METHOD_POST, reqCt, decoded)
                } else if (reqMethod == HTTP_METHOD_POST) {
                    performHttpFetch(targetUrl, HTTP_METHOD_POST, reqCt, ByteArray(0))
                } else {
                    performHttpFetch(targetUrl)
                }
                val quotedCb = JSONObject.quote(cb)
                val bodyText = String(inner.body, StandardCharsets.UTF_8)
                val payloadJson = JSONObject().put(JSON_KEY_STATUS, inner.statusCode).put(JSON_KEY_BODY, bodyText).toString()
                val jsBytes = "window[$quotedCb] && window[$quotedCb]($payloadJson);\n".toByteArray(StandardCharsets.UTF_8)
                FetchedHttp(
                    statusCode = HTTP_STATUS_OK,
                    statusMessage = STATUS_TEXT_OK,
                    contentType = CT_JAVASCRIPT_UTF8,
                    finalUrl = inner.finalUrl,
                    body = jsBytes,
                )
            }
            path.startsWith(PATH_IME) -> {
                val active = qs[PARAM_ACTIVE] == "1" || qs[PARAM_ACTIVE].equals("true", ignoreCase = true)
                val toggle = qs[PARAM_TOGGLE] == "1" || qs[PARAM_TOGGLE].equals("true", ignoreCase = true)
                val kind = AvfImeKind.fromWireName(qs[PARAM_KIND])
                val action = AvfImeAction.fromWireName(qs[PARAM_ACTION])
                val fieldY = qs[PARAM_FIELD_Y]?.toIntOrNull() ?: 0
                val fieldH = qs[PARAM_FIELD_H]?.toIntOrNull() ?: 0
                val encoded = AvfProtocol.encodeImeState(
                    AvfProtocol.ImeState(
                        active = active,
                        kind = kind,
                        action = action,
                        manualToggle = toggle,
                        fieldY = fieldY,
                        fieldH = fieldH,
                    ),
                )
                synchronized(stateLock) {
                    latestImeState = encoded
                }
                broadcastToClients(AvfChannel.IME_STATE.id, txSeq.getAndIncrement(), encoded)
                FetchedHttp(
                    statusCode = HTTP_STATUS_OK,
                    statusMessage = STATUS_TEXT_OK,
                    contentType = CT_PNG,
                    finalUrl = trimmed,
                    body = TRANSPARENT_1X1_PNG,
                )
            }
            path.startsWith(PATH_CLIPBOARD) -> {
                val incoming = qs[PARAM_SET]
                if (incoming != null) {
                    synchronized(stateLock) {
                        latestClipboardText = incoming
                    }
                    val clipBytes = incoming.toByteArray(StandardCharsets.UTF_8)
                    broadcastToClients(AvfChannel.CLIPBOARD.id, txSeq.getAndIncrement(), clipBytes)
                    FetchedHttp(
                        statusCode = HTTP_STATUS_OK,
                        statusMessage = STATUS_TEXT_OK,
                        contentType = CT_PNG,
                        finalUrl = trimmed,
                        body = TRANSPARENT_1X1_PNG,
                    )
                } else {
                    val curClip = synchronized(stateLock) { latestClipboardText }
                    val json = JSONObject().put(JSON_KEY_TEXT, curClip).toString()
                    val rawCb = qs[PARAM_CB]
                    if (!rawCb.isNullOrEmpty()) {
                        val safeCb = JSONObject.quote(sanitizeJsonpCallback(rawCb))
                        val js = "window[$safeCb] && window[$safeCb]($json);\n"
                        FetchedHttp(
                            statusCode = HTTP_STATUS_OK,
                            statusMessage = STATUS_TEXT_OK,
                            contentType = CT_JAVASCRIPT_UTF8,
                            finalUrl = trimmed,
                            body = js.toByteArray(StandardCharsets.UTF_8),
                        )
                    } else {
                        FetchedHttp(
                            statusCode = HTTP_STATUS_OK,
                            statusMessage = STATUS_TEXT_OK,
                            contentType = CT_JSON_UTF8,
                            finalUrl = trimmed,
                            body = json.toByteArray(StandardCharsets.UTF_8),
                        )
                    }
                }
            }
            path.startsWith(PATH_PAGE_PROXY) || path.startsWith(PATH_MEDIA_PROXY) -> {
                val targetUrl = qs[PARAM_URL].orEmpty().trim()
                performHttpFetch(targetUrl)
            }
            else -> FetchedHttp(
                statusCode = HTTP_STATUS_NOT_FOUND,
                statusMessage = STATUS_TEXT_NOT_FOUND,
                contentType = CT_PLAIN_UTF8,
                finalUrl = trimmed,
                body = ByteArray(0),
            )
        }
    }

    private fun runRawHttpGet(rawUrl: String): Pair<Int, ByteArray> {
        val fetched = resolveHostGatewayFetch(rawUrl) ?: performHttpFetch(rawUrl)
        val safeStatusMsg = fetched.statusMessage.replace("\r", "").replace("\n", "")
        val safeCt = fetched.contentType.replace("\r", "").replace("\n", "")
        val bodyLen = fetched.body.size
        val headerBytes = buildString {
            append("HTTP/1.1 ").append(fetched.statusCode).append(' ').append(safeStatusMsg).append("\r\n")
            append("Content-Type: ").append(safeCt).append("\r\n")
            append("Content-Length: ").append(bodyLen).append("\r\n")
            append("Connection: close\r\n\r\n")
        }.toByteArray(StandardCharsets.US_ASCII)
        val combined = ByteArray(headerBytes.size + bodyLen)
        System.arraycopy(headerBytes, 0, combined, 0, headerBytes.size)
        System.arraycopy(fetched.body, 0, combined, headerBytes.size, bodyLen)
        logLine("[AvfBridge] RAW_HTTP ${fetched.statusCode} ${fetched.finalUrl} (${bodyLen}B)")
        return fetched.statusCode to combined
    }

    private fun readAuthLine(input: InputStream): String? {
        val out = ByteArrayOutputStream()
        while (out.size() < AUTH_LINE_MAX_BYTES) {
            val b = input.read()
            if (b < 0) {
                return null
            }
            if (b == '\n'.code) {
                return out.toString(StandardCharsets.UTF_8.name()).trimEnd('\r')
            }
            out.write(b)
        }
        return null
    }

    private fun startLoopbackServer(): ServerSocket {
        val server = ServerSocket(
            cfg.listenPort,
            SERVER_BACKLOG,
            InetAddress.getByName(AvfProtocol.DEFAULT_LOOPBACK_HOST),
        )
        val expectedToken = cfg.token.toByteArray(StandardCharsets.UTF_8)
        logLine("[AvfBridge] Listening on ${AvfProtocol.DEFAULT_LOOPBACK_HOST}:${cfg.listenPort}")

        val acceptThread = Thread {
            while (running.get()) {
                val sock = try {
                    server.accept()
                } catch (err: IOException) {
                    if (running.get()) {
                        System.err.println("[AvfBridge] accept error: ${err.message}")
                    }
                    break
                }
                sock.tcpNoDelay = true
                val handler = Thread {
                    handleClientSocket(sock, expectedToken)
                }
                handler.isDaemon = true
                handler.start()
            }
        }
        acceptThread.isDaemon = true
        acceptThread.name = THREAD_ACCEPT_NAME
        acceptThread.start()
        return server
    }

    private fun handleClientSocket(sock: Socket, expectedToken: ByteArray) {
        var session: ClientSession? = null
        try {
            val input = BufferedInputStream(sock.getInputStream())
            val out = sock.getOutputStream()
            val authLine = readAuthLine(input)
            if (authLine == null || !authLine.startsWith(AvfProtocol.AUTH_PREFIX)) {
                sock.close()
                return
            }
            val gotToken = authLine.substring(AvfProtocol.AUTH_PREFIX.length)
                .toByteArray(StandardCharsets.UTF_8)
            if (!MessageDigest.isEqual(expectedToken, gotToken)) {
                System.err.println("[AvfBridge] Rejected unauthenticated loopback client")
                sock.close()
                return
            }
            out.write(AvfProtocol.AUTH_OK_LINE.toByteArray(StandardCharsets.UTF_8))
            out.flush()

            val active = ClientSession(sock, out)
            session = active

            val histSnap: ByteArray
            val fbStrips: List<ByteArray>
            val telemSnap: ByteArray?
            val imeSnap: ByteArray?
            synchronized(stateLock) {
                histSnap = consoleHistory.toByteArray()
                fbStrips = if (hasDesktopPixels) {
                    AvfProtocol.encodeArgbStripsRle32(argbPixels, curFbWidth, curFbHeight)
                } else {
                    emptyList()
                }
                telemSnap = latestTelemetry?.copyOf()
                imeSnap = latestImeState?.copyOf()
            }
            synchronized(active.writeLock) {
                if (histSnap.isNotEmpty()) {
                    AvfProtocol.writeChunkedUtf8Frames(out, AvfChannel.CONSOLE.id, { 0 }, histSnap)
                }
                for (strip in fbStrips) {
                    AvfProtocol.writeFrame(out, AvfChannel.FB_RECT, 0, strip)
                }
                if (telemSnap != null) {
                    AvfProtocol.writeFrame(out, AvfChannel.TELEMETRY, 0, telemSnap)
                }
                if (imeSnap != null) {
                    AvfProtocol.writeFrame(out, AvfChannel.IME_STATE, 0, imeSnap)
                }
            }
            clients.add(active)
            sendClockSync()
            sendToGuest(AvfChannel.HID_INPUT, AvfProtocol.buildHidPayload(AvfHidKind.REQ_FULL_FB))

            val pendingClip = ByteArrayOutputStream()
            while (running.get()) {
                val frame = AvfProtocol.readFrame(input) ?: break
                val ch = AvfChannel.fromId(frame.channel)
                if (ch == AvfChannel.HID_INPUT || ch == AvfChannel.CONSOLE) {
                    sendToGuest(ch, frame.payload)
                } else if (ch == AvfChannel.CLIPBOARD) {
                    val hasMore = (frame.flags and AvfProtocol.FRAME_FLAG_MORE) != 0
                    val fullBytes = if (!hasMore && pendingClip.size() == 0) {
                        frame.payload
                    } else {
                        pendingClip.write(frame.payload)
                        if (hasMore) {
                            continue
                        }
                        val assembled = pendingClip.toByteArray()
                        pendingClip.reset()
                        assembled
                    }
                    val text = String(fullBytes, StandardCharsets.UTF_8)
                    synchronized(stateLock) {
                        latestClipboardText = text
                    }
                }
            }
        } catch (err: IOException) {
            if (running.get()) {
                System.err.println("[AvfBridge] client disconnected: ${err.message}")
            }
        } finally {
            if (session != null) {
                val removed = clients.remove(session)
                if (!removed && running.get()) {
                    System.err.println("[AvfBridge] client session already cleaned up")
                }
            }
            try {
                sock.close()
            } catch (err: IOException) {
                System.err.println("[AvfBridge] socket cleanup error: ${err.message}")
            }
        }
    }

    override fun snapshotFramebuffer(includePixels: Boolean, includeConsole: Boolean): AvfCaptureSnapshot {
        val now = System.currentTimeMillis()
        synchronized(stateLock) {
            val fullScreenPx = (curFbWidth * curFbHeight).coerceAtLeast(1).toDouble()
            return AvfCaptureSnapshot(
                width = curFbWidth,
                height = curFbHeight,
                hasDesktopPixels = hasDesktopPixels,
                pixelsCopy = if (includePixels) argbPixels.copyOf() else IntArray(0),
                guestCid = activeGuestCid,
                memoryMib = cfg.memoryMib,
                numCpus = cfg.numCpus,
                matchHostCpus = cfg.matchHostCpus,
                hugePages = hugePagesEnabled,
                boostUclamp = boostUclampEnabled,
                fbRectsReceived = fbRectsReceived,
                fbBytesReceived = fbBytesReceived,
                fullFramesEstimated = fbPixelsUpdated.toDouble() / fullScreenPx,
                uptimeMs = (now - startTimeMs).coerceAtLeast(0L),
                lastFrameAgeMs = if (lastFbUpdateMs > 0L) (now - lastFbUpdateMs).coerceAtLeast(0L) else -1L,
                consoleText = if (includeConsole) consoleHistory.toString(StandardCharsets.UTF_8.name()) else "",
            )
        }
    }

    private fun sendClockSync() {
        val nowMs = System.currentTimeMillis()
        val tzOffsetMin = TimeZone.getDefault().getOffset(nowMs) / 60_000
        sendToGuest(
            AvfChannel.HID_INPUT,
            AvfProtocol.buildClockSyncPayload(nowMs, tzOffsetMin, cfg.memoryMib, cfg.numCpus),
        )
    }

    override fun requestFullFrameRefresh() {
        sendToGuest(AvfChannel.HID_INPUT, AvfProtocol.buildHidPayload(AvfHidKind.REQ_FULL_FB))
    }

    override fun injectPointerClick(x: Int, y: Int) {
        sendToGuest(AvfChannel.HID_INPUT, AvfProtocol.buildHidPayload(AvfHidKind.MOUSE_MOVE, x = x, y = y))
        sendToGuest(AvfChannel.HID_INPUT, AvfProtocol.buildHidPayload(AvfHidKind.TOUCH_DOWN, buttons = 1, x = x, y = y))
        sendToGuest(AvfChannel.HID_INPUT, AvfProtocol.buildHidPayload(AvfHidKind.TOUCH_UP, buttons = 0, x = x, y = y))
    }

    override fun injectScancode(scancode: Int) {
        sendToGuest(AvfChannel.HID_INPUT, AvfProtocol.buildHidPayload(AvfHidKind.SCANCODE, code = scancode))
        if (scancode < 0x80) {
            sendToGuest(AvfChannel.HID_INPUT, AvfProtocol.buildHidPayload(AvfHidKind.SCANCODE, code = scancode or 0x80))
        }
    }

    override fun injectTextLine(text: String) {
        val payload = AvfProtocol.buildHidPayload(
            AvfHidKind.COMMAND_LINE,
            extra = "$text\n".toByteArray(StandardCharsets.UTF_8),
        )
        sendToGuest(AvfChannel.HID_INPUT, payload)
    }

    fun run() {
        if (!cfg.logPath.isNullOrEmpty()) {
            logStream = FileOutputStream(cfg.logPath, false)
        }
        val launched = AvfVmLauncher.launchAndConnect(
            kernelPath = cfg.kernelPath,
            diskPath = cfg.diskPath,
            memoryMib = cfg.memoryMib,
            numCpus = cfg.numCpus,
            matchHostCpus = cfg.matchHostCpus,
            running = running,
            logStreamProvider = { logStream },
            logLine = ::logLine,
        )
        virtServiceKeepAlive = launched.virtServiceKeepAlive
        activeGuestCid = launched.guestCid
        hugePagesEnabled = launched.hugePagesEnabled
        boostUclampEnabled = launched.boostUclampEnabled
        val vm = launched.vmBinder
        val vsockPfd = launched.vsockPfd
        val server = startLoopbackServer()
        val captureServer = if (cfg.capturePort > 0) {
            val cs = AvfCaptureServer(cfg.capturePort, cfg.token, running, this)
            cs.start()
            logLine("[AvfBridge] Capture HTTP server on ${AvfProtocol.DEFAULT_LOOPBACK_HOST}:${cfg.capturePort}")
            cs
        } else {
            null
        }

        Runtime.getRuntime().addShutdownHook(Thread {
            running.set(false)
            captureServer?.close()
            try {
                server.close()
            } catch (err: IOException) {
                System.err.println("[AvfBridge] shutdown server close: ${err.message}")
            }
            try {
                vsockPfd.close()
            } catch (err: IOException) {
                System.err.println("[AvfBridge] shutdown vsock close: ${err.message}")
            }
            val pending = netPool.shutdownNow()
            if (pending.isNotEmpty()) {
                System.err.println("[AvfBridge] cancelled ${pending.size} pending net tasks")
            }
            closeLogStream()
        })

        vsockOut = FileOutputStream(vsockPfd.fileDescriptor)
        sendClockSync()
        sendToGuest(AvfChannel.HID_INPUT, AvfProtocol.buildHidPayload(AvfHidKind.REQ_FULL_FB))

        val vsockIn = FileInputStream(vsockPfd.fileDescriptor)
        val pendingNetReqs = HashMap<Int, ByteArrayOutputStream>()
        val droppedNetReqs = HashSet<Int>()
        var rxFrames = 0L
        while (running.get()) {
            val frame = try {
                AvfProtocol.readFrame(vsockIn)
            } catch (err: IOException) {
                if (running.get()) {
                    logLine("[AvfBridge] vsock RX ended after $rxFrames frames: ${err.message}")
                }
                break
            } ?: break
            rxFrames += 1

            when (AvfChannel.fromId(frame.channel)) {
                AvfChannel.CONSOLE -> {
                    synchronized(stateLock) {
                        consoleHistory.write(frame.payload)
                        if (consoleHistory.size() > CONSOLE_HISTORY_MAX_BYTES) {
                            val cur = consoleHistory.toByteArray()
                            var drop = cur.size - (CONSOLE_HISTORY_MAX_BYTES * 3 / 4)
                            while (drop < cur.size && (cur[drop].toInt() and 0xC0) == 0x80) {
                                drop += 1
                            }
                            consoleHistory.reset()
                            if (drop < cur.size) {
                                consoleHistory.write(cur, drop, cur.size - drop)
                            }
                        }
                    }
                    broadcastToClients(frame.channel, frame.seq, frame.payload)
                }
                AvfChannel.FB_RECT -> {
                    synchronized(stateLock) {
                        val dims = AvfProtocol.peekFbDimensions(frame.payload)
                        if (dims != null && (dims.first != curFbWidth || dims.second != curFbHeight)) {
                            curFbWidth = dims.first
                            curFbHeight = dims.second
                            argbPixels = IntArray(curFbWidth * curFbHeight)
                        }
                        val bounds = AvfProtocol.decodeFbRectWithBounds(
                            frame.payload,
                            argbPixels,
                            curFbWidth,
                            curFbHeight,
                        )
                        if (bounds != null) {
                            hasDesktopPixels = true
                            fbRectsReceived += 1L
                            fbBytesReceived += frame.payload.size.toLong()
                            fbPixelsUpdated += bounds.width.toLong() * bounds.height.toLong()
                            lastFbUpdateMs = System.currentTimeMillis()
                        }
                    }
                    broadcastToClients(frame.channel, frame.seq, frame.payload)
                }
                AvfChannel.IME_STATE -> {
                    synchronized(stateLock) {
                        latestImeState = frame.payload.copyOf()
                    }
                    broadcastToClients(frame.channel, frame.seq, frame.payload)
                }
                AvfChannel.TELEMETRY -> {
                    synchronized(stateLock) {
                        latestTelemetry = frame.payload.copyOf()
                    }
                    broadcastToClients(frame.channel, frame.seq, frame.payload)
                }
                AvfChannel.NET_REQ -> {
                    val p = frame.payload
                    if (p.size >= NET_REQ_HEADER_BYTES) {
                        val reqId = (p[1].toInt() and AvfProtocol.BYTE_MASK) or
                            ((p[2].toInt() and AvfProtocol.BYTE_MASK) shl 8)
                        val hasMore = (frame.flags and AvfProtocol.FRAME_FLAG_MORE) != 0
                        if (droppedNetReqs.contains(reqId)) {
                            if (!hasMore) {
                                droppedNetReqs.remove(reqId)
                            }
                        } else {
                            val existing = pendingNetReqs[reqId]
                            if (!hasMore && existing == null) {
                                handleNetRequest(p)
                            } else if (existing == null && pendingNetReqs.size >= MAX_PENDING_NET_REQS) {
                                if (hasMore) {
                                    droppedNetReqs.add(reqId)
                                }
                                sendNetResponse(reqId, HTTP_STATUS_TOO_MANY_REQUESTS, ByteArray(0))
                            } else {
                                val acc = existing ?: ByteArrayOutputStream().also { pendingNetReqs[reqId] = it }
                                val addBytes = if (existing == null) p.size else (p.size - NET_REQ_HEADER_BYTES)
                                if (acc.size() + addBytes > MAX_NET_REQ_BYTES) {
                                    pendingNetReqs.remove(reqId)
                                    if (hasMore) {
                                        droppedNetReqs.add(reqId)
                                    }
                                    sendNetResponse(reqId, HTTP_STATUS_PAYLOAD_TOO_LARGE, ByteArray(0))
                                } else {
                                    if (existing == null) {
                                        acc.write(p)
                                    } else {
                                        acc.write(p, NET_REQ_HEADER_BYTES, p.size - NET_REQ_HEADER_BYTES)
                                    }
                                    if (!hasMore) {
                                        pendingNetReqs.remove(reqId)
                                        handleNetRequest(acc.toByteArray())
                                    }
                                }
                            }
                        }
                    }
                }
                AvfChannel.HID_INPUT, AvfChannel.NET_RESP, AvfChannel.CLIPBOARD, null -> {}
            }
        }
        running.set(false)
        captureServer?.close()
        server.close()
        vsockPfd.close()
        logLine("[AvfBridge] Bridge exiting cleanly for VM=${vm.hashCode()}")
        closeLogStream()
    }

    private fun closeLogStream() {
        val ls = logStream ?: return
        logStream = null
        synchronized(ls) {
            try {
                ls.close()
            } catch (err: IOException) {
                System.err.println("[AvfBridge] log close note: ${err.message}")
            }
        }
    }
}

object AvfBridgeMain {
    @JvmStatic
    fun main(args: Array<String>) {
        val cfg = parseArgs(args)
        AvfHostBridge(cfg).run()
    }
}
