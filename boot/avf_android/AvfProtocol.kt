package dev.hros.avf

import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory
import kotlin.math.roundToInt
import kotlin.math.sqrt

enum class AvfChannel(val id: Int) {
    CONSOLE(1),
    FB_RECT(2),
    HID_INPUT(3),
    NET_REQ(4),
    NET_RESP(5),
    TELEMETRY(6),
    IME_STATE(7),
    CLIPBOARD(8);

    companion object {
        fun fromId(raw: Int): AvfChannel? = entries.firstOrNull { it.id == raw }
    }
}

enum class AvfFbEncoding(val id: Int) {
    RAW_BGRX(0),
    RLE32_BGRX(1);

    companion object {
        fun fromId(raw: Int): AvfFbEncoding? = entries.firstOrNull { it.id == raw }
    }
}

enum class AvfHidKind(val id: Int) {
    KEY_CHAR(1),
    MOUSE_MOVE(2),
    TOUCH_DOWN(3),
    TOUCH_UP(4),
    REQ_FULL_FB(5),
    COMMAND_LINE(6),
    SCANCODE(7),
    WHEEL(8),
    SET_VIEWPORT(9),
    TEXT_UTF8(10),
    CLOCK_SYNC(11),
    PINCH_ZOOM(12);
}

enum class AvfNetOp(val id: Int) {
    HTTP_GET(1),
    DNS_LOOKUP(2),
    TCP_PING(3),
    NET_INFO(4),
    RAW_HTTP(5);

    companion object {
        fun fromId(raw: Int): AvfNetOp? = entries.firstOrNull { it.id == raw }
    }
}

enum class AvfImeKind(val id: Int, val wireName: String) {
    NONE(0, "none"),
    TEXT(1, "text"),
    URL(2, "url"),
    SEARCH(3, "search"),
    NUMBER(4, "number"),
    PASSWORD(5, "password"),
    EMAIL(6, "email");

    companion object {
        fun fromId(raw: Int): AvfImeKind = entries.firstOrNull { it.id == raw } ?: TEXT
        fun fromWireName(raw: String?): AvfImeKind =
            entries.firstOrNull { it.wireName.equals(raw, ignoreCase = true) } ?: TEXT
    }
}

enum class AvfImeAction(val id: Int, val wireName: String) {
    DONE(0, "done"),
    GO(1, "go"),
    SEARCH(2, "search"),
    SEND(3, "send"),
    NEXT(4, "next");

    companion object {
        fun fromId(raw: Int): AvfImeAction = entries.firstOrNull { it.id == raw } ?: DONE
        fun fromWireName(raw: String?): AvfImeAction =
            entries.firstOrNull { it.wireName.equals(raw, ignoreCase = true) } ?: DONE
    }
}

/**
 * Shared binary framing, IME state, dynamic viewport math, and RLE32 dirty-rectangle codec
 * matching `runtime_nostd/src/virtio_vsock/protocol.rs` over Android AVF `virtio-vsock` port 5000.
 */
object AvfProtocol {
    const val VSOCK_PORT: Int = 5000
    const val DEFAULT_LOOPBACK_HOST: String = "127.0.0.1"
    const val DEFAULT_LOOPBACK_PORT: Int = 18765
    const val DESKTOP_WIDTH: Int = 800
    const val DESKTOP_HEIGHT: Int = 600
    const val MIN_VIEWPORT_DIM: Int = 360
    const val MAX_VIEWPORT_DIM: Int = 1920
    const val MAX_FB_WIDTH: Int = 1920
    const val MAX_FB_HEIGHT: Int = 1080
    const val VIEWPORT_ALIGN_PX: Int = 8
    // Guest AVF framebuffer at 0x8F00_0000..0x9000_0000 holds 16 MiB (4,194,304 px, full 1080p+);
    // adaptive phone/tablet viewport targets ~508k px for responsive SWGL frame pacing.
    const val MAX_AVF_FB_PIXELS: Int = 4 * 1024 * 1024
    const val ADAPTIVE_VIEWPORT_TARGET_PIXELS: Int = 507_904

    const val FRAME_HEADER_BYTES: Int = 8
    const val FB_RECT_HEADER_BYTES: Int = 16
    const val HID_PACKET_BYTES: Int = 8
    const val TELEMETRY_BYTES: Int = 48
    const val IME_STATE_BYTES: Int = 8
    const val MAX_FRAME_BYTES: Int = 512 * 1024
    const val FRAME_FLAG_MORE: Int = 0x01
    const val DESKTOP_STRIP_ROWS: Int = 100
    const val RLE_TOKEN_BYTES: Int = 5
    const val BGRX_PIXEL_BYTES: Int = 4
    const val MAX_RLE_RUN: Int = 0xFFFF
    const val OPAQUE_ALPHA_SHIFTED: Int = 0xFF shl 24
    const val BYTE_MASK: Int = 0xFF
    const val U16_MASK: Int = 0xFFFF
    const val PINCH_ZOOM_SCALE_NEUTRAL_MILLI: Int = 1000
    const val PINCH_ZOOM_SCALE_MIN_MILLI: Int = 250
    const val PINCH_ZOOM_SCALE_MAX_MILLI: Int = 4000

    const val AUTH_PREFIX: String = "AUTH "
    const val AUTH_OK_WORD: String = "OK"
    const val AUTH_OK_LINE: String = "OK\n"
    const val EXTRA_TOKEN: String = "token"
    const val EXTRA_PORT: String = "port"

    private const val ERR_INVALID_FRAME_LEN: String = "Invalid AVF frame length: "

    data class Frame(
        val channel: Int,
        val flags: Int,
        val seq: Int,
        val payload: ByteArray,
    )

    data class Telemetry(
        val guestCid: Long = 0L,
        val ticks: Long = 0L,
        val heapUsed: Long = 0L,
        val rxBytes: Long = 0L,
        val txBytes: Long = 0L,
        val framesSent: Long = 0L,
    )

    data class ImeState(
        val active: Boolean,
        val kind: AvfImeKind,
        val action: AvfImeAction,
        val manualToggle: Boolean,
        val fieldY: Int,
        val fieldH: Int,
    )

    data class FbRectBounds(
        val x: Int,
        val y: Int,
        val width: Int,
        val height: Int,
        val fbWidth: Int,
        val fbHeight: Int,
    )

    fun computeAdaptiveViewport(viewW: Int, viewH: Int): Pair<Int, Int> {
        if (viewW <= 0 || viewH <= 0) {
            return DESKTOP_WIDTH to DESKTOP_HEIGHT
        }
        val aspect = viewW.toDouble() / viewH.toDouble()
        val rawH = sqrt(ADAPTIVE_VIEWPORT_TARGET_PIXELS.toDouble() / aspect)
        val rawW = rawH * aspect
        var w = alignDown(rawW.roundToInt().coerceIn(MIN_VIEWPORT_DIM, MAX_FB_WIDTH))
        var h = alignDown(rawH.roundToInt().coerceIn(MIN_VIEWPORT_DIM, MAX_FB_HEIGHT))
        while (w * h > ADAPTIVE_VIEWPORT_TARGET_PIXELS) {
            if (w >= h && w > MIN_VIEWPORT_DIM) {
                w -= VIEWPORT_ALIGN_PX
            } else if (h > MIN_VIEWPORT_DIM) {
                h -= VIEWPORT_ALIGN_PX
            } else {
                break
            }
        }
        return w to h
    }

    private fun alignDown(value: Int): Int {
        val aligned = (value / VIEWPORT_ALIGN_PX) * VIEWPORT_ALIGN_PX
        return aligned.coerceAtLeast(MIN_VIEWPORT_DIM)
    }

    fun readExact(input: InputStream, dst: ByteArray, len: Int): Boolean {
        var off = 0
        while (off < len) {
            val n = input.read(dst, off, len - off)
            if (n < 0) {
                if (off == 0) {
                    return false
                }
                throw EOFException("Truncated AVF frame ($off/$len bytes)")
            }
            off += n
        }
        return true
    }

    fun readFrame(input: InputStream): Frame? {
        val hdr = ByteArray(FRAME_HEADER_BYTES)
        if (!readExact(input, hdr, FRAME_HEADER_BYTES)) {
            return null
        }
        val bb = ByteBuffer.wrap(hdr).order(ByteOrder.LITTLE_ENDIAN)
        val ch = bb.get().toInt() and BYTE_MASK
        val flags = bb.get().toInt() and BYTE_MASK
        val seq = bb.short.toInt() and U16_MASK
        val len = bb.int
        if (len < 0 || len > MAX_FRAME_BYTES) {
            throw EOFException("$ERR_INVALID_FRAME_LEN$len")
        }
        val body = if (len == 0) ByteArray(0) else ByteArray(len)
        if (len > 0 && !readExact(input, body, len)) {
            throw EOFException("EOF mid-payload ($len bytes)")
        }
        return Frame(channel = ch, flags = flags, seq = seq, payload = body)
    }

    fun writeFrame(
        out: OutputStream,
        channel: AvfChannel,
        seq: Int,
        payload: ByteArray,
        flags: Int = 0,
    ) {
        writeFrameRaw(out, channel.id, seq, payload, flags)
    }

    fun writeFrameRaw(
        out: OutputStream,
        channelId: Int,
        seq: Int,
        payload: ByteArray,
        flags: Int = 0,
    ) {
        val hdr = ByteBuffer.allocate(FRAME_HEADER_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        hdr.put(channelId.toByte())
        hdr.put(flags.toByte())
        hdr.putShort(seq.toShort())
        hdr.putInt(payload.size)
        out.write(hdr.array())
        if (payload.isNotEmpty()) {
            out.write(payload)
        }
        out.flush()
    }

    fun writeChunkedFrames(
        out: OutputStream,
        channelId: Int,
        nextSeq: () -> Int,
        headerPrefix: ByteArray,
        body: ByteArray,
    ) {
        val maxBodyPerFrame = (MAX_FRAME_BYTES - headerPrefix.size).coerceAtLeast(1)
        if (body.isEmpty() || body.size <= maxBodyPerFrame) {
            val frame = ByteArray(headerPrefix.size + body.size)
            System.arraycopy(headerPrefix, 0, frame, 0, headerPrefix.size)
            System.arraycopy(body, 0, frame, headerPrefix.size, body.size)
            writeFrameRaw(out, channelId, nextSeq(), frame, 0)
            return
        }
        var off = 0
        while (off < body.size) {
            val end = minOf(off + maxBodyPerFrame, body.size)
            val chunkLen = end - off
            val frame = ByteArray(headerPrefix.size + chunkLen)
            System.arraycopy(headerPrefix, 0, frame, 0, headerPrefix.size)
            System.arraycopy(body, off, frame, headerPrefix.size, chunkLen)
            val flags = if (end < body.size) FRAME_FLAG_MORE else 0
            writeFrameRaw(out, channelId, nextSeq(), frame, flags)
            off = end
        }
    }

    fun writeChunkedUtf8Frames(
        out: OutputStream,
        channelId: Int,
        nextSeq: () -> Int,
        body: ByteArray,
    ) {
        if (body.size <= MAX_FRAME_BYTES) {
            writeFrameRaw(out, channelId, nextSeq(), body, 0)
            return
        }
        var off = 0
        while (off < body.size) {
            var end = minOf(off + MAX_FRAME_BYTES, body.size)
            if (end < body.size) {
                var safeEnd = end
                while (safeEnd > off && (body[safeEnd].toInt() and 0xC0) == 0x80) {
                    safeEnd -= 1
                }
                if (safeEnd > off) {
                    end = safeEnd
                }
            }
            val chunk = body.copyOfRange(off, end)
            val flags = if (end < body.size) FRAME_FLAG_MORE else 0
            writeFrameRaw(out, channelId, nextSeq(), chunk, flags)
            off = end
        }
    }

    fun buildHidPayload(
        kind: AvfHidKind,
        code: Int = 0,
        buttons: Int = 0,
        x: Int = 0,
        y: Int = 0,
        extra: ByteArray = ByteArray(0),
    ): ByteArray {
        val bb = ByteBuffer.allocate(HID_PACKET_BYTES + extra.size).order(ByteOrder.LITTLE_ENDIAN)
        bb.put(kind.id.toByte())
        bb.put(code.toByte())
        bb.putShort(buttons.toShort())
        bb.putShort(x.toShort())
        bb.putShort(y.toShort())
        if (extra.isNotEmpty()) {
            bb.put(extra)
        }
        return bb.array()
    }

    fun buildClockSyncPayload(
        epochMs: Long,
        tzOffsetMin: Int,
        memoryMib: Int,
        numCpus: Int,
    ): ByteArray {
        val extra = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN)
        extra.putLong(epochMs)
        extra.putInt(tzOffsetMin)
        extra.putInt(memoryMib.coerceAtLeast(0))
        extra.putInt(numCpus.coerceAtLeast(1))
        return buildHidPayload(AvfHidKind.CLOCK_SYNC, extra = extra.array())
    }

    fun buildPinchZoomPayload(scaleDeltaMilli: Int, centerX: Int, centerY: Int): ByteArray {
        val clampedScale = scaleDeltaMilli.coerceIn(PINCH_ZOOM_SCALE_MIN_MILLI, PINCH_ZOOM_SCALE_MAX_MILLI)
        val clampedX = centerX.coerceIn(0, U16_MASK)
        val clampedY = centerY.coerceIn(0, U16_MASK)
        return buildHidPayload(
            AvfHidKind.PINCH_ZOOM,
            buttons = clampedScale,
            x = clampedX,
            y = clampedY,
        )
    }

    fun encodeImeState(state: ImeState): ByteArray {
        val bb = ByteBuffer.allocate(IME_STATE_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        bb.put(if (state.active) 1.toByte() else 0.toByte())
        bb.put(state.kind.id.toByte())
        bb.put(state.action.id.toByte())
        bb.put(if (state.manualToggle) 1.toByte() else 0.toByte())
        bb.putShort(state.fieldY.coerceIn(0, U16_MASK).toShort())
        bb.putShort(state.fieldH.coerceIn(0, U16_MASK).toShort())
        return bb.array()
    }

    fun decodeImeState(payload: ByteArray): ImeState? {
        if (payload.size < IME_STATE_BYTES) {
            return null
        }
        val bb = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        val active = (bb.get().toInt() and BYTE_MASK) != 0
        val kind = AvfImeKind.fromId(bb.get().toInt() and BYTE_MASK)
        val action = AvfImeAction.fromId(bb.get().toInt() and BYTE_MASK)
        val manualToggle = (bb.get().toInt() and BYTE_MASK) != 0
        val fieldY = bb.short.toInt() and U16_MASK
        val fieldH = bb.short.toInt() and U16_MASK
        return ImeState(
            active = active,
            kind = kind,
            action = action,
            manualToggle = manualToggle,
            fieldY = fieldY,
            fieldH = fieldH,
        )
    }

    fun decodeTelemetry(payload: ByteArray): Telemetry? {
        if (payload.size < TELEMETRY_BYTES) {
            return null
        }
        val bb = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        return Telemetry(
            guestCid = bb.long,
            ticks = bb.long,
            heapUsed = bb.long,
            rxBytes = bb.long,
            txBytes = bb.long,
            framesSent = bb.long,
        )
    }

    fun peekFbDimensions(payload: ByteArray): Pair<Int, Int>? {
        if (payload.size < FB_RECT_HEADER_BYTES) {
            return null
        }
        val fbW = (payload[8].toInt() and BYTE_MASK) or ((payload[9].toInt() and BYTE_MASK) shl 8)
        val fbH = (payload[10].toInt() and BYTE_MASK) or ((payload[11].toInt() and BYTE_MASK) shl 8)
        if (fbW in 64..MAX_FB_WIDTH && fbH in 64..MAX_FB_HEIGHT) {
            return fbW to fbH
        }
        return null
    }

    fun decodeFbRectIntoArgb(payload: ByteArray, argb: IntArray, targetW: Int, targetH: Int): Boolean {
        return decodeFbRectWithBounds(payload, argb, targetW, targetH) != null
    }

    fun decodeFbRectWithBounds(
        payload: ByteArray,
        argb: IntArray,
        targetW: Int,
        targetH: Int,
    ): FbRectBounds? {
        if (payload.size < FB_RECT_HEADER_BYTES || argb.size < targetW * targetH) {
            return null
        }
        val bb = ByteBuffer.wrap(payload, 0, FB_RECT_HEADER_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        val rx = bb.short.toInt() and U16_MASK
        val ry = bb.short.toInt() and U16_MASK
        val rw = bb.short.toInt() and U16_MASK
        val rh = bb.short.toInt() and U16_MASK
        val hdrFbW = bb.short.toInt() and U16_MASK
        val hdrFbH = bb.short.toInt() and U16_MASK
        val encRaw = bb.short.toInt() and U16_MASK
        val encoding = AvfFbEncoding.fromId(encRaw) ?: return null
        if (rw == 0 || rh == 0 || rx >= targetW || ry >= targetH) {
            return null
        }
        val clippedW = minOf(rw, targetW - rx)
        val clippedH = minOf(rh, targetH - ry)
        val totalPixels = rw * rh
        var pxIdx = 0
        if (encoding == AvfFbEncoding.RLE32_BGRX) {
            var pos = FB_RECT_HEADER_BYTES
            while (pos + RLE_TOKEN_BYTES <= payload.size && pxIdx < totalPixels) {
                val runLen =
                    (payload[pos].toInt() and BYTE_MASK) or ((payload[pos + 1].toInt() and BYTE_MASK) shl 8)
                val r = payload[pos + 2].toInt() and BYTE_MASK
                val g = payload[pos + 3].toInt() and BYTE_MASK
                val b = payload[pos + 4].toInt() and BYTE_MASK
                val color = OPAQUE_ALPHA_SHIFTED or (r shl 16) or (g shl 8) or b
                pos += RLE_TOKEN_BYTES
                var rem = runLen
                while (rem > 0 && pxIdx < totalPixels) {
                    val col = pxIdx % rw
                    val row = pxIdx / rw
                    val dstY = ry + row
                    val dstX = rx + col
                    val span = minOf(rem, rw - col)
                    if (dstY < targetH && dstX < targetW) {
                        val clipped = minOf(span, targetW - dstX)
                        val rowBase = dstY * targetW + dstX
                        argb.fill(color, rowBase, rowBase + clipped)
                    }
                    pxIdx += span
                    rem -= span
                }
            }
            if (pxIdx == 0) {
                return null
            }
            return FbRectBounds(rx, ry, clippedW, clippedH, hdrFbW.takeIf { it > 0 } ?: targetW, hdrFbH.takeIf { it > 0 } ?: targetH)
        }
        if (encoding == AvfFbEncoding.RAW_BGRX) {
            var pos = FB_RECT_HEADER_BYTES
            while (pos + BGRX_PIXEL_BYTES <= payload.size && pxIdx < totalPixels) {
                val b = payload[pos].toInt() and BYTE_MASK
                val g = payload[pos + 1].toInt() and BYTE_MASK
                val r = payload[pos + 2].toInt() and BYTE_MASK
                val col = pxIdx % rw
                val row = pxIdx / rw
                val dstY = ry + row
                val dstX = rx + col
                if (dstY < targetH && dstX < targetW) {
                    argb[dstY * targetW + dstX] = OPAQUE_ALPHA_SHIFTED or (r shl 16) or (g shl 8) or b
                }
                pxIdx += 1
                pos += BGRX_PIXEL_BYTES
            }
            if (pxIdx == 0) {
                return null
            }
            return FbRectBounds(rx, ry, clippedW, clippedH, hdrFbW.takeIf { it > 0 } ?: targetW, hdrFbH.takeIf { it > 0 } ?: targetH)
        }
        return null
    }

    fun encodeArgbRectRle32(
        argb: IntArray,
        fbWidth: Int,
        rx: Int,
        ry: Int,
        rw: Int,
        rh: Int,
    ): ByteArray {
        val maxBytes = FB_RECT_HEADER_BYTES + rw * rh * RLE_TOKEN_BYTES
        val bb = ByteBuffer.allocate(maxBytes).order(ByteOrder.LITTLE_ENDIAN)
        bb.putShort(rx.toShort())
        bb.putShort(ry.toShort())
        bb.putShort(rw.toShort())
        bb.putShort(rh.toShort())
        bb.putShort(fbWidth.toShort())
        bb.putShort((argb.size / fbWidth).toShort())
        bb.putShort(AvfFbEncoding.RLE32_BGRX.id.toShort())
        bb.putShort(0)

        var hasRun = false
        var curColor = 0
        var curLen = 0
        for (row in 0 until rh) {
            val base = (ry + row) * fbWidth + rx
            for (col in 0 until rw) {
                val px = argb[base + col] and 0x00FFFFFF
                if (hasRun && px == curColor && curLen < MAX_RLE_RUN) {
                    curLen += 1
                } else {
                    if (hasRun) {
                        bb.putShort(curLen.toShort())
                        bb.put(((curColor ushr 16) and BYTE_MASK).toByte())
                        bb.put(((curColor ushr 8) and BYTE_MASK).toByte())
                        bb.put((curColor and BYTE_MASK).toByte())
                    }
                    curColor = px
                    curLen = 1
                    hasRun = true
                }
            }
        }
        if (hasRun) {
            bb.putShort(curLen.toShort())
            bb.put(((curColor ushr 16) and BYTE_MASK).toByte())
            bb.put(((curColor ushr 8) and BYTE_MASK).toByte())
            bb.put((curColor and BYTE_MASK).toByte())
        }
        val out = ByteArray(bb.position())
        bb.flip()
        bb.get(out)
        return out
    }

    fun encodeArgbRectRawBgrx(
        argb: IntArray,
        fbWidth: Int,
        rx: Int,
        ry: Int,
        rw: Int,
        rh: Int,
    ): ByteArray {
        val bb = ByteBuffer.allocate(FB_RECT_HEADER_BYTES + rw * rh * BGRX_PIXEL_BYTES)
            .order(ByteOrder.LITTLE_ENDIAN)
        bb.putShort(rx.toShort())
        bb.putShort(ry.toShort())
        bb.putShort(rw.toShort())
        bb.putShort(rh.toShort())
        bb.putShort(fbWidth.toShort())
        bb.putShort((argb.size / fbWidth).toShort())
        bb.putShort(AvfFbEncoding.RAW_BGRX.id.toShort())
        bb.putShort(0)
        for (row in 0 until rh) {
            val base = (ry + row) * fbWidth + rx
            for (col in 0 until rw) {
                val px = argb[base + col]
                bb.put((px and BYTE_MASK).toByte())
                bb.put(((px ushr 8) and BYTE_MASK).toByte())
                bb.put(((px ushr 16) and BYTE_MASK).toByte())
                bb.put(0xFF.toByte())
            }
        }
        return bb.array()
    }

    fun encodeArgbStripsRle32(
        argb: IntArray,
        fbWidth: Int,
        fbHeight: Int,
        maxStripRows: Int = DESKTOP_STRIP_ROWS,
    ): List<ByteArray> {
        val strips = ArrayList<ByteArray>()
        if (fbWidth <= 0 || fbHeight <= 0 || argb.size < fbWidth * fbHeight) {
            return strips
        }
        var y = 0
        while (y < fbHeight) {
            var h = minOf(maxStripRows.coerceAtLeast(1), fbHeight - y)
            var encoded = encodeArgbRectRle32(argb, fbWidth, 0, y, fbWidth, h)
            var rawSize = FB_RECT_HEADER_BYTES + fbWidth * h * BGRX_PIXEL_BYTES
            while (minOf(encoded.size, rawSize) > MAX_FRAME_BYTES && h > 1) {
                h = (h / 2).coerceAtLeast(1)
                encoded = encodeArgbRectRle32(argb, fbWidth, 0, y, fbWidth, h)
                rawSize = FB_RECT_HEADER_BYTES + fbWidth * h * BGRX_PIXEL_BYTES
            }
            strips.add(if (rawSize < encoded.size) encodeArgbRectRawBgrx(argb, fbWidth, 0, y, fbWidth, h) else encoded)
            y += h
        }
        return strips
    }

    fun openPinnedHttpConnection(
        url: URL,
        pinnedAddr: InetAddress,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
    ): HttpURLConnection {
        val proto = url.protocol.lowercase()
        val rawHost = url.host.orEmpty()
        val ipRaw = pinnedAddr.hostAddress.orEmpty().substringBefore('%')
        val ipLiteral = if (pinnedAddr is Inet6Address) "[$ipRaw]" else ipRaw
        val port = url.port
        val defaultPort = if (proto == "https") 443 else 80
        val hostHeader = if (port > 0 && port != defaultPort) "$rawHost:$port" else rawHost
        val pinnedUrl = URL(proto, ipLiteral, port, url.file)
        val conn = pinnedUrl.openConnection() as HttpURLConnection
        conn.connectTimeout = connectTimeoutMs
        conn.readTimeout = readTimeoutMs
        conn.setRequestProperty("Host", hostHeader)
        if (conn is HttpsURLConnection) {
            val baseFactory = HttpsURLConnection.getDefaultSSLSocketFactory()
            val sniHost = rawHost.removePrefix("[").removeSuffix("]")
            conn.sslSocketFactory = object : SSLSocketFactory() {
                override fun getDefaultCipherSuites(): Array<String> = baseFactory.defaultCipherSuites
                override fun getSupportedCipherSuites(): Array<String> = baseFactory.supportedCipherSuites
                override fun createSocket(s: Socket, host: String, p: Int, autoClose: Boolean): Socket =
                    baseFactory.createSocket(s, sniHost, p, autoClose)
                override fun createSocket(host: String, p: Int): Socket =
                    connectPinnedTls(baseFactory, pinnedAddr, sniHost, p, connectTimeoutMs)
                override fun createSocket(host: String, p: Int, localHost: InetAddress, localPort: Int): Socket =
                    connectPinnedTls(baseFactory, pinnedAddr, sniHost, p, connectTimeoutMs, localHost, localPort)
                override fun createSocket(address: InetAddress, p: Int): Socket =
                    connectPinnedTls(baseFactory, pinnedAddr, sniHost, p, connectTimeoutMs)
                override fun createSocket(address: InetAddress, p: Int, localAddress: InetAddress, localPort: Int): Socket =
                    connectPinnedTls(baseFactory, pinnedAddr, sniHost, p, connectTimeoutMs, localAddress, localPort)
            }
            conn.hostnameVerifier = HostnameVerifier { _, session ->
                HttpsURLConnection.getDefaultHostnameVerifier().verify(sniHost, session)
            }
        }
        return conn
    }

    private fun connectPinnedTls(
        baseFactory: SSLSocketFactory,
        pinnedAddr: InetAddress,
        sniHost: String,
        port: Int,
        timeoutMs: Int,
        localAddr: InetAddress? = null,
        localPort: Int = 0,
    ): Socket {
        val raw = Socket()
        try {
            if (localAddr != null) {
                raw.bind(InetSocketAddress(localAddr, localPort))
            }
            raw.connect(InetSocketAddress(pinnedAddr, port), timeoutMs)
            return baseFactory.createSocket(raw, sniHost, port, true)
        } catch (err: Exception) {
            raw.close()
            throw err
        }
    }
}
