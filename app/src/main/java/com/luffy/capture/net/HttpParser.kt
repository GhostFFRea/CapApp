package com.luffy.capture.net

import com.luffy.capture.ConnRecord
import com.luffy.capture.HttpRecord
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream

class HttpMessage(
    val startLine: String,
    val headers: List<Pair<String, String>>,
    val body: ByteArray,
    val bodyLen: Long,
    val truncated: Boolean,
    val tsStart: Long,
    val tsEnd: Long,
    val upgrade: Boolean
) {
    fun header(name: String): String? {
        for (h in headers) if (h.first.equals(name, ignoreCase = true)) return h.second
        return null
    }
}

/** Growable byte buffer with cheap consume-from-front. */
class GrowBuf {
    private var a = ByteArray(2048)
    private var s = 0
    private var e = 0

    fun size(): Int = e - s

    fun append(b: ByteArray, off: Int, len: Int) {
        if (e + len > a.size) {
            val sz = size()
            val n = ByteArray(maxOf(a.size * 2, sz + len))
            System.arraycopy(a, s, n, 0, sz)
            a = n
            s = 0
            e = sz
        }
        System.arraycopy(b, off, a, e, len)
        e += len
    }

    fun indexOf(pattern: ByteArray): Int {
        val n = size()
        var i = 0
        while (i + pattern.size <= n) {
            var ok = true
            for (j in pattern.indices) {
                if (a[s + i + j] != pattern[j]) { ok = false; break }
            }
            if (ok) return i
            i++
        }
        return -1
    }

    fun copy(off: Int, len: Int): ByteArray {
        val r = ByteArray(len)
        System.arraycopy(a, s + off, r, 0, len)
        return r
    }

    fun writeTo(os: ByteArrayOutputStream, off: Int, len: Int) {
        os.write(a, s + off, len)
    }

    fun consume(n: Int) {
        s += n
        if (s >= e) {
            s = 0
            e = 0
        }
    }
}

/**
 * Incremental HTTP/1.x message parser. Feed it the bytes of ONE direction of a connection and it
 * calls onMessage for every complete message (request or response). Handles Content-Length,
 * chunked encoding and close-delimited bodies. Bodies are kept up to maxBody bytes only.
 */
class HttpParser(
    private val isRequest: Boolean,
    private val maxBody: Int,
    private val ignoreBody: () -> Boolean,
    private val onMessage: (HttpMessage) -> Unit
) {
    private enum class St { HEAD, FIXED, CHUNK_SIZE, CHUNK_DATA, CHUNK_CRLF, TRAILERS, UNTIL_CLOSE, DEAD }

    private var st = St.HEAD
    private val buf = GrowBuf()
    private var startLine = ""
    private var headers: List<Pair<String, String>> = emptyList()
    private var body = ByteArrayOutputStream()
    private var bodyLen = 0L
    private var truncated = false
    private var remaining = 0L
    private var tsStart = 0L
    private var upgrade = false

    private val crlf2 = byteArrayOf(13, 10, 13, 10)
    private val crlf = byteArrayOf(13, 10)

    fun isDead(): Boolean = st == St.DEAD

    fun feed(b: ByteArray, off: Int, len: Int) {
        if (st == St.DEAD || len <= 0) return
        if (st == St.HEAD && tsStart == 0L) tsStart = System.currentTimeMillis()
        buf.append(b, off, len)
        process()
    }

    fun eof() {
        if (st == St.UNTIL_CLOSE) {
            finish()
        } else if (st != St.HEAD && st != St.DEAD) {
            truncated = true
            finish()
        }
    }

    private fun hdr(name: String): String? {
        for (h in headers) if (h.first.equals(name, ignoreCase = true)) return h.second
        return null
    }

    private fun process() {
        while (true) {
            when (st) {
                St.DEAD -> return
                St.HEAD -> {
                    val idx = buf.indexOf(crlf2)
                    if (idx < 0) {
                        if (buf.size() > 65536) st = St.DEAD
                        return
                    }
                    val head = String(buf.copy(0, idx), Charsets.ISO_8859_1)
                    buf.consume(idx + 4)
                    if (tsStart == 0L) tsStart = System.currentTimeMillis()
                    if (!parseHead(head)) { st = St.DEAD; return }
                    decideBody()
                }
                St.FIXED, St.CHUNK_DATA -> {
                    if (buf.size() == 0) return
                    val take = minOf(remaining, buf.size().toLong()).toInt()
                    addBody(take)
                    buf.consume(take)
                    remaining -= take
                    if (remaining == 0L) {
                        if (st == St.FIXED) finish() else st = St.CHUNK_CRLF
                    } else return
                }
                St.CHUNK_SIZE -> {
                    val idx = buf.indexOf(crlf)
                    if (idx < 0) {
                        if (buf.size() > 1024) st = St.DEAD
                        return
                    }
                    val line = String(buf.copy(0, idx), Charsets.ISO_8859_1)
                    buf.consume(idx + 2)
                    val sz = line.substringBefore(';').trim().toLongOrNull(16)
                    if (sz == null) { st = St.DEAD; return }
                    if (sz == 0L) st = St.TRAILERS else { remaining = sz; st = St.CHUNK_DATA }
                }
                St.CHUNK_CRLF -> {
                    if (buf.size() < 2) return
                    buf.consume(2)
                    st = St.CHUNK_SIZE
                }
                St.TRAILERS -> {
                    val idx = buf.indexOf(crlf)
                    if (idx < 0) return
                    buf.consume(idx + 2)
                    if (idx == 0) finish()
                }
                St.UNTIL_CLOSE -> {
                    val n = buf.size()
                    if (n > 0) {
                        addBody(n)
                        buf.consume(n)
                    }
                    return
                }
            }
        }
    }

    private fun parseHead(head: String): Boolean {
        val lines = head.split("\r\n")
        if (lines.isEmpty() || lines[0].isEmpty()) return false
        startLine = lines[0]
        if (isRequest) {
            if (startLine.split(" ").size < 2) return false
        } else if (!startLine.startsWith("HTTP/")) return false
        val list = ArrayList<Pair<String, String>>()
        for (i in 1 until lines.size) {
            val l = lines[i]
            val c = l.indexOf(':')
            if (c > 0) list.add(Pair(l.substring(0, c).trim(), l.substring(c + 1).trim()))
        }
        headers = list
        return true
    }

    private fun decideBody() {
        val te = hdr("transfer-encoding")
        val cl = hdr("content-length")
        val chunked = te != null && te.contains("chunked", ignoreCase = true)
        if (isRequest) {
            if (chunked) st = St.CHUNK_SIZE
            else if (cl != null) {
                remaining = cl.trim().toLongOrNull() ?: 0L
                if (remaining <= 0L) finish() else st = St.FIXED
            } else finish()
            return
        }
        val code = startLine.split(" ", limit = 3).getOrNull(1)?.toIntOrNull() ?: 0
        if (code == 101) {
            upgrade = true
            finish()
            return
        }
        if (code in 100..199 || code == 204 || code == 304 || ignoreBody()) {
            finish()
        } else if (chunked) {
            st = St.CHUNK_SIZE
        } else if (cl != null) {
            remaining = cl.trim().toLongOrNull() ?: 0L
            if (remaining <= 0L) finish() else st = St.FIXED
        } else {
            st = St.UNTIL_CLOSE
        }
    }

    private fun addBody(n: Int) {
        bodyLen += n
        val room = maxBody - body.size()
        if (room > 0) buf.writeTo(body, 0, minOf(room, n))
        if (n > room) truncated = true
    }

    private fun finish() {
        val msg = HttpMessage(
            startLine, headers, body.toByteArray(), bodyLen, truncated,
            tsStart, System.currentTimeMillis(), upgrade
        )
        body = ByteArrayOutputStream()
        bodyLen = 0L
        truncated = false
        tsStart = 0L
        remaining = 0L
        st = if (upgrade) St.DEAD else St.HEAD
        onMessage(msg)
    }
}

object BodyDecode {
    private fun readLimited(ins: InputStream, limit: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val tmp = ByteArray(8192)
        while (out.size() < limit) {
            val n = ins.read(tmp)
            if (n < 0) break
            out.write(tmp, 0, n)
        }
        return out.toByteArray()
    }

    /** Returns decoded bytes and an optional note for the UI. Never throws. */
    fun decode(headers: List<Pair<String, String>>, body: ByteArray, truncated: Boolean): Pair<ByteArray, String?> {
        var enc: String? = null
        for (h in headers) if (h.first.equals("content-encoding", ignoreCase = true)) enc = h.second.trim().lowercase()
        if (enc == null || enc == "identity" || body.isEmpty()) return Pair(body, null)
        val partialNote = if (truncated) "Body was truncated, decoded partially" else null
        val out = ByteArrayOutputStream()
        try {
            if (enc.contains("gzip")) {
                val ins = GZIPInputStream(ByteArrayInputStream(body))
                val tmp = ByteArray(8192)
                try {
                    while (out.size() < 8_000_000) {
                        val n = ins.read(tmp)
                        if (n < 0) break
                        out.write(tmp, 0, n)
                    }
                } catch (e: Exception) {
                    if (out.size() == 0) throw e
                    return Pair(out.toByteArray(), "Decoded partially (" + enc + "): " + e.message)
                }
                return Pair(out.toByteArray(), partialNote)
            }
            if (enc.contains("deflate")) {
                try {
                    return Pair(readLimited(InflaterInputStream(ByteArrayInputStream(body)), 8_000_000), partialNote)
                } catch (e: Exception) {
                    return Pair(readLimited(InflaterInputStream(ByteArrayInputStream(body), Inflater(true)), 8_000_000), partialNote)
                }
            }
        } catch (e: Exception) {
            return Pair(body, "Could not decode " + enc + ": " + e.message)
        }
        return Pair(body, "Content-Encoding: " + enc + " (not decoded by this app)")
    }
}

/**
 * Watches both directions of one connection and pairs requests with responses into HttpRecords.
 * It never modifies the data; it only observes copies.
 */
class HttpTap(
    private val conn: ConnRecord,
    private val https: Boolean,
    private val host: String,
    private val port: Int,
    private val tls: List<Pair<String, String>>,
    maxBody: Int,
    private val sink: (HttpRecord) -> Unit
) {
    companion object {
        val ids = AtomicLong(0)
    }

    private val pending = java.util.ArrayDeque<HttpMessage>()

    private val reqParser = HttpParser(true, maxBody, { false }) { m ->
        synchronized(pending) { pending.addLast(m) }
    }

    private val respParser = HttpParser(false, maxBody, {
        synchronized(pending) { pending.peekFirst()?.startLine?.startsWith("HEAD ") == true }
    }) { m -> onResponse(m) }

    fun client(b: ByteArray, off: Int, len: Int) {
        reqParser.feed(b, off, len)
    }

    fun server(b: ByteArray, off: Int, len: Int) {
        respParser.feed(b, off, len)
    }

    fun serverEof() {
        respParser.eof()
    }

    /** Call when the connection is over: requests that never got a response are still recorded. */
    fun finish() {
        reqParser.eof()
        val left = ArrayList<HttpMessage>()
        synchronized(pending) {
            while (!pending.isEmpty()) left.add(pending.pollFirst())
        }
        for (r in left) emit(r, null)
    }

    private fun onResponse(m: HttpMessage) {
        val code = m.startLine.split(" ", limit = 3).getOrNull(1)?.toIntOrNull() ?: 0
        if (code in 100..199 && code != 101) return
        val req: HttpMessage? = synchronized(pending) { pending.pollFirst() }
        if (req == null) return
        emit(req, m)
    }

    private fun emit(req: HttpMessage, resp: HttpMessage?) {
        val parts = req.startLine.split(" ", limit = 3)
        val method = parts[0]
        val target = if (parts.size > 1) parts[1] else "/"
        val hostHdr = req.header("host") ?: host
        val url = if (target.startsWith("http://") || target.startsWith("https://")) target
        else (if (https) "https://" else "http://") + hostHdr + target
        val reqDec = BodyDecode.decode(req.headers, req.body, req.truncated)
        var respDec: Pair<ByteArray, String?> = Pair(ByteArray(0), null)
        var status = 0
        var statusText = "No response"
        var respHeaders: List<Pair<String, String>> = emptyList()
        var respLen = 0L
        var respTrunc = false
        var end = System.currentTimeMillis()
        if (resp != null) {
            val sp = resp.startLine.split(" ", limit = 3)
            status = sp.getOrNull(1)?.toIntOrNull() ?: 0
            statusText = sp.getOrNull(2) ?: ""
            respHeaders = resp.headers
            respDec = BodyDecode.decode(resp.headers, resp.body, resp.truncated)
            respLen = resp.bodyLen
            respTrunc = resp.truncated
            end = resp.tsEnd
        }
        val notes = ArrayList<String>()
        if (reqDec.second != null) notes.add("Request: " + reqDec.second)
        if (respDec.second != null) notes.add("Response: " + respDec.second)
        if (resp != null && resp.upgrade) notes.add("Connection upgraded (WebSocket); frames are not decoded in this version")
        val rec = HttpRecord(
            id = ids.incrementAndGet(), connId = conn.id, ts = req.tsStart, https = https,
            host = hostHdr, port = port, method = method, path = target, url = url,
            reqHeaders = req.headers, reqBody = reqDec.first, reqBodyLen = req.bodyLen, reqTruncated = req.truncated,
            status = status, statusText = statusText, respHeaders = respHeaders,
            respBody = respDec.first, respBodyLen = respLen, respTruncated = respTrunc,
            durationMs = maxOf(0L, end - req.tsStart), tls = tls, note = null,
            bodyNote = if (notes.isEmpty()) null else notes.joinToString("; ")
        )
        sink(rec)
    }
}
