package com.luffy.capture

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Small helpers shared by the whole app. No Android dependencies so they can be unit tested. */
object U {
    fun ip4(v: Int): String {
        return "" + ((v ushr 24) and 0xFF) + "." + ((v ushr 16) and 0xFF) + "." + ((v ushr 8) and 0xFF) + "." + (v and 0xFF)
    }

    fun parseIp4(s: String): Int? {
        val parts = s.split(".")
        if (parts.size != 4) return null
        var r = 0
        for (p in parts) {
            val n = p.toIntOrNull() ?: return null
            if (n < 0 || n > 255) return null
            r = (r shl 8) or n
        }
        return r
    }

    fun isIpv4Literal(s: String): Boolean = parseIp4(s) != null

    fun hex(b: ByteArray, off: Int, len: Int): String {
        val sb = StringBuilder(len * 2)
        val digits = "0123456789abcdef"
        for (i in off until off + len) {
            val v = b[i].toInt() and 0xFF
            sb.append(digits[v ushr 4]).append(digits[v and 0xF])
        }
        return sb.toString()
    }

    /** Classic hex dump: offset, 16 hex bytes, ASCII. */
    fun hexDump(b: ByteArray, max: Int): String {
        val n = minOf(b.size, max)
        val sb = StringBuilder()
        var i = 0
        while (i < n) {
            sb.append(String.format(Locale.US, "%04x  ", i))
            val line = minOf(16, n - i)
            for (j in 0 until 16) {
                if (j < line) sb.append(String.format(Locale.US, "%02x ", b[i + j].toInt() and 0xFF)) else sb.append("   ")
                if (j == 7) sb.append(' ')
            }
            sb.append(" ")
            for (j in 0 until line) {
                val c = b[i + j].toInt() and 0xFF
                sb.append(if (c in 32..126) c.toChar() else '.')
            }
            sb.append('\n')
            i += 16
        }
        if (b.size > n) sb.append("... ").append(b.size - n).append(" more bytes\n")
        return sb.toString()
    }

    /** Text view of bytes: printable ASCII kept, others replaced with a dot (newlines kept). */
    fun printable(b: ByteArray, off: Int, len: Int): String {
        val sb = StringBuilder(len)
        for (i in off until off + len) {
            val c = b[i].toInt() and 0xFF
            if (c in 32..126 || c == 10 || c == 13 || c == 9) sb.append(c.toChar()) else sb.append('.')
        }
        return sb.toString()
    }

    fun looksLikeText(b: ByteArray): Boolean {
        if (b.isEmpty()) return true
        val n = minOf(b.size, 2048)
        var bad = 0
        for (i in 0 until n) {
            val c = b[i].toInt() and 0xFF
            if (c == 0) return false
            if (c < 9 || (c in 14..31)) bad++
        }
        return bad * 20 < n
    }

    fun fmtBytes(n: Long): String {
        if (n < 1024) return "$n B"
        val kb = n / 1024.0
        if (kb < 1024) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024) return String.format(Locale.US, "%.1f MB", mb)
        return String.format(Locale.US, "%.2f GB", mb / 1024.0)
    }

    fun fmtDuration(ms: Long): String {
        val s = ms / 1000
        val h = s / 3600
        val m = (s % 3600) / 60
        val sec = s % 60
        return String.format(Locale.US, "%02d:%02d:%02d", h, m, sec)
    }

    fun fmtTime(ts: Long): String = SimpleDateFormat("HH:mm:ss.SSS", Locale.US).format(Date(ts))
    fun fmtDateTime(ts: Long): String = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(ts))
    fun fileStamp(ts: Long): String = SimpleDateFormat("yyyy-MM-dd_HH-mm-ss", Locale.US).format(Date(ts))

    fun flagsStr(f: Int): String {
        val sb = StringBuilder()
        if (f and 0x02 != 0) sb.append("SYN ")
        if (f and 0x10 != 0) sb.append("ACK ")
        if (f and 0x08 != 0) sb.append("PSH ")
        if (f and 0x01 != 0) sb.append("FIN ")
        if (f and 0x04 != 0) sb.append("RST ")
        if (f and 0x20 != 0) sb.append("URG ")
        return sb.toString().trim()
    }
}

/** Thread-safe bounded buffer: oldest entries are dropped when full, so memory is always bounded. */
class Ring<T>(private val cap: Int) {
    private val d = ArrayDeque<T>()

    @Synchronized
    fun add(x: T) {
        if (d.size >= cap) d.removeFirst()
        d.addLast(x)
    }

    @Synchronized
    fun snapshot(): List<T> = ArrayList(d)

    @Synchronized
    fun clear() {
        d.clear()
    }

    @Synchronized
    fun size(): Int = d.size
}

/** Byte buffer with a hard capacity: extra bytes are ignored (but counted by the caller). */
class CappedBuf(private val cap: Int) {
    private var data = ByteArray(0)
    private var n = 0

    @Synchronized
    fun add(b: ByteArray, off: Int, len: Int) {
        if (n >= cap || len <= 0) return
        val take = minOf(len, cap - n)
        if (n + take > data.size) {
            data = data.copyOf(minOf(cap, maxOf(256, (n + take) * 2)))
        }
        System.arraycopy(b, off, data, n, take)
        n += take
    }

    @Synchronized
    fun bytes(): ByteArray = data.copyOf(n)
}
