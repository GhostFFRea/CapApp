package com.luffy.capture.net

class TlsHello(
    val sni: String?,
    val alpn: List<String>,
    val versions: List<String>,
    val ciphers: Int,
    val legacyVersion: String
)

object Tls {
    fun versionName(v: Int): String = when (v) {
        0x0301 -> "TLS 1.0"
        0x0302 -> "TLS 1.1"
        0x0303 -> "TLS 1.2"
        0x0304 -> "TLS 1.3"
        else -> "0x" + Integer.toHexString(v)
    }

    /** True if the bytes start like a TLS handshake record (ClientHello). */
    fun looksLikeTls(b: ByteArray, len: Int): Boolean {
        return len >= 6 && (b[0].toInt() and 0xFF) == 0x16 && (b[1].toInt() and 0xFF) == 3 && (b[5].toInt() and 0xFF) == 1
    }

    /** Total size (header + body) of the first TLS record, or -1 if the 5 byte header is incomplete. */
    fun firstRecordSize(b: ByteArray, len: Int): Int {
        if (len < 5) return -1
        return 5 + Packets.u16(b, 3)
    }

    fun parseClientHello(b: ByteArray, len: Int): TlsHello? {
        var sni: String? = null
        val alpn = ArrayList<String>()
        val versions = ArrayList<String>()
        var ciphers = 0
        var legacy = ""
        try {
            var p = 5
            if ((b[p].toInt() and 0xFF) != 1) return null
            p += 4
            legacy = versionName(Packets.u16(b, p))
            p += 2 + 32
            val sid = b[p].toInt() and 0xFF
            p += 1 + sid
            val cs = Packets.u16(b, p)
            ciphers = cs / 2
            p += 2 + cs
            val cm = b[p].toInt() and 0xFF
            p += 1 + cm
            val extLen = Packets.u16(b, p)
            p += 2
            val end = minOf(p + extLen, len)
            while (p + 4 <= end) {
                val type = Packets.u16(b, p)
                val l = Packets.u16(b, p + 2)
                p += 4
                var q = p
                if (type == 0 && l >= 5) {
                    q += 2
                    q += 1
                    val nl = Packets.u16(b, q)
                    q += 2
                    sni = String(b, q, nl, Charsets.US_ASCII)
                } else if (type == 16 && l >= 3) {
                    q += 2
                    while (q < p + l) {
                        val n = b[q].toInt() and 0xFF
                        q++
                        alpn.add(String(b, q, n, Charsets.US_ASCII))
                        q += n
                    }
                } else if (type == 43 && l >= 3) {
                    val n = b[q].toInt() and 0xFF
                    q++
                    var i = 0
                    while (i + 1 < n && q + i + 1 < len) {
                        versions.add(versionName(Packets.u16(b, q + i)))
                        i += 2
                    }
                }
                p += l
            }
        } catch (e: Exception) {
            // return whatever was parsed so far
        }
        return TlsHello(sni, alpn, versions, ciphers, legacy)
    }
}
