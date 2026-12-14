package com.luffy.capture.net

import com.luffy.capture.U
import com.luffy.capture.proxy.ProxyClient
import com.luffy.capture.proxy.ProxyConfig
import java.io.IOException
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class DnsMsg(
    val id: Int,
    val response: Boolean,
    val qname: String,
    val qtype: Int,
    val answers: List<String>,
    val ips: List<Int>,
    val rcode: Int
)

object Dns {
    fun typeName(t: Int): String = when (t) {
        1 -> "A"
        28 -> "AAAA"
        5 -> "CNAME"
        15 -> "MX"
        16 -> "TXT"
        2 -> "NS"
        12 -> "PTR"
        65 -> "HTTPS"
        else -> "TYPE$t"
    }

    private fun readName(b: ByteArray, start: Int, out: StringBuilder): Int {
        var p = start
        var jumped = false
        var end = -1
        var hops = 0
        while (true) {
            val len = b[p].toInt() and 0xFF
            if (len == 0) {
                p++
                break
            }
            if ((len and 0xC0) == 0xC0) {
                val ptr = ((len and 0x3F) shl 8) or (b[p + 1].toInt() and 0xFF)
                if (!jumped) end = p + 2
                jumped = true
                p = ptr
                hops++
                if (hops > 20) throw IllegalStateException("dns loop")
                continue
            }
            p++
            if (out.isNotEmpty()) out.append('.')
            out.append(String(b, p, len, Charsets.US_ASCII))
            p += len
        }
        return if (jumped) end else p
    }

    fun parse(b: ByteArray): DnsMsg? {
        try {
            if (b.size < 12) return null
            val id = Packets.u16(b, 0)
            val flags = Packets.u16(b, 2)
            val qd = Packets.u16(b, 4)
            val an = Packets.u16(b, 6)
            var p = 12
            var qname = ""
            var qtype = 0
            for (i in 0 until qd) {
                val sb = StringBuilder()
                p = readName(b, p, sb)
                if (i == 0) {
                    qname = sb.toString()
                    qtype = Packets.u16(b, p)
                }
                p += 4
            }
            val answers = ArrayList<String>()
            val ips = ArrayList<Int>()
            for (i in 0 until an) {
                p = readName(b, p, StringBuilder())
                val type = Packets.u16(b, p)
                val rdlen = Packets.u16(b, p + 8)
                p += 10
                if (type == 1 && rdlen == 4) {
                    val ip = Packets.i32(b, p)
                    ips.add(ip)
                    answers.add("A " + U.ip4(ip))
                } else if (type == 28 && rdlen == 16) {
                    answers.add("AAAA " + U.hex(b, p, 16))
                } else if (type == 5) {
                    val sb = StringBuilder()
                    readName(b, p, sb)
                    answers.add("CNAME " + sb.toString())
                } else {
                    answers.add(typeName(type))
                }
                p += rdlen
            }
            return DnsMsg(id, (flags and 0x8000) != 0, qname, qtype, answers, ips, flags and 0xF)
        } catch (e: Exception) {
            return null
        }
    }

    /** Cache key: lower-cased question section (everything after the 12 byte header). */
    fun questionKey(b: ByteArray): String? {
        if (b.size < 17) return null
        return U.hex(b, 12, b.size - 12).lowercase()
    }
}

/** DNS over HTTPS, sent THROUGH the upstream proxy so DNS lookups do not leak your real location. */
object DohClient {
    private val servers = listOf(Pair("1.1.1.1", "cloudflare-dns.com"), Pair("8.8.8.8", "dns.google"))

    fun resolve(proxy: ProxyConfig, query: ByteArray): ByteArray {
        var last: Exception? = null
        for (s in servers) {
            try {
                return post(proxy, s.first, s.second, query)
            } catch (e: Exception) {
                last = e
            }
        }
        throw last ?: IOException("DNS over HTTPS failed")
    }

    private fun post(proxy: ProxyConfig, ip: String, host: String, query: ByteArray): ByteArray {
        val raw = ProxyClient.open(proxy, ip, 443)
        try {
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw, host, 443, true) as SSLSocket
            ssl.soTimeout = 8000
            ssl.startHandshake()
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, ssl.session)) {
                throw IOException("DoH certificate does not match " + host)
            }
            val head = "POST /dns-query HTTP/1.1\r\nHost: " + host +
                "\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: " +
                query.size + "\r\nConnection: close\r\n\r\n"
            val os = ssl.outputStream
            os.write(head.toByteArray(Charsets.ISO_8859_1))
            os.write(query)
            os.flush()
            val ins = ssl.inputStream
            val msgs = ArrayList<HttpMessage>()
            val parser = HttpParser(false, 65536, { false }) { msgs.add(it) }
            val tmp = ByteArray(4096)
            try {
                while (msgs.isEmpty()) {
                    val n = ins.read(tmp)
                    if (n < 0) break
                    parser.feed(tmp, 0, n)
                }
            } catch (e: Exception) {
                if (msgs.isEmpty()) throw e
            }
            if (msgs.isEmpty()) parser.eof()
            val m = msgs.firstOrNull() ?: throw IOException("Empty DoH response")
            if (!m.startLine.contains(" 200")) throw IOException("DoH HTTP error: " + m.startLine)
            return m.body
        } finally {
            try { raw.close() } catch (e: Exception) { /* ignore */ }
        }
    }
}
