package com.luffy.capture.proxy

import android.util.Base64
import com.luffy.capture.U
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Opens TCP connections THROUGH an upstream proxy: SOCKS5 (with or without user/pass), SOCKS4/4a,
 * HTTP CONNECT (with or without Basic auth) and HTTPS (TLS to the proxy, then CONNECT).
 * AUTO tries the likely types one after another and remembers the one that works.
 */
object ProxyClient {
    private const val CONNECT_TIMEOUT = 8000
    private const val HANDSHAKE_TIMEOUT = 10000

    fun open(p: ProxyConfig, host: String, port: Int): Socket {
        if (p.type != ProxyType.AUTO) return openTyped(p, p.type, host, port)
        val socksFirst = p.port in intArrayOf(1080, 1081, 9050, 9150, 4145, 10800, 10808)
        val order = if (socksFirst) listOf(ProxyType.SOCKS5, ProxyType.SOCKS4, ProxyType.HTTP)
        else listOf(ProxyType.HTTP, ProxyType.SOCKS5, ProxyType.SOCKS4)
        var last: Exception? = null
        for (t in order) {
            try {
                val s = openTyped(p, t, host, port)
                ProxyStore.setType(p.id, t)
                return s
            } catch (e: Exception) {
                last = e
            }
        }
        throw last ?: IOException("Proxy did not answer")
    }

    private fun openTyped(p: ProxyConfig, t: ProxyType, host: String, port: Int): Socket {
        val sock = Socket()
        try {
            sock.tcpNoDelay = true
            sock.connect(InetSocketAddress(p.host, p.port), CONNECT_TIMEOUT)
            sock.soTimeout = HANDSHAKE_TIMEOUT
            var s: Socket = sock
            if (t == ProxyType.HTTPS) s = tlsToProxy(sock, p.host)
            when (t) {
                ProxyType.SOCKS5 -> socks5(s, host, port, p.user, p.pass)
                ProxyType.SOCKS4 -> socks4(s, host, port, p.user)
                else -> httpConnect(s, host, port, p.user, p.pass)
            }
            s.soTimeout = 0
            return s
        } catch (e: Exception) {
            try { sock.close() } catch (x: Exception) { /* ignore */ }
            throw e
        }
    }

    // Free HTTPS proxies often have broken certificates, so the certificate of the PROXY itself is not
    // verified. End-to-end TLS to the real website is still verified normally.
    private fun tlsToProxy(sock: Socket, host: String): Socket {
        val tm = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        })
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, tm, null)
        val ssl = ctx.socketFactory.createSocket(sock, host, sock.port, true) as SSLSocket
        ssl.startHandshake()
        return ssl
    }

    private fun socks5(s: Socket, host: String, port: Int, user: String, pass: String) {
        val out = s.getOutputStream()
        val inp = DataInputStream(s.getInputStream())
        val useAuth = user.isNotEmpty()
        if (useAuth) out.write(byteArrayOf(5, 2, 0, 2)) else out.write(byteArrayOf(5, 1, 0))
        out.flush()
        val ver = inp.readUnsignedByte()
        val method = inp.readUnsignedByte()
        if (ver != 5) throw IOException("Not a SOCKS5 proxy")
        if (method == 0xFF) throw IOException("SOCKS5: no acceptable login method")
        if (method == 2) {
            if (!useAuth) throw IOException("SOCKS5 proxy needs a username and password")
            val u = user.toByteArray(Charsets.UTF_8)
            val pw = pass.toByteArray(Charsets.UTF_8)
            val b = ByteArrayOutputStream()
            b.write(1); b.write(u.size); b.write(u); b.write(pw.size); b.write(pw)
            out.write(b.toByteArray())
            out.flush()
            inp.readUnsignedByte()
            if (inp.readUnsignedByte() != 0) throw IOException("SOCKS5: wrong username or password")
        } else if (method != 0) {
            throw IOException("SOCKS5: unsupported login method $method")
        }
        val req = ByteArrayOutputStream()
        req.write(5); req.write(1); req.write(0)
        val ip4 = U.parseIp4(host)
        if (ip4 != null) {
            req.write(1)
            req.write(ip4 ushr 24); req.write(ip4 ushr 16); req.write(ip4 ushr 8); req.write(ip4)
        } else {
            val hb = host.toByteArray(Charsets.UTF_8)
            req.write(3); req.write(hb.size); req.write(hb)
        }
        req.write(port ushr 8); req.write(port and 0xFF)
        out.write(req.toByteArray())
        out.flush()
        inp.readUnsignedByte()
        val rep = inp.readUnsignedByte()
        inp.readUnsignedByte()
        val atyp = inp.readUnsignedByte()
        if (rep != 0) throw IOException("SOCKS5 connect failed: " + socksError(rep))
        val skip = when (atyp) {
            1 -> 4
            4 -> 16
            3 -> inp.readUnsignedByte()
            else -> throw IOException("SOCKS5: bad reply")
        }
        inp.readFully(ByteArray(skip + 2))
    }

    private fun socksError(c: Int): String = when (c) {
        1 -> "general failure"
        2 -> "not allowed by proxy rules"
        3 -> "network unreachable"
        4 -> "host unreachable"
        5 -> "connection refused"
        6 -> "TTL expired"
        7 -> "command not supported"
        8 -> "address type not supported"
        else -> "error $c"
    }

    private fun socks4(s: Socket, host: String, port: Int, user: String) {
        val out = s.getOutputStream()
        val inp = DataInputStream(s.getInputStream())
        val ip4 = U.parseIp4(host)
        val b = ByteArrayOutputStream()
        b.write(4); b.write(1)
        b.write(port ushr 8); b.write(port and 0xFF)
        if (ip4 != null) {
            b.write(ip4 ushr 24); b.write(ip4 ushr 16); b.write(ip4 ushr 8); b.write(ip4)
        } else {
            b.write(0); b.write(0); b.write(0); b.write(1)
        }
        b.write(user.toByteArray(Charsets.UTF_8))
        b.write(0)
        if (ip4 == null) {
            b.write(host.toByteArray(Charsets.UTF_8))
            b.write(0)
        }
        out.write(b.toByteArray())
        out.flush()
        val reply = ByteArray(8)
        inp.readFully(reply)
        if (reply[1].toInt() != 0x5A) throw IOException("SOCKS4 connect rejected (code " + (reply[1].toInt() and 0xFF) + ")")
    }

    private fun httpConnect(s: Socket, host: String, port: Int, user: String, pass: String) {
        val out = s.getOutputStream()
        val sb = StringBuilder()
        sb.append("CONNECT ").append(host).append(':').append(port).append(" HTTP/1.1\r\n")
        sb.append("Host: ").append(host).append(':').append(port).append("\r\n")
        sb.append("User-Agent: Mozilla/5.0\r\nProxy-Connection: keep-alive\r\n")
        if (user.isNotEmpty()) {
            val cred = Base64.encodeToString((user + ":" + pass).toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
            sb.append("Proxy-Authorization: Basic ").append(cred).append("\r\n")
        }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
        out.flush()
        val inp = s.getInputStream()
        val head = StringBuilder()
        // read byte by byte so we never swallow tunnel data that follows the headers
        while (head.length < 16384) {
            val c = inp.read()
            if (c < 0) throw IOException("Proxy closed the connection")
            head.append(c.toChar())
            val n = head.length
            if (n >= 4 && head[n - 1] == '\n' && head[n - 2] == '\r' && head[n - 3] == '\n' && head[n - 4] == '\r') break
        }
        val first = head.toString().substringBefore("\r\n")
        val code = first.split(" ").getOrNull(1)?.toIntOrNull() ?: 0
        if (code == 407) throw IOException("Proxy requires (correct) username and password")
        if (code !in 200..299) throw IOException("Proxy refused CONNECT: " + first.take(80))
    }

    // ---------------------------------------------------------------- testing

    /** Tests a proxy: returns an updated copy with status, latency, exit IP and country. */
    fun test(p0: ProxyConfig): ProxyConfig {
        val t0 = System.currentTimeMillis()
        try {
            val r = fetchExit(p0)
            val fresh = ProxyStore.get(p0.id) ?: p0
            return fresh.copy(
                status = 1, latencyMs = System.currentTimeMillis() - t0,
                exitIp = r.first, country = r.second, testedAt = System.currentTimeMillis(), lastError = ""
            )
        } catch (e: Exception) {
            val fresh = ProxyStore.get(p0.id) ?: p0
            return fresh.copy(
                status = 2, latencyMs = 0, exitIp = "", country = "",
                testedAt = System.currentTimeMillis(), lastError = (e.message ?: e.javaClass.simpleName).take(120)
            )
        }
    }

    /** Returns (exit IP, country code) as seen by the outside world through this proxy. */
    fun fetchExit(p: ProxyConfig): Pair<String, String> {
        var first: Exception? = null
        try {
            val txt = httpGet(p, "ip-api.com", 80, false, "/json/?fields=status,query,countryCode")
            val ip = Regex("\"query\"\\s*:\\s*\"([^\"]+)\"").find(txt)?.groupValues?.get(1)
            val cc = Regex("\"countryCode\"\\s*:\\s*\"([^\"]+)\"").find(txt)?.groupValues?.get(1) ?: ""
            if (ip != null) return Pair(ip, cc)
            throw IOException("Unexpected answer from proxy")
        } catch (e: Exception) {
            first = e
        }
        try {
            val p2 = ProxyStore.get(p.id) ?: p
            val txt = httpGet(p2, "ipinfo.io", 443, true, "/json")
            val ip = Regex("\"ip\"\\s*:\\s*\"([^\"]+)\"").find(txt)?.groupValues?.get(1)
            val cc = Regex("\"country\"\\s*:\\s*\"([^\"]+)\"").find(txt)?.groupValues?.get(1) ?: ""
            if (ip != null) return Pair(ip, cc)
            throw IOException("Unexpected answer from proxy")
        } catch (e: Exception) {
            throw first ?: e
        }
    }

    private fun httpGet(p: ProxyConfig, host: String, port: Int, tls: Boolean, path: String): String {
        val raw = open(p, host, port)
        try {
            var s: Socket = raw
            if (tls) {
                val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw, host, port, true) as SSLSocket
                ssl.soTimeout = 10000
                ssl.startHandshake()
                s = ssl
            }
            s.soTimeout = 10000
            val req = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            s.getOutputStream().write(req.toByteArray(Charsets.ISO_8859_1))
            s.getOutputStream().flush()
            return readSome(s.getInputStream(), 8192)
        } finally {
            try { raw.close() } catch (e: Exception) { /* ignore */ }
        }
    }

    private fun readSome(ins: InputStream, max: Int): String {
        val out = ByteArrayOutputStream()
        val tmp = ByteArray(2048)
        try {
            while (out.size() < max) {
                val n = ins.read(tmp)
                if (n < 0) break
                out.write(tmp, 0, n)
            }
        } catch (e: SocketTimeoutException) {
            if (out.size() == 0) throw e
        } catch (e: IOException) {
            if (out.size() == 0) throw e
        }
        return String(out.toByteArray(), Charsets.ISO_8859_1)
    }
}
