package com.luffy.capture.net

import android.os.Build
import com.luffy.capture.Capture
import com.luffy.capture.ConnRecord
import com.luffy.capture.Prefs
import com.luffy.capture.U
import com.luffy.capture.cert.CaManager
import com.luffy.capture.proxy.ProxyClient
import com.luffy.capture.proxy.ProxyStore
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Handles ONE app TCP connection from start to end: opens the upstream connection through the proxy,
 * decides what kind of traffic it is (HTTP, TLS, other) and pumps bytes both ways while feeding the
 * HTTP inspector.
 */
class SessionRunner(
    private val eng: TunEngine,
    private val s: TcpSession,
    private val conn: ConnRecord
) : Runnable {

    private var tap: HttpTap? = null

    override fun run() {
        var up: Socket? = null
        var error: String? = null
        try {
            val proxy = ProxyStore.current() ?: throw IOException("No proxy selected. Add one in the Proxies tab.")
            val ip = U.ip4(s.serverIp)
            val sock: Socket = try {
                val x = ProxyClient.open(proxy, ip, s.serverPort)
                ProxyStore.reportSuccess()
                x
            } catch (e: Exception) {
                val sw = ProxyStore.reportFailure()
                if (sw != null) {
                    eng.log("Proxy failed repeatedly, switched to " + sw.label())
                }
                throw IOException("Proxy could not connect to " + ip + ":" + s.serverPort + " (" + (e.message ?: e.javaClass.simpleName) + ")")
            }
            up = sock
            s.closeHook = { try { sock.close() } catch (e: Exception) { /* ignore */ } }
            if (s.isDead()) return
            s.sendSynAck()
            val first = s.read(600)
            if (first === TcpSession.EOF) {
                finishGraceful(sock)
                return
            }
            conn.host = conn.host ?: Capture.hostMap[s.serverIp]
            if (first != null && Tls.looksLikeTls(first, first.size)) {
                handleTls(sock, first)
            } else {
                val http = first != null && looksHttp(first)
                if (http) {
                    conn.mode = "HTTP"
                    val host = conn.host ?: ip
                    tap = HttpTap(conn, false, host, s.serverPort, emptyList(), maxBody()) { eng.onHttp(it) }
                } else {
                    conn.mode = "RAW"
                }
                pump(
                    sock, sock.getInputStream(), sock.getOutputStream(), true, first,
                    { readRaw() }, { b, o, l -> s.sendToClient(b, o, l) }, { s.finToClient() }
                )
            }
        } catch (e: Exception) {
            error = e.message ?: e.javaClass.simpleName
            eng.log("Connection " + conn.title() + " failed: " + error)
            if (!s.isDead()) s.abort(true)
        } finally {
            try { tap?.finish() } catch (e: Exception) { /* ignore */ }
            try { up?.close() } catch (e: Exception) { /* ignore */ }
            eng.finishConn(conn, error)
            s.pipelineFinished()
        }
    }

    private fun maxBody(): Int = maxOf(16, Prefs.maxBodyKb) * 1024

    private fun finishGraceful(sock: Socket) {
        try { sock.close() } catch (e: Exception) { /* ignore */ }
        s.finToClient()
    }

    private fun looksHttp(b: ByteArray): Boolean {
        val t = String(b, 0, minOf(8, b.size), Charsets.ISO_8859_1)
        for (m in listOf("GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ")) {
            if (t.startsWith(m)) return true
        }
        return false
    }

    private fun readRaw(): ByteArray? {
        while (true) {
            val b = s.read(1000)
            if (b == null) {
                if (s.isDead()) return null
                continue
            }
            if (b === TcpSession.EOF) return null
            return b
        }
    }

    // ------------------------------------------------------------------------------- TLS

    private fun handleTls(sock: Socket, first: ByteArray) {
        var rec = first
        var need = Tls.firstRecordSize(rec, rec.size)
        while (need < 0 || rec.size < need) {
            if (need > 20000) break
            val more = s.read(5000) ?: throw IOException("Timed out waiting for the TLS ClientHello")
            if (more === TcpSession.EOF) throw IOException("App closed the connection during TLS setup")
            rec += more
            need = Tls.firstRecordSize(rec, rec.size)
        }
        val hello = Tls.parseClientHello(rec, rec.size)
        val host = hello?.sni ?: Capture.hostMap[s.serverIp] ?: U.ip4(s.serverIp)
        conn.sni = hello?.sni
        conn.host = host
        val info = ArrayList<Pair<String, String>>()
        info.add(Pair("Server name (SNI)", hello?.sni ?: "none sent"))
        info.add(Pair("Destination", U.ip4(s.serverIp) + ":" + s.serverPort))
        if (hello != null) {
            info.add(Pair("Client hello version", hello.legacyVersion))
            if (hello.versions.isNotEmpty()) info.add(Pair("Client supports", hello.versions.joinToString(", ")))
            if (hello.alpn.isNotEmpty()) info.add(Pair("Client ALPN", hello.alpn.joinToString(", ")))
            info.add(Pair("Cipher suites offered", hello.ciphers.toString()))
        }

        if (!Prefs.interceptHttps) {
            conn.mode = "TLS (not decrypted)"
            eng.addTlsRow(conn, host, s.serverPort, info, "Not decrypted: HTTPS interception is turned off in Settings.")
            pump(
                sock, sock.getInputStream(), sock.getOutputStream(), true, rec,
                { readRaw() }, { b, o, l -> s.sendToClient(b, o, l) }, { s.finToClient() }
            )
            return
        }
        if (eng.bypass.contains(host)) {
            conn.mode = "TLS (not decrypted)"
            eng.addTlsRow(
                conn, host, s.serverPort, info,
                "Not decrypted: an earlier connection to this host rejected the Luffy Capture certificate (pinning, or the app ignores user certificates), so it is passed through untouched."
            )
            pump(
                sock, sock.getInputStream(), sock.getOutputStream(), true, rec,
                { readRaw() }, { b, o, l -> s.sendToClient(b, o, l) }, { s.finToClient() }
            )
            return
        }

        // 1) TLS to the real server, through the proxy (certificate is verified normally)
        val ssl: SSLSocket = try {
            val x = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(sock, host, s.serverPort, true) as SSLSocket
            if (Build.VERSION.SDK_INT >= 29) {
                val prm = x.sslParameters
                prm.applicationProtocols = arrayOf("http/1.1")
                x.sslParameters = prm
            }
            x.soTimeout = 15000
            x.startHandshake()
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, x.session)) {
                throw IOException("the server certificate does not match " + host)
            }
            x.soTimeout = 0
            x
        } catch (e: Exception) {
            val msg = "Could not open a secure connection to " + host + ": " + (e.message ?: e.javaClass.simpleName)
            conn.mode = "TLS (upstream failed)"
            eng.addTlsRow(conn, host, s.serverPort, info, msg)
            throw IOException(msg)
        }
        try {
            info.add(Pair("Negotiated version (server)", ssl.session.protocol))
            info.add(Pair("Cipher suite (server)", ssl.session.cipherSuite))
            if (Build.VERSION.SDK_INT >= 29) {
                val ap = ssl.applicationProtocol
                if (!ap.isNullOrEmpty()) info.add(Pair("ALPN (server)", ap))
            }
            val certs = ssl.session.peerCertificates
            if (certs.isNotEmpty() && certs[0] is X509Certificate) {
                val c = certs[0] as X509Certificate
                info.add(Pair("Server certificate", c.subjectX500Principal.name))
                info.add(Pair("Issued by", c.issuerX500Principal.name))
                info.add(Pair("Valid until", U.fmtDateTime(c.notAfter.time)))
            }
        } catch (e: Exception) {
            info.add(Pair("Server certificate", "unavailable: " + e.message))
        }

        // 2) TLS to the app, with a certificate for this host signed by our own CA
        val engine = try {
            val ctx = CaManager.contextFor(host)
            val en = ctx.createSSLEngine()
            en.useClientMode = false
            if (Build.VERSION.SDK_INT >= 29) {
                val prm = en.sslParameters
                prm.applicationProtocols = arrayOf("http/1.1")
                en.sslParameters = prm
            }
            en
        } catch (e: Exception) {
            throw IOException("Could not prepare the interception certificate: " + e.message)
        }
        val pipe = TlsEnginePipe(engine, s, rec)
        try {
            pipe.handshake(15000)
        } catch (e: Exception) {
            eng.bypass.add(host)
            conn.mode = "TLS (app rejected certificate)"
            val why = e.message ?: e.javaClass.simpleName
            eng.addTlsRow(
                conn, host, s.serverPort, info,
                "Not decrypted: the app did not accept the Luffy Capture certificate (" + why + "). " +
                    "It most likely uses certificate pinning or ignores user-installed certificates. " +
                    "Further connections to this host are passed through untouched."
            )
            try { ssl.close() } catch (x: Exception) { /* ignore */ }
            throw IOException("App rejected the certificate for " + host)
        }
        conn.mode = "HTTPS (decrypted)"
        tap = HttpTap(conn, true, host, s.serverPort, info, maxBody()) { eng.onHttp(it) }
        try {
            pump(
                ssl, ssl.inputStream, ssl.outputStream, false, null,
                { pipe.read() }, { b, o, l -> pipe.write(b, o, l) }, {
                    pipe.closeOutbound()
                    s.finToClient()
                }
            )
        } finally {
            pipe.closeOutbound()
        }
    }

    // ------------------------------------------------------------------------------- pumping

    /**
     * Copies data both ways. readClient returns plain app data (null = app closed), writeClient sends data
     * to the app, finishClient closes our side towards the app.
     */
    private fun pump(
        sock: Socket,
        upIn: InputStream,
        upOut: OutputStream,
        canHalfClose: Boolean,
        initial: ByteArray?,
        readClient: () -> ByteArray?,
        writeClient: (ByteArray, Int, Int) -> Unit,
        finishClient: () -> Unit
    ) {
        val failure = arrayOfNulls<Exception>(1)
        val stopped = AtomicBoolean(false)
        var pendingFirst: ByteArray? = initial
        val c2u = Thread({
            try {
                while (!stopped.get()) {
                    val f = pendingFirst
                    val b: ByteArray?
                    if (f != null) {
                        pendingFirst = null
                        b = f
                    } else {
                        b = readClient()
                    }
                    if (b == null) break
                    upOut.write(b)
                    upOut.flush()
                    tap?.client(b, 0, b.size)
                    s.touch()
                }
                if (canHalfClose) {
                    try { sock.shutdownOutput() } catch (e: Exception) { /* ignore */ }
                }
            } catch (e: Exception) {
                if (!stopped.get()) failure[0] = e
                try { sock.close() } catch (x: Exception) { /* ignore */ }
            }
        }, "luffy-c2u")
        c2u.isDaemon = true
        c2u.start()

        val buf = ByteArray(16384)
        try {
            while (true) {
                val n = upIn.read(buf)
                if (n < 0) break
                writeClient(buf, 0, n)
                tap?.server(buf, 0, n)
                s.touch()
            }
            tap?.serverEof()
            finishClient()
        } catch (e: Exception) {
            if (failure[0] == null) failure[0] = e
        }
        // give the app a moment to close its side after our FIN, then stop the other thread
        try { c2u.join(15000) } catch (e: InterruptedException) { /* ignore */ }
        stopped.set(true)
        if (c2u.isAlive) {
            try { sock.close() } catch (e: Exception) { /* ignore */ }
            try { c2u.join(2000) } catch (e: InterruptedException) { /* ignore */ }
        }
        val f = failure[0]
        if (f != null && !s.isDead()) throw f
    }
}
