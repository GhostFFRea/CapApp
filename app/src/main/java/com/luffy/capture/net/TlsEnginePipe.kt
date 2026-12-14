package com.luffy.capture.net

import java.io.IOException
import java.nio.ByteBuffer
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLEngineResult.HandshakeStatus

/**
 * Runs a server-side TLS session (SSLEngine) on top of the userspace TCP stream of one app connection.
 * Encrypted bytes come from / go to the TcpSession; plain bytes are what the app really sent.
 */
class TlsEnginePipe(
    private val engine: SSLEngine,
    private val s: TcpSession,
    initial: ByteArray
) {
    private var netIn: ByteBuffer = ByteBuffer.allocate(maxOf(engine.session.packetBufferSize, 17000) * 2)
    private var appIn: ByteBuffer = ByteBuffer.allocate(maxOf(engine.session.applicationBufferSize, 17000))
    private var outBuf: ByteBuffer = ByteBuffer.allocate(maxOf(engine.session.packetBufferSize, 17000))
    private val wrapLock = Any()
    private var deadline = 0L

    init {
        addNet(initial)
    }

    private fun addNet(b: ByteArray) {
        if (netIn.remaining() < b.size) {
            val bigger = ByteBuffer.allocate(netIn.position() + b.size + 20000)
            netIn.flip()
            bigger.put(netIn)
            netIn = bigger
        }
        netIn.put(b)
    }

    /** Reads more encrypted bytes from the app. Returns false when the connection is finished. */
    private fun fill(): Boolean {
        while (true) {
            if (s.isDead()) return false
            if (deadline > 0 && System.currentTimeMillis() > deadline) throw IOException("TLS handshake timed out")
            val b = s.read(500) ?: continue
            if (b === TcpSession.EOF) return false
            addNet(b)
            return true
        }
    }

    private fun runTasks() {
        var t = engine.delegatedTask
        while (t != null) {
            t.run()
            t = engine.delegatedTask
        }
    }

    private fun unwrapOnce(): SSLEngineResult {
        while (true) {
            netIn.flip()
            appIn.clear()
            val res = try {
                engine.unwrap(netIn, appIn)
            } finally {
                netIn.compact()
            }
            if (res.status == SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                if (!fill()) throw IOException("Connection closed during TLS")
                continue
            }
            if (res.status == SSLEngineResult.Status.BUFFER_OVERFLOW) {
                appIn = ByteBuffer.allocate(appIn.capacity() * 2)
                continue
            }
            return res
        }
    }

    private fun wrapAndSend(src: ByteBuffer): SSLEngineResult {
        synchronized(wrapLock) {
            while (true) {
                outBuf.clear()
                val res = engine.wrap(src, outBuf)
                if (res.status == SSLEngineResult.Status.BUFFER_OVERFLOW) {
                    outBuf = ByteBuffer.allocate(outBuf.capacity() * 2)
                    continue
                }
                outBuf.flip()
                if (outBuf.hasRemaining()) {
                    val bytes = ByteArray(outBuf.remaining())
                    outBuf.get(bytes)
                    s.sendToClient(bytes, 0, bytes.size)
                }
                if (res.status == SSLEngineResult.Status.CLOSED && res.bytesProduced() == 0) {
                    throw IOException("TLS closed")
                }
                return res
            }
        }
    }

    /** Performs the TLS handshake with the app. Throws if the app rejects our certificate. */
    fun handshake(timeoutMs: Long) {
        deadline = System.currentTimeMillis() + timeoutMs
        try {
            engine.beginHandshake()
            var finished = false
            while (!finished) {
                when (engine.handshakeStatus) {
                    HandshakeStatus.NEED_TASK -> runTasks()
                    HandshakeStatus.NEED_WRAP -> {
                        val r = wrapAndSend(ByteBuffer.allocate(0))
                        if (r.handshakeStatus == HandshakeStatus.FINISHED) finished = true
                    }
                    HandshakeStatus.NEED_UNWRAP, HandshakeStatus.NEED_UNWRAP_AGAIN -> {
                        val r = unwrapOnce()
                        if (r.status == SSLEngineResult.Status.CLOSED) throw IOException("App closed the TLS connection")
                        if (r.handshakeStatus == HandshakeStatus.FINISHED) finished = true
                    }
                    else -> finished = true
                }
            }
        } finally {
            deadline = 0
        }
    }

    /** Next chunk of decrypted data from the app, or null when the app closed the connection. */
    fun read(): ByteArray? {
        while (true) {
            val hs = engine.handshakeStatus
            if (hs == HandshakeStatus.NEED_TASK) { runTasks(); continue }
            if (hs == HandshakeStatus.NEED_WRAP) { wrapAndSend(ByteBuffer.allocate(0)); continue }
            val res = try {
                unwrapOnce()
            } catch (e: IOException) {
                return null
            }
            if (res.status == SSLEngineResult.Status.CLOSED) return null
            if (res.bytesProduced() > 0) {
                appIn.flip()
                val out = ByteArray(appIn.remaining())
                appIn.get(out)
                return out
            }
        }
    }

    /** Encrypts plain bytes and sends them to the app. */
    fun write(b: ByteArray, off: Int, len: Int) {
        var o = off
        val end = off + len
        while (o < end) {
            val chunk = minOf(end - o, 16000)
            val src = ByteBuffer.wrap(b, o, chunk)
            while (src.hasRemaining()) {
                val r = wrapAndSend(src)
                if (r.handshakeStatus == HandshakeStatus.NEED_TASK) runTasks()
            }
            o += chunk
        }
    }

    fun closeOutbound() {
        try {
            engine.closeOutbound()
            wrapAndSend(ByteBuffer.allocate(0))
        } catch (e: Exception) {
            // connection already gone
        }
    }
}
