package com.luffy.capture.net

import com.luffy.capture.ConnRecord
import java.io.IOException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.random.Random

/**
 * Userspace TCP endpoint that pretends to be the remote server for ONE app connection.
 * The tun thread feeds packets in through onPacket(); a pipeline thread reads the client's bytes with
 * read() and sends server bytes back with sendToClient().
 */
class TcpSession(
    private val eng: TunEngine,
    syn: ParsedPacket,
    val conn: ConnRecord
) {
    companion object {
        val EOF = ByteArray(0)
        const val MAX_PENDING = 512 * 1024
        const val MAX_INFLIGHT = 65535
        const val IDLE_MS = 300_000L
        const val LINGER_MS = 20_000L
    }

    enum class St { CONNECTING, SYN_RCVD, ESTABLISHED, CLOSED }

    private class Seg(val seq: Int, val data: ByteArray, val fin: Boolean) {
        var sent: Long = System.currentTimeMillis()
    }

    val clientIp: Int = syn.srcIp
    val clientPort: Int = syn.srcPort
    val serverIp: Int = syn.dstIp
    val serverPort: Int = syn.dstPort

    @Volatile var state: St = St.CONNECTING
    @Volatile var closeHook: (() -> Unit)? = null
    @Volatile private var rcvNxt: Int = syn.seq + 1
    @Volatile private var lastActivity: Long = System.currentTimeMillis()

    private val isn: Int = Random.nextInt()
    @Volatile private var sndNxt: Int = isn
    private var sndUna: Int = isn
    private var peerWnd: Int = syn.window
    private val mss: Int = minOf(1360, if (syn.mss > 0) syn.mss else 536)
    private val lock = ReentrantLock()
    private val cond = lock.newCondition()
    private val unacked = ArrayDeque<Seg>()
    private val inbound = LinkedBlockingQueue<ByteArray>()
    private val pendingBytes = AtomicInteger(0)
    private var clientFin = false
    private var serverFinSent = false
    private var serverFinAcked = false
    private var dupAcks = 0
    private var rtoCount = 0
    private var synAckTime = 0L
    private var lastProgress = System.currentTimeMillis()
    private var pipelineDone = false
    private var doneAt = 0L
    @Volatile private var refusedData = false

    fun isDead(): Boolean = state == St.CLOSED

    private fun advWindow(): Int = maxOf(0, minOf(65535, MAX_PENDING - pendingBytes.get()))

    private fun emit(seq: Int, ack: Int, flags: Int, data: ByteArray?, off: Int, len: Int, mssOpt: Int) {
        val pkt = PacketBuilder.tcp(serverIp, clientIp, serverPort, clientPort, seq, ack, flags, advWindow(), data, off, len, mssOpt)
        eng.writeTun(pkt, conn)
    }

    private fun sendAck() {
        emit(sndNxt, rcvNxt, F_ACK, null, 0, 0, 0)
    }

    /** Called by the pipeline once the upstream connection is open: accept the app's SYN. */
    fun sendSynAck() {
        lock.lock()
        try {
            if (state != St.CONNECTING) return
            state = St.SYN_RCVD
            sndNxt = isn + 1
            synAckTime = System.currentTimeMillis()
        } finally {
            lock.unlock()
        }
        emit(isn, rcvNxt, F_SYN or F_ACK, null, 0, 0, mss)
    }

    // ------------------------------------------------------------ packets from the app (tun thread)

    fun onPacket(p: ParsedPacket) {
        lastActivity = System.currentTimeMillis()
        if ((p.flags and F_RST) != 0) {
            abort(false)
            return
        }
        val st = state
        if (st == St.CONNECTING || st == St.CLOSED) return
        if ((p.flags and F_SYN) != 0) {
            if (st == St.SYN_RCVD) emit(isn, rcvNxt, F_SYN or F_ACK, null, 0, 0, mss)
            return
        }
        if ((p.flags and F_ACK) == 0) return
        lock.lock()
        try {
            if (state == St.SYN_RCVD) {
                if (p.ack == isn + 1) {
                    state = St.ESTABLISHED
                    sndUna = p.ack
                    lastProgress = System.currentTimeMillis()
                } else return
            }
            processAck(p)
        } finally {
            lock.unlock()
        }
        processData(p)
        checkDone()
    }

    private fun processAck(p: ParsedPacket) {
        val oldWnd = peerWnd
        peerWnd = p.window
        val acked = p.ack - sndUna
        if (acked > 0 && (p.ack - sndNxt) <= 0) {
            sndUna = p.ack
            while (unacked.isNotEmpty()) {
                val sg = unacked.first()
                val end = sg.seq + sg.data.size + (if (sg.fin) 1 else 0)
                if ((end - sndUna) <= 0) {
                    unacked.removeFirst()
                    if (sg.fin) serverFinAcked = true
                } else break
            }
            dupAcks = 0
            rtoCount = 0
            lastProgress = System.currentTimeMillis()
            cond.signalAll()
        } else if (acked == 0 && p.payloadLen == 0 && unacked.isNotEmpty() && (p.flags and (F_SYN or F_FIN)) == 0) {
            dupAcks++
            if (dupAcks >= 3) {
                dupAcks = 0
                emitSeg(unacked.first())
            }
        }
        if (peerWnd != oldWnd) cond.signalAll()
    }

    private fun processData(p: ParsedPacket) {
        val hasFin = (p.flags and F_FIN) != 0
        if (p.payloadLen == 0 && !hasFin) return
        var off = p.payloadOff
        var len = p.payloadLen
        val d = p.seq - rcvNxt
        if (d > 0) {
            sendAck()
            return
        }
        if (d < 0) {
            val skip = -d
            if (skip >= len) {
                len = 0
            } else {
                off += skip
                len -= skip
            }
        }
        if (len > 0) {
            if (pendingBytes.get() + len > MAX_PENDING) {
                refusedData = true
                sendAck()
                return
            }
            val copy = ByteArray(len)
            System.arraycopy(p.raw, off, copy, 0, len)
            pendingBytes.addAndGet(len)
            inbound.add(copy)
            rcvNxt += len
            conn.up.addAndGet(len.toLong())
            conn.upBuf.add(copy, 0, len)
        }
        if (hasFin && !clientFin && (p.seq + p.payloadLen) == rcvNxt) {
            rcvNxt += 1
            clientFin = true
            inbound.add(EOF)
        }
        sendAck()
    }

    private fun checkDone() {
        if (clientFin && serverFinAcked && state != St.CLOSED) {
            state = St.CLOSED
            finishClose()
        }
    }

    private fun finishClose() {
        eng.removeSession(this)
        inbound.clear()
        inbound.add(EOF)
        lock.lock()
        try { cond.signalAll() } finally { lock.unlock() }
        try { closeHook?.invoke() } catch (e: Exception) { /* ignore */ }
    }

    // ------------------------------------------------------------ used by the pipeline thread

    /** Next chunk of bytes from the app. null = timeout, EOF = app closed its side. */
    fun read(timeoutMs: Long): ByteArray? {
        val b = inbound.poll(timeoutMs, TimeUnit.MILLISECONDS) ?: return null
        if (b !== EOF) {
            val left = pendingBytes.addAndGet(-b.size)
            if (refusedData && left < MAX_PENDING / 2) {
                refusedData = false
                if (state != St.CLOSED) sendAck()
            }
        } else {
            inbound.add(EOF)
        }
        return b
    }

    /** Sends bytes to the app, respecting the app's receive window. Blocks while the window is full. */
    fun sendToClient(data: ByteArray, off: Int, len: Int) {
        var o = off
        var remain = len
        while (remain > 0) {
            var seg: Seg? = null
            lock.lock()
            try {
                while (true) {
                    if (state == St.CLOSED) throw IOException("Connection closed")
                    val limit = minOf(peerWnd, MAX_INFLIGHT)
                    val inFlight = sndNxt - sndUna
                    if (inFlight < limit) break
                    cond.await(250, TimeUnit.MILLISECONDS)
                    if (System.currentTimeMillis() - lastProgress > 120_000L) throw IOException("App stopped receiving data")
                }
                val room = minOf(peerWnd, MAX_INFLIGHT) - (sndNxt - sndUna)
                val n = minOf(remain, mss, room)
                val chunk = ByteArray(n)
                System.arraycopy(data, o, chunk, 0, n)
                seg = Seg(sndNxt, chunk, false)
                unacked.addLast(seg)
                sndNxt += n
                o += n
                remain -= n
            } finally {
                lock.unlock()
            }
            conn.down.addAndGet(seg!!.data.size.toLong())
            conn.downBuf.add(seg.data, 0, seg.data.size)
            emitSeg(seg)
        }
    }

    private fun emitSeg(sg: Seg) {
        var flags = F_ACK
        if (sg.fin) flags = flags or F_FIN
        if (sg.data.isNotEmpty()) flags = flags or F_PSH
        emit(sg.seq, rcvNxt, flags, sg.data, 0, sg.data.size, 0)
    }

    /** Tells the app the server finished sending (TCP FIN). */
    fun finToClient() {
        var seg: Seg? = null
        lock.lock()
        try {
            if (state == St.CLOSED || serverFinSent) return
            serverFinSent = true
            seg = Seg(sndNxt, EOF, true)
            unacked.addLast(seg)
            sndNxt += 1
        } finally {
            lock.unlock()
        }
        emitSeg(seg!!)
    }

    fun pipelineFinished() {
        lock.lock()
        try {
            pipelineDone = true
            doneAt = System.currentTimeMillis()
        } finally {
            lock.unlock()
        }
        checkDone()
    }

    /** Close immediately. With sendRst the app sees a connection reset. */
    fun abort(sendRst: Boolean) {
        var wasConnecting = false
        lock.lock()
        try {
            if (state == St.CLOSED) return
            wasConnecting = state == St.CONNECTING
            state = St.CLOSED
        } finally {
            lock.unlock()
        }
        if (sendRst) {
            if (wasConnecting) emit(0, rcvNxt, F_RST or F_ACK, null, 0, 0, 0)
            else emit(sndNxt, rcvNxt, F_RST or F_ACK, null, 0, 0, 0)
        }
        finishClose()
    }

    /** Called about every 250 ms: retransmissions, idle and linger timeouts. */
    fun timers(now: Long) {
        var action = 0 // 1 = abort with RST
        lock.lock()
        try {
            if (state == St.CLOSED) return
            if (state == St.SYN_RCVD && now - synAckTime > 1000) {
                synAckTime = now
                emit(isn, rcvNxt, F_SYN or F_ACK, null, 0, 0, mss)
            }
            val first = unacked.firstOrNull()
            if (first != null) {
                val rto = minOf(8000L, 600L shl minOf(rtoCount, 4))
                if (now - first.sent > rto) {
                    rtoCount++
                    first.sent = now
                    if (rtoCount > 12) action = 1 else emitSeg(first)
                }
            }
            if (now - lastActivity > IDLE_MS && now - lastProgress > IDLE_MS) action = 1
            if (pipelineDone && now - doneAt > LINGER_MS) action = 1
        } finally {
            lock.unlock()
        }
        if (action == 1) abort(true)
    }

    fun touch() {
        lastActivity = System.currentTimeMillis()
    }
}
