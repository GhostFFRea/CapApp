package com.luffy.capture.net

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import com.luffy.capture.Capture
import com.luffy.capture.ConnRecord
import com.luffy.capture.HttpRecord
import com.luffy.capture.PacketRecord
import com.luffy.capture.Prefs
import com.luffy.capture.U
import com.luffy.capture.proxy.ProxyStore
import com.luffy.capture.store.CaptureSession
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Heart of the app: reads every packet the phone sends into the tun interface, forwards TCP through the
 * upstream proxy (via a userspace TCP stack), answers DNS through the proxy (DNS over HTTPS), blocks UDP
 * and IPv6 so nothing leaks outside the proxy, and records everything for the inspector.
 */
class TunEngine(
    private val pfd: ParcelFileDescriptor,
    val sess: CaptureSession
) {
    companion object {
        const val FAKE_DNS_IP = 0x0A080001 // 10.8.0.1
        const val CLIENT_IP = 0x0A080002   // 10.8.0.2
        const val MAX_SESSIONS = 600
    }

    private val running = AtomicBoolean(true)
    private val sessions = ConcurrentHashMap<Long, TcpSession>()
    private val udpConns = ConcurrentHashMap<Long, ConnRecord>()
    private val connIds = AtomicInteger(0)
    private val pktIds = AtomicLong(0)
    private val outLock = Any()
    private val out = FileOutputStream(pfd.fileDescriptor)
    private val executor: ExecutorService = Executors.newCachedThreadPool { r ->
        val t = Thread(r, "luffy-worker")
        t.isDaemon = true
        t
    }
    private val dnsExecutor: ExecutorService = Executors.newFixedThreadPool(6) { r ->
        val t = Thread(r, "luffy-dns")
        t.isDaemon = true
        t
    }
    private val dnsCache = ConcurrentHashMap<String, Pair<Long, ByteArray>>()

    /** Hosts whose apps refused our certificate: they are passed through untouched from then on. */
    val bypass: MutableSet<String> = ConcurrentHashMap.newKeySet<String>()

    @Volatile var captureOn: Boolean = Prefs.captureEnabled
    private var readerThread: Thread? = null
    private var tickerThread: Thread? = null

    fun start() {
        readerThread = Thread({ readLoop() }, "luffy-tun-reader").also { it.isDaemon = true; it.start() }
        tickerThread = Thread({ tickLoop() }, "luffy-ticker").also { it.isDaemon = true; it.start() }
    }

    fun log(msg: String) = sess.log(msg)

    // ------------------------------------------------------------------ reading packets

    private fun readLoop() {
        val input = FileInputStream(pfd.fileDescriptor)
        val buf = ByteArray(32768)
        val pfds = arrayOf(StructPollfd())
        pfds[0].fd = pfd.fileDescriptor
        pfds[0].events = OsConstants.POLLIN.toShort()
        try {
            while (running.get()) {
                val ready = try {
                    Os.poll(pfds, 250)
                } catch (e: ErrnoException) {
                    if (e.errno == OsConstants.EINTR) continue
                    throw e
                }
                if (ready <= 0) continue
                val rev = pfds[0].revents.toInt()
                if ((rev and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL)) != 0) break
                if ((rev and OsConstants.POLLIN) == 0) continue
                val n = input.read(buf)
                if (n < 0) break
                if (n == 0) continue
                try {
                    handlePacket(buf, n)
                } catch (e: Exception) {
                    log("Packet handling error: " + e.javaClass.simpleName + " " + e.message)
                }
            }
        } catch (e: Exception) {
            if (running.get()) {
                Capture.error.value = "Tunnel stopped: " + (e.message ?: e.javaClass.simpleName)
                log("Tun read loop ended: " + e)
            }
        }
    }

    private fun tcpKey(srcPort: Int, dstPort: Int, dstIp: Int): Long =
        (srcPort.toLong() shl 48) or (dstPort.toLong() shl 32) or (dstIp.toLong() and 0xFFFFFFFFL)

    private fun handlePacket(b: ByteArray, n: Int) {
        val p = Packets.parse(b, n) ?: return
        if (p.version == 6) {
            Capture.stats.ipv6Dropped.incrementAndGet()
            record(p, true, null)
            return
        }
        when (p.proto) {
            6 -> handleTcp(p)
            17 -> handleUdp(p)
            else -> record(p, true, null)
        }
    }

    private fun newConn(proto: String, dstIp: Int, dstPort: Int, srcPort: Int): ConnRecord {
        val c = ConnRecord(connIds.incrementAndGet(), proto, U.ip4(dstIp), dstPort, srcPort, System.currentTimeMillis())
        c.host = Capture.hostMap[dstIp]
        if (captureOn) Capture.conns.add(c)
        return c
    }

    private fun handleTcp(p: ParsedPacket) {
        val key = tcpKey(p.srcPort, p.dstPort, p.dstIp)
        var s = sessions[key]
        if (s != null && s.state == TcpSession.St.CLOSED) {
            sessions.remove(key, s)
            s = null
        }
        if (s == null) {
            val isSyn = (p.flags and F_SYN) != 0 && (p.flags and F_ACK) == 0
            if (!isSyn || sessions.size >= MAX_SESSIONS || p.dstIp == FAKE_DNS_IP) {
                record(p, true, null)
                if ((p.flags and F_RST) == 0) sendStrayRst(p)
                return
            }
            val conn = newConn("TCP", p.dstIp, p.dstPort, p.srcPort)
            val ns = TcpSession(this, p, conn)
            sessions[key] = ns
            record(p, true, conn)
            executor.execute(SessionRunner(this, ns, conn))
            return
        }
        record(p, true, s.conn)
        s.onPacket(p)
    }

    private fun sendStrayRst(p: ParsedPacket) {
        val pkt: ByteArray = if ((p.flags and F_ACK) != 0) {
            PacketBuilder.tcp(p.dstIp, p.srcIp, p.dstPort, p.srcPort, p.ack, 0, F_RST, 0, null, 0, 0, 0)
        } else {
            var ackNum = p.seq + p.payloadLen
            if ((p.flags and F_SYN) != 0) ackNum += 1
            if ((p.flags and F_FIN) != 0) ackNum += 1
            PacketBuilder.tcp(p.dstIp, p.srcIp, p.dstPort, p.srcPort, 0, ackNum, F_RST or F_ACK, 0, null, 0, 0, 0)
        }
        writeTun(pkt, null)
    }

    fun removeSession(s: TcpSession) {
        sessions.remove(tcpKey(s.clientPort, s.serverPort, s.serverIp), s)
        finishConn(s.conn, null)
    }

    private fun handleUdp(p: ParsedPacket) {
        if (p.dstPort == 53) {
            handleDns(p)
            return
        }
        val key = tcpKey(p.srcPort, p.dstPort, p.dstIp)
        val conn = udpConns.getOrPut(key) { newConn("UDP", p.dstIp, p.dstPort, p.srcPort) }
        record(p, true, conn)
        conn.up.addAndGet(p.payloadLen.toLong())
        conn.state = "BLOCKED"
        conn.mode = "UDP blocked"
        conn.error = "UDP cannot be sent through a normal proxy. Apps fall back to TCP (QUIC/HTTP3 is blocked on purpose)."
        val icmp = PacketBuilder.icmpPortUnreachable(p, p.dstIp)
        if (icmp != null) writeTun(icmp, conn)
    }

    // ------------------------------------------------------------------ DNS (through the proxy)

    private fun handleDns(p: ParsedPacket) {
        val key = tcpKey(p.srcPort, p.dstPort, p.dstIp)
        val conn = udpConns.getOrPut(key) { newConn("DNS", p.dstIp, p.dstPort, p.srcPort) }
        record(p, true, conn)
        Capture.stats.dnsQueries.incrementAndGet()
        conn.up.addAndGet(p.payloadLen.toLong())
        val query = p.raw.copyOfRange(p.payloadOff, p.payloadOff + p.payloadLen)
        val srcIp = p.srcIp
        val dstIp = p.dstIp
        val srcPort = p.srcPort
        val dstPort = p.dstPort
        dnsExecutor.execute {
            var resp: ByteArray? = null
            try {
                val proxy = ProxyStore.current() ?: throw IOException("no proxy selected")
                val ck = Dns.questionKey(query)
                val hit = if (ck != null) dnsCache[ck] else null
                val got: ByteArray
                if (hit != null && System.currentTimeMillis() - hit.first < 60_000L) {
                    got = hit.second.copyOf()
                    got[0] = query[0]
                    got[1] = query[1]
                } else {
                    got = DohClient.resolve(proxy, query)
                    if (ck != null && got.size > 12) dnsCache[ck] = Pair(System.currentTimeMillis(), got.copyOf())
                }
                resp = got
                val m = Dns.parse(got)
                if (m != null) for (ip in m.ips) {
                    if (Capture.hostMap.size > 8000) Capture.hostMap.clear()
                    Capture.hostMap[ip] = m.qname
                }
            } catch (e: Exception) {
                log("DNS failed: " + (e.message ?: e.javaClass.simpleName))
                if (query.size >= 12) {
                    val f = query.copyOf()
                    f[2] = 0x81.toByte()
                    f[3] = 0x82.toByte()
                    for (i in 6..11) f[i] = 0
                    resp = f
                }
            }
            val r = resp
            if (r != null && running.get()) {
                conn.down.addAndGet(r.size.toLong())
                writeTun(PacketBuilder.udp(dstIp, srcIp, dstPort, srcPort, r), conn)
            }
        }
    }

    // ------------------------------------------------------------------ writing packets

    /** Sends a packet to the apps (through the tun interface) and records it. */
    fun writeTun(pkt: ByteArray, conn: ConnRecord?) {
        if (!running.get()) return
        synchronized(outLock) {
            try {
                out.write(pkt)
            } catch (e: IOException) {
                if (running.get()) log("tun write failed: " + e.message)
            }
        }
        val p = Packets.parse(pkt, pkt.size) ?: return
        record(p, false, conn)
    }

    // ------------------------------------------------------------------ capture / recording

    private fun record(p: ParsedPacket, out: Boolean, conn: ConnRecord?) {
        val st = Capture.stats
        st.total.incrementAndGet()
        if (p.proto == 6) st.tcp.incrementAndGet() else if (p.proto == 17) st.udp.incrementAndGet() else st.other.incrementAndGet()
        if (out) st.up.addAndGet(p.totalLen.toLong()) else st.down.addAndGet(p.totalLen.toLong())
        if (!captureOn) return
        val now = System.currentTimeMillis()
        if (conn != null) {
            conn.packets.incrementAndGet()
            conn.lastTs = now
        }
        val sn = minOf(p.payloadLen, 512)
        val snippet = if (sn > 0) p.raw.copyOfRange(p.payloadOff, p.payloadOff + sn) else ByteArray(0)
        var info = ""
        if (p.proto == 17 && (p.srcPort == 53 || p.dstPort == 53) && p.payloadLen > 12) {
            val m = Dns.parse(p.raw.copyOfRange(p.payloadOff, p.payloadOff + p.payloadLen))
            if (m != null) {
                info = Dns.typeName(m.qtype) + " " + m.qname
                if (m.response) info += "  ->  " + (if (m.answers.isEmpty()) "no answer" else m.answers.joinToString(", "))
            }
        } else if (p.proto == 17 && p.dstPort == 443) {
            info = "QUIC/UDP blocked, app will fall back to TCP"
        } else if (p.version == 6) {
            info = "IPv6 blocked (apps fall back to IPv4)"
        }
        val rec = PacketRecord(
            id = pktIds.incrementAndGet(), ts = now, out = out, ver = p.version, proto = p.proto,
            src = p.srcStr(), dst = p.dstStr(), sport = p.srcPort, dport = p.dstPort, len = p.totalLen,
            flags = p.flags, seq = p.seq.toLong() and 0xFFFFFFFFL, ack = p.ack.toLong() and 0xFFFFFFFFL,
            payloadLen = p.payloadLen, ttl = p.ttl, win = p.window, connId = conn?.id ?: -1,
            snippet = snippet, info = info
        )
        Capture.packets.add(rec)
        sess.pcap.offer(now, p.raw, p.totalLen)
    }

    fun onHttp(rec: HttpRecord) {
        if (!captureOn) return
        if (rec.https) Capture.stats.httpsReq.incrementAndGet() else Capture.stats.httpReq.incrementAndGet()
        sess.writeHttp(rec)
        val mem = rec.trimmed(131072)
        mem.filePath = rec.filePath
        Capture.http.add(mem)
    }

    /** Adds a metadata-only row to the HTTPS list for TLS connections that could not be decrypted. */
    fun addTlsRow(conn: ConnRecord, host: String, port: Int, tls: List<Pair<String, String>>, note: String) {
        Capture.stats.tlsNotDecrypted.incrementAndGet()
        if (!captureOn) return
        val rec = HttpRecord(
            id = HttpTap.ids.incrementAndGet(), connId = conn.id, ts = System.currentTimeMillis(), https = true,
            host = host, port = port, method = "TLS", path = "", url = "https://" + host,
            reqHeaders = emptyList(), reqBody = ByteArray(0), reqBodyLen = 0, reqTruncated = false,
            status = 0, statusText = "", respHeaders = emptyList(), respBody = ByteArray(0),
            respBodyLen = 0, respTruncated = false, durationMs = 0, tls = tls, note = note, bodyNote = null
        )
        Capture.http.add(rec)
        sess.writeHttp(rec)
    }

    private val finished = ConcurrentHashMap.newKeySet<Int>()

    /** Marks a TCP connection finished and saves its stream file once. */
    fun finishConn(c: ConnRecord, error: String?) {
        if (error != null && c.error == null) c.error = error
        if (c.state == "OPEN") c.state = if (c.error != null) "ERROR" else "CLOSED"
        if (!finished.add(c.id)) return
        if (captureOn && c.proto == "TCP" && (c.up.get() > 0 || c.down.get() > 0)) sess.writeConn(c)
    }

    // ------------------------------------------------------------------ housekeeping

    private fun tickLoop() {
        var n = 0
        while (running.get()) {
            try {
                Thread.sleep(250)
            } catch (e: InterruptedException) {
                return
            }
            n++
            val now = System.currentTimeMillis()
            for (s in sessions.values) {
                try { s.timers(now) } catch (e: Exception) { log("timer error: " + e.message) }
            }
            if (n % 3 == 0) Capture.tick.value = now
            if (n % 20 == 0) {
                captureOn = Prefs.captureEnabled
                sess.writeMeta("running")
            }
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        try { pfd.close() } catch (e: Exception) { /* ignore */ }
        for (s in sessions.values) {
            try { s.abort(false) } catch (e: Exception) { /* ignore */ }
        }
        sessions.clear()
        executor.shutdownNow()
        dnsExecutor.shutdownNow()
        try { readerThread?.join(1000) } catch (e: InterruptedException) { /* ignore */ }
    }
}
