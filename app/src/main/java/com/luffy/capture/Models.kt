package com.luffy.capture

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.flow.MutableStateFlow

/** One packet as seen on the tun interface. out = app -> internet, in = internet -> app. */
class PacketRecord(
    val id: Long,
    val ts: Long,
    val out: Boolean,
    val ver: Int,
    val proto: Int,
    val src: String,
    val dst: String,
    val sport: Int,
    val dport: Int,
    val len: Int,
    val flags: Int,
    val seq: Long,
    val ack: Long,
    val payloadLen: Int,
    val ttl: Int,
    val win: Int,
    val connId: Int,
    val snippet: ByteArray,
    val info: String
) {
    fun protoName(): String = when (proto) {
        6 -> "TCP"
        17 -> if (sport == 53 || dport == 53) "DNS" else "UDP"
        1 -> "ICMP"
        58 -> "ICMPv6"
        else -> "IP$proto"
    }
}

/** A TCP or UDP connection (grouped packets). Counters are thread safe. */
class ConnRecord(
    val id: Int,
    val proto: String,
    val dstIp: String,
    val dstPort: Int,
    val srcPort: Int,
    val startTs: Long
) {
    @Volatile var host: String? = null
    @Volatile var lastTs: Long = startTs
    @Volatile var state: String = "OPEN"
    @Volatile var mode: String = "RAW"
    @Volatile var error: String? = null
    @Volatile var sni: String? = null
    val up = AtomicLong(0)
    val down = AtomicLong(0)
    val packets = AtomicInteger(0)
    val upBuf = CappedBuf(32768)
    val downBuf = CappedBuf(32768)

    fun title(): String = (host ?: dstIp) + ":" + dstPort
}

/** A reconstructed HTTP transaction (plain HTTP or decrypted HTTPS), or a TLS metadata-only row. */
class HttpRecord(
    val id: Long,
    val connId: Int,
    val ts: Long,
    val https: Boolean,
    val host: String,
    val port: Int,
    val method: String,
    val path: String,
    val url: String,
    val reqHeaders: List<Pair<String, String>>,
    val reqBody: ByteArray,
    val reqBodyLen: Long,
    val reqTruncated: Boolean,
    val status: Int,
    val statusText: String,
    val respHeaders: List<Pair<String, String>>,
    val respBody: ByteArray,
    val respBodyLen: Long,
    val respTruncated: Boolean,
    val durationMs: Long,
    val tls: List<Pair<String, String>>,
    val note: String?,
    val bodyNote: String?
) {
    @Volatile var filePath: String? = null
    @Volatile var memTrimmed: Boolean = false
    fun isMetaOnly(): Boolean = method == "TLS"

    /** Copy that keeps at most [limit] body bytes in memory (the full data stays in the session file). */
    fun trimmed(limit: Int): HttpRecord {
        if (reqBody.size <= limit && respBody.size <= limit) return this
        val r = HttpRecord(
            id, connId, ts, https, host, port, method, path, url, reqHeaders,
            if (reqBody.size > limit) reqBody.copyOf(limit) else reqBody, reqBodyLen, reqTruncated,
            status, statusText, respHeaders,
            if (respBody.size > limit) respBody.copyOf(limit) else respBody, respBodyLen, respTruncated,
            durationMs, tls, note, bodyNote
        )
        r.filePath = filePath
        r.memTrimmed = true
        return r
    }
    fun header(list: List<Pair<String, String>>, name: String): String? {
        for (p in list) if (p.first.equals(name, ignoreCase = true)) return p.second
        return null
    }
}

class Stats {
    val total = AtomicLong(0)
    val tcp = AtomicLong(0)
    val udp = AtomicLong(0)
    val other = AtomicLong(0)
    val ipv6Dropped = AtomicLong(0)
    val up = AtomicLong(0)
    val down = AtomicLong(0)
    val httpReq = AtomicLong(0)
    val httpsReq = AtomicLong(0)
    val tlsNotDecrypted = AtomicLong(0)
    val captureDropped = AtomicLong(0)
    val dnsQueries = AtomicLong(0)

    fun reset() {
        total.set(0); tcp.set(0); udp.set(0); other.set(0); ipv6Dropped.set(0)
        up.set(0); down.set(0); httpReq.set(0); httpsReq.set(0)
        tlsNotDecrypted.set(0); captureDropped.set(0); dnsQueries.set(0)
    }
}

/** Global live state shared between the VPN engine (writers) and the UI (readers). */
object Capture {
    val running = MutableStateFlow(false)
    val status = MutableStateFlow("Disconnected")
    val error = MutableStateFlow<String?>(null)
    val startedAt = MutableStateFlow(0L)
    val exitInfo = MutableStateFlow("")
    val sessionPath = MutableStateFlow("")
    val tick = MutableStateFlow(0L)

    val packets = Ring<PacketRecord>(20000)
    val conns = Ring<ConnRecord>(1500)
    val http = Ring<HttpRecord>(3000)
    val stats = Stats()
    val hostMap = ConcurrentHashMap<Int, String>()

    fun reset() {
        packets.clear()
        conns.clear()
        http.clear()
        stats.reset()
        hostMap.clear()
        exitInfo.value = ""
        error.value = null
    }
}
