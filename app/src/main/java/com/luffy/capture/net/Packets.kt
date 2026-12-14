package com.luffy.capture.net

import com.luffy.capture.U
import java.util.concurrent.atomic.AtomicInteger

const val F_FIN = 0x01
const val F_SYN = 0x02
const val F_RST = 0x04
const val F_PSH = 0x08
const val F_ACK = 0x10

/** A parsed IP packet. Only fields needed by the engine and the capture views are extracted. */
class ParsedPacket {
    var raw: ByteArray = ByteArray(0)
    var totalLen = 0
    var version = 4
    var proto = 0
    var ttl = 0
    var srcIp = 0
    var dstIp = 0
    var ipHdrLen = 0
    var srcPort = 0
    var dstPort = 0
    var flags = 0
    var seq = 0
    var ack = 0
    var window = 0
    var mss = 0
    var payloadOff = 0
    var payloadLen = 0

    fun srcStr(): String = if (version == 4) U.ip4(srcIp) else ip6(12)
    fun dstStr(): String = if (version == 4) U.ip4(dstIp) else ip6(24)

    private fun ip6(off: Int): String {
        val sb = StringBuilder()
        for (i in 0 until 8) {
            if (i > 0) sb.append(':')
            val v = ((raw[off + i * 2].toInt() and 0xFF) shl 8) or (raw[off + i * 2 + 1].toInt() and 0xFF)
            sb.append(Integer.toHexString(v))
        }
        return sb.toString()
    }
}

object Packets {
    fun u16(b: ByteArray, o: Int): Int = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
    fun i32(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

    fun put16(b: ByteArray, o: Int, v: Int) {
        b[o] = (v ushr 8).toByte()
        b[o + 1] = v.toByte()
    }

    fun put32(b: ByteArray, o: Int, v: Int) {
        b[o] = (v ushr 24).toByte()
        b[o + 1] = (v ushr 16).toByte()
        b[o + 2] = (v ushr 8).toByte()
        b[o + 3] = v.toByte()
    }

    fun parse(b: ByteArray, len: Int): ParsedPacket? {
        if (len < 20) return null
        val v = (b[0].toInt() ushr 4) and 0xF
        val p = ParsedPacket()
        p.raw = b
        p.totalLen = len
        if (v == 4) {
            val ihl = (b[0].toInt() and 0x0F) * 4
            if (ihl < 20 || len < ihl) return null
            val total = u16(b, 2)
            val l = if (total in ihl..len) total else len
            p.totalLen = l
            p.version = 4
            p.ttl = b[8].toInt() and 0xFF
            p.proto = b[9].toInt() and 0xFF
            p.srcIp = i32(b, 12)
            p.dstIp = i32(b, 16)
            p.ipHdrLen = ihl
            val fragField = u16(b, 6)
            val fragmented = (fragField and 0x1FFF) != 0 || (fragField and 0x2000) != 0
            if (fragmented) {
                p.proto = 0x100 + p.proto // marks "unsupported fragment"
                return p
            }
            parseTransport(p, ihl, l)
            return p
        } else if (v == 6) {
            if (len < 40) return null
            p.version = 6
            p.ipHdrLen = 40
            p.proto = b[6].toInt() and 0xFF
            p.ttl = b[7].toInt() and 0xFF
            p.totalLen = minOf(len, 40 + u16(b, 4))
            parseTransport(p, 40, p.totalLen)
            return p
        }
        return null
    }

    private fun parseTransport(p: ParsedPacket, off: Int, end: Int) {
        val b = p.raw
        if (p.proto == 6 && end >= off + 20) {
            p.srcPort = u16(b, off)
            p.dstPort = u16(b, off + 2)
            p.seq = i32(b, off + 4)
            p.ack = i32(b, off + 8)
            val dataOff = ((b[off + 12].toInt() ushr 4) and 0xF) * 4
            p.flags = b[off + 13].toInt() and 0x3F
            p.window = u16(b, off + 14)
            if (dataOff < 20 || off + dataOff > end) {
                p.payloadOff = end
                p.payloadLen = 0
                return
            }
            p.payloadOff = off + dataOff
            p.payloadLen = end - p.payloadOff
            // options: look for MSS
            var o = off + 20
            val optEnd = off + dataOff
            while (o < optEnd) {
                val kind = b[o].toInt() and 0xFF
                if (kind == 0) break
                if (kind == 1) { o++; continue }
                if (o + 1 >= optEnd) break
                val ol = b[o + 1].toInt() and 0xFF
                if (ol < 2) break
                if (kind == 2 && ol == 4 && o + 3 < optEnd) p.mss = u16(b, o + 2)
                o += ol
            }
        } else if (p.proto == 17 && end >= off + 8) {
            p.srcPort = u16(b, off)
            p.dstPort = u16(b, off + 2)
            p.payloadOff = off + 8
            p.payloadLen = maxOf(0, minOf(u16(b, off + 4) - 8, end - (off + 8)))
        } else {
            p.payloadOff = off
            p.payloadLen = maxOf(0, end - off)
        }
    }
}

object PacketBuilder {
    private val ipId = AtomicInteger(1)

    fun checksum(b: ByteArray, off: Int, len: Int, initial: Long): Int {
        var sum = initial
        var i = off
        val end = off + len
        while (i + 1 < end) {
            sum += ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (b[i].toInt() and 0xFF) shl 8
        while ((sum ushr 16) != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun pseudo(src: Int, dst: Int, proto: Int, len: Int): Long {
        return ((src ushr 16) and 0xFFFF).toLong() + (src and 0xFFFF).toLong() +
            ((dst ushr 16) and 0xFFFF).toLong() + (dst and 0xFFFF).toLong() + proto.toLong() + len.toLong()
    }

    private fun ipHeader(out: ByteArray, total: Int, proto: Int, src: Int, dst: Int) {
        out[0] = 0x45
        out[1] = 0
        Packets.put16(out, 2, total)
        Packets.put16(out, 4, ipId.getAndIncrement() and 0xFFFF)
        Packets.put16(out, 6, 0x4000)
        out[8] = 64
        out[9] = proto.toByte()
        Packets.put16(out, 10, 0)
        Packets.put32(out, 12, src)
        Packets.put32(out, 16, dst)
        Packets.put16(out, 10, checksum(out, 0, 20, 0))
    }

    fun tcp(
        srcIp: Int, dstIp: Int, srcPort: Int, dstPort: Int,
        seq: Int, ack: Int, flags: Int, window: Int,
        data: ByteArray?, off: Int, len: Int, mss: Int
    ): ByteArray {
        val optLen = if (mss > 0) 4 else 0
        val tcpLen = 20 + optLen + len
        val total = 20 + tcpLen
        val out = ByteArray(total)
        ipHeader(out, total, 6, srcIp, dstIp)
        val t = 20
        Packets.put16(out, t, srcPort)
        Packets.put16(out, t + 2, dstPort)
        Packets.put32(out, t + 4, seq)
        Packets.put32(out, t + 8, ack)
        out[t + 12] = (((20 + optLen) / 4) shl 4).toByte()
        out[t + 13] = flags.toByte()
        Packets.put16(out, t + 14, window)
        if (mss > 0) {
            out[t + 20] = 2
            out[t + 21] = 4
            Packets.put16(out, t + 22, mss)
        }
        if (len > 0 && data != null) System.arraycopy(data, off, out, t + 20 + optLen, len)
        val cs = checksum(out, t, tcpLen, pseudo(srcIp, dstIp, 6, tcpLen))
        Packets.put16(out, t + 16, cs)
        return out
    }

    fun udp(srcIp: Int, dstIp: Int, srcPort: Int, dstPort: Int, data: ByteArray): ByteArray {
        val udpLen = 8 + data.size
        val total = 20 + udpLen
        val out = ByteArray(total)
        ipHeader(out, total, 17, srcIp, dstIp)
        val t = 20
        Packets.put16(out, t, srcPort)
        Packets.put16(out, t + 2, dstPort)
        Packets.put16(out, t + 4, udpLen)
        System.arraycopy(data, 0, out, t + 8, data.size)
        var cs = checksum(out, t, udpLen, pseudo(srcIp, dstIp, 17, udpLen))
        if (cs == 0) cs = 0xFFFF
        Packets.put16(out, t + 6, cs)
        return out
    }

    /** ICMP "port unreachable": makes apps give up quickly on blocked UDP (for example QUIC). */
    fun icmpPortUnreachable(orig: ParsedPacket, serverIp: Int): ByteArray? {
        if (orig.version != 4) return null
        val quote = minOf(orig.ipHdrLen + 8, orig.totalLen)
        val icmpLen = 8 + quote
        val total = 20 + icmpLen
        val out = ByteArray(total)
        ipHeader(out, total, 1, serverIp, orig.srcIp)
        out[20] = 3
        out[21] = 3
        System.arraycopy(orig.raw, 0, out, 28, quote)
        Packets.put16(out, 22, checksum(out, 20, icmpLen, 0))
        return out
    }
}
