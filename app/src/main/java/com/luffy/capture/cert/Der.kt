package com.luffy.capture.cert

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/** Minimal DER encoder, just enough to build X.509 certificates without extra libraries. */
object Der {
    fun concat(vararg parts: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        for (p in parts) out.write(p)
        return out.toByteArray()
    }

    fun lenBytes(n: Int): ByteArray {
        return if (n < 128) byteArrayOf(n.toByte())
        else if (n < 256) byteArrayOf(0x81.toByte(), n.toByte())
        else if (n < 65536) byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
        else byteArrayOf(0x83.toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte())
    }

    fun tlv(tag: Int, content: ByteArray): ByteArray = concat(byteArrayOf(tag.toByte()), lenBytes(content.size), content)

    fun seq(vararg parts: ByteArray): ByteArray = tlv(0x30, concat(*parts))
    fun set(vararg parts: ByteArray): ByteArray = tlv(0x31, concat(*parts))
    fun integer(v: BigInteger): ByteArray = tlv(0x02, v.toByteArray())
    fun nul(): ByteArray = byteArrayOf(0x05, 0x00)
    fun bool(v: Boolean): ByteArray = tlv(0x01, byteArrayOf(if (v) 0xFF.toByte() else 0x00))
    fun utf8(s: String): ByteArray = tlv(0x0C, s.toByteArray(Charsets.UTF_8))
    fun octet(b: ByteArray): ByteArray = tlv(0x04, b)
    fun bitString(b: ByteArray, unusedBits: Int): ByteArray = tlv(0x03, concat(byteArrayOf(unusedBits.toByte()), b))

    fun oid(s: String): ByteArray {
        val parts = s.split(".").map { it.toLong() }
        val out = ByteArrayOutputStream()
        out.write((parts[0] * 40 + parts[1]).toInt())
        for (i in 2 until parts.size) {
            var v = parts[i]
            val tmp = ArrayList<Int>()
            tmp.add((v and 0x7F).toInt())
            v = v shr 7
            while (v > 0) {
                tmp.add(((v and 0x7F) or 0x80).toInt())
                v = v shr 7
            }
            for (j in tmp.indices.reversed()) out.write(tmp[j])
        }
        return tlv(0x06, out.toByteArray())
    }

    /** UTCTime is valid for years up to 2049; later dates use GeneralizedTime. */
    fun time(ms: Long): ByteArray {
        val tz = TimeZone.getTimeZone("UTC")
        val cal = java.util.Calendar.getInstance(tz)
        cal.timeInMillis = ms
        return if (cal.get(java.util.Calendar.YEAR) < 2050) {
            val f = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US)
            f.timeZone = tz
            tlv(0x17, f.format(Date(ms)).toByteArray(Charsets.US_ASCII))
        } else {
            val f = SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US)
            f.timeZone = tz
            tlv(0x18, f.format(Date(ms)).toByteArray(Charsets.US_ASCII))
        }
    }

    fun name(cn: String, org: String?): ByteArray {
        val rdns = ArrayList<ByteArray>()
        if (org != null) rdns.add(set(seq(oid("2.5.4.10"), utf8(org))))
        rdns.add(set(seq(oid("2.5.4.3"), utf8(cn))))
        return seq(*rdns.toTypedArray())
    }

    fun extension(oidStr: String, critical: Boolean, inner: ByteArray): ByteArray {
        val o = oid(oidStr)
        return if (critical) seq(o, bool(true), octet(inner)) else seq(o, octet(inner))
    }
}
