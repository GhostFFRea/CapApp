package com.luffy.capture

import com.luffy.capture.cert.Der
import com.luffy.capture.net.F_ACK
import com.luffy.capture.net.F_SYN
import com.luffy.capture.net.HttpMessage
import com.luffy.capture.net.HttpParser
import com.luffy.capture.net.PacketBuilder
import com.luffy.capture.net.Packets
import com.luffy.capture.proxy.ProxyParser
import com.luffy.capture.proxy.ProxyType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProxyParserTest {
    @Test
    fun plainHostPort() {
        val p = ProxyParser.parseLine("1.2.3.4:8080")
        assertNotNull(p)
        assertEquals("1.2.3.4", p!!.host)
        assertEquals(8080, p.port)
        assertEquals(ProxyType.AUTO, p.type)
    }

    @Test
    fun socks5WithAuth() {
        val p = ProxyParser.parseLine("socks5://user:secret@5.6.7.8:1080")!!
        assertEquals(ProxyType.SOCKS5, p.type)
        assertEquals("user", p.user)
        assertEquals("secret", p.pass)
        assertEquals(1080, p.port)
    }

    @Test
    fun hostPortUserPass() {
        val p = ProxyParser.parseLine("9.9.9.9:3128:bob:pw")!!
        assertEquals("bob", p.user)
        assertEquals("pw", p.pass)
        assertEquals(3128, p.port)
    }

    @Test
    fun invalidLinesAreRejected() {
        assertNull(ProxyParser.parseLine("garbage"))
        assertNull(ProxyParser.parseLine("1.2.3.4:99999"))
        assertNull(ProxyParser.parseLine("# comment"))
        assertEquals(2, ProxyParser.parse("1.1.1.1:80\n\n2.2.2.2:81\n1.1.1.1:80").size)
    }
}

class HttpParserTest {
    private fun parse(isRequest: Boolean, vararg chunks: String): List<HttpMessage> {
        val out = ArrayList<HttpMessage>()
        val p = HttpParser(isRequest, 1024 * 1024, { false }) { out.add(it) }
        for (c in chunks) {
            val b = c.toByteArray(Charsets.ISO_8859_1)
            p.feed(b, 0, b.size)
        }
        p.eof()
        return out
    }

    @Test
    fun requestWithBody() {
        val m = parse(true, "POST /a?x=1 HTTP/1.1\r\nHost: h.com\r\nContent-Length: 5\r\n\r\nhello")
        assertEquals(1, m.size)
        assertEquals("POST /a?x=1 HTTP/1.1", m[0].startLine)
        assertEquals("hello", String(m[0].body))
        assertEquals("h.com", m[0].header("host"))
    }

    @Test
    fun bodySplitAcrossChunks() {
        val m = parse(true, "POST / HTTP/1.1\r\nContent-Length: 6\r\n\r\nab", "cd", "ef")
        assertEquals(1, m.size)
        assertEquals("abcdef", String(m[0].body))
    }

    @Test
    fun chunkedResponse() {
        val m = parse(false, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n")
        assertEquals(1, m.size)
        assertEquals("Wikipedia", String(m[0].body))
    }

    @Test
    fun twoMessagesBackToBack() {
        val m = parse(
            false,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
        )
        assertEquals(2, m.size)
        assertEquals("ok", String(m[0].body))
        assertTrue(m[1].startLine.contains("404"))
    }

    @Test
    fun closeDelimitedBody() {
        val m = parse(false, "HTTP/1.1 200 OK\r\n\r\nstream data")
        assertEquals(1, m.size)
        assertEquals("stream data", String(m[0].body))
    }
}

class PacketsTest {
    @Test
    fun tcpRoundTrip() {
        val data = "hello".toByteArray()
        val pkt = PacketBuilder.tcp(0x01020304, 0x0A080002, 443, 50000, 1000, 2000, F_ACK, 65535, data, 0, data.size, 0)
        assertEquals(0, PacketBuilder.checksum(pkt, 0, 20, 0))
        val p = Packets.parse(pkt, pkt.size)!!
        assertEquals(6, p.proto)
        assertEquals(443, p.srcPort)
        assertEquals(50000, p.dstPort)
        assertEquals(1000, p.seq)
        assertEquals(2000, p.ack)
        assertEquals(5, p.payloadLen)
        assertEquals("hello", String(pkt, p.payloadOff, p.payloadLen))
    }

    @Test
    fun synAckCarriesMss() {
        val pkt = PacketBuilder.tcp(1, 2, 80, 1234, 5, 6, F_SYN or F_ACK, 65535, null, 0, 0, 1360)
        val p = Packets.parse(pkt, pkt.size)!!
        assertEquals(1360, p.mss)
        assertEquals(0, p.payloadLen)
    }

    @Test
    fun udpRoundTrip() {
        val pkt = PacketBuilder.udp(0x0A080001, 0x0A080002, 53, 40000, byteArrayOf(1, 2, 3))
        assertEquals(0, PacketBuilder.checksum(pkt, 0, 20, 0))
        val p = Packets.parse(pkt, pkt.size)!!
        assertEquals(17, p.proto)
        assertEquals(53, p.srcPort)
        assertEquals(3, p.payloadLen)
    }
}

class DerTest {
    @Test
    fun sha256WithRsaOid() {
        val expected = byteArrayOf(0x06, 0x09, 0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B)
        assertTrue(expected.contentEquals(Der.oid("1.2.840.113549.1.1.11")))
    }

    @Test
    fun lengthEncoding() {
        assertTrue(byteArrayOf(0x05).contentEquals(Der.lenBytes(5)))
        assertTrue(byteArrayOf(0x81.toByte(), 0xC8.toByte()).contentEquals(Der.lenBytes(200)))
        assertTrue(byteArrayOf(0x82.toByte(), 0x01, 0x00).contentEquals(Der.lenBytes(256)))
    }
}
