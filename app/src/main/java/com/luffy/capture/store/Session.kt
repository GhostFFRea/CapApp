package com.luffy.capture.store

import android.content.Context
import com.luffy.capture.Capture
import com.luffy.capture.ConnRecord
import com.luffy.capture.HttpRecord
import com.luffy.capture.U
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedWriter
import java.io.File
import java.io.FileWriter
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * One capture run. Folder layout (inside /storage/emulated/0/luffy-capture/):
 *   sessions/<id>/session.json, packets.pcapng, connections.json, web.har, events.log
 *   web/<id>/<n>.json   (HTTP and HTTPS requests together)
 *   tcp/<id>/<n>.json   (TCP connection streams)
 */
class CaptureSession(ctx: Context, val startTs: Long, private val proxyDesc: String) {
    val id: String = U.fileStamp(startTs)
    val root: File = Storage.rootDir(ctx)
    val dir = File(root, "sessions/$id")
    val webDir = File(root, "web/$id")
    val tcpDir = File(root, "tcp/$id")
    val pcap: PcapNgWriter
    private val io: ExecutorService = Executors.newSingleThreadExecutor { r ->
        val t = Thread(r, "session-io")
        t.isDaemon = true
        t
    }
    private var events: BufferedWriter? = null
    @Volatile private var closed = false

    init {
        Storage.ensureLayout(root)
        dir.mkdirs()
        webDir.mkdirs()
        tcpDir.mkdirs()
        pcap = PcapNgWriter(File(dir, "packets.pcapng"))
        try {
            events = BufferedWriter(FileWriter(File(dir, "events.log"), true))
        } catch (e: Exception) {
            events = null
        }
        writeMetaNow("running", 0L)
    }

    fun log(msg: String) {
        if (closed) return
        try {
            io.execute {
                try {
                    events?.write(U.fmtDateTime(System.currentTimeMillis()) + "  " + msg + "\n")
                    events?.flush()
                } catch (e: Exception) {
                    // ignore log failures
                }
            }
        } catch (e: Exception) {
            // executor already shut down
        }
    }

    fun writeHttp(rec: HttpRecord) {
        val f = File(webDir, String.format("%06d.json", rec.id))
        rec.filePath = f.path
        if (closed) return
        io.execute {
            try {
                Storage.atomicWrite(f, HttpJson.toJson(rec).toString(2).toByteArray(Charsets.UTF_8))
            } catch (e: Exception) {
                log("Could not save request " + rec.id + ": " + e.message)
            }
        }
    }

    private fun connJson(c: ConnRecord): JSONObject {
        val o = JSONObject()
        o.put("id", c.id)
        o.put("protocol", c.proto)
        o.put("destination", c.dstIp)
        o.put("host", c.host ?: JSONObject.NULL)
        o.put("port", c.dstPort)
        o.put("clientPort", c.srcPort)
        o.put("start", c.startTs)
        o.put("last", c.lastTs)
        o.put("durationMs", c.lastTs - c.startTs)
        o.put("state", c.state)
        o.put("mode", c.mode)
        o.put("bytesUp", c.up.get())
        o.put("bytesDown", c.down.get())
        o.put("packets", c.packets.get())
        if (c.error != null) o.put("error", c.error)
        return o
    }

    /** Saves the raw (wire level) streams of a finished TCP connection. */
    fun writeConn(c: ConnRecord) {
        if (closed) return
        val up = c.upBuf.bytes()
        val down = c.downBuf.bytes()
        io.execute {
            try {
                val o = connJson(c)
                o.put("clientToServerBase64", Base64.encodeToString(up, Base64.NO_WRAP))
                o.put("serverToClientBase64", Base64.encodeToString(down, Base64.NO_WRAP))
                o.put("clientToServerPreview", U.printable(up, 0, minOf(up.size, 4096)))
                o.put("serverToClientPreview", U.printable(down, 0, minOf(down.size, 4096)))
                o.put("note", "Streams are stored up to 32 KB per direction; the full packets are in packets.pcapng")
                Storage.atomicWrite(File(tcpDir, c.id.toString().padStart(6, '0') + ".json"), o.toString(2).toByteArray(Charsets.UTF_8))
            } catch (e: Exception) {
                log("Could not save connection " + c.id + ": " + e.message)
            }
        }
    }

    fun writeMeta(status: String) {
        val end = if (status == "running") 0L else System.currentTimeMillis()
        if (closed) return
        io.execute { writeMetaNow(status, end) }
    }

    private fun writeMetaNow(status: String, end: Long) {
        try {
            val st = Capture.stats
            val o = JSONObject()
            o.put("id", id)
            o.put("status", status)
            o.put("startedAt", startTs)
            o.put("startedAtText", U.fmtDateTime(startTs))
            o.put("endedAt", if (end == 0L) JSONObject.NULL else end)
            o.put("proxy", proxyDesc)
            o.put("exitInfo", Capture.exitInfo.value)
            o.put("totalPackets", st.total.get())
            o.put("tcpPackets", st.tcp.get())
            o.put("udpPackets", st.udp.get())
            o.put("httpRequests", st.httpReq.get())
            o.put("httpsRequestsDecrypted", st.httpsReq.get())
            o.put("tlsNotDecrypted", st.tlsNotDecrypted.get())
            o.put("ipv6PacketsBlocked", st.ipv6Dropped.get())
            o.put("bytesUp", st.up.get())
            o.put("bytesDown", st.down.get())
            o.put("capturePacketsDropped", st.captureDropped.get())
            Storage.atomicWrite(File(dir, "session.json"), o.toString(2).toByteArray(Charsets.UTF_8))
        } catch (e: Exception) {
            // metadata is rewritten every few seconds, so one failure is not fatal
        }
    }

    /** Finishes the session: final metadata, connections.json and web.har. Blocks; call off the main thread. */
    fun close() {
        if (closed) return
        io.execute {
            try {
                val arr = JSONArray()
                for (c in Capture.conns.snapshot()) arr.put(connJson(c))
                Storage.atomicWrite(File(dir, "connections.json"), arr.toString(2).toByteArray(Charsets.UTF_8))
            } catch (e: Exception) {
                log("Could not write connections.json: " + e.message)
            }
        }
        writeMeta("ended")
        io.execute {
            try {
                val har = HttpJson.har(Exporter.loadHttp(webDir))
                Storage.atomicWrite(File(dir, "web.har"), har.toString(2).toByteArray(Charsets.UTF_8))
            } catch (e: Exception) {
                log("Could not write web.har: " + e.message)
            }
        }
        io.shutdown()
        try { io.awaitTermination(20, TimeUnit.SECONDS) } catch (e: InterruptedException) { /* ignore */ }
        closed = true
        try { events?.close() } catch (e: Exception) { /* ignore */ }
        pcap.close()
    }
}
