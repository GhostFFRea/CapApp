package com.luffy.capture.store

import com.luffy.capture.HttpRecord
import com.luffy.capture.U
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder

class SessionInfo(
    val id: String,
    val startedAt: Long,
    val status: String,
    val sizeBytes: Long,
    val packets: Long,
    val httpCount: Long,
    val proxy: String
)

/** Reads saved sessions from disk and exports them as PCAP, PCAPNG, HAR, JSON and TXT. */
object Exporter {
    fun loadHttp(webDir: File): List<HttpRecord> {
        val out = ArrayList<HttpRecord>()
        val files = webDir.listFiles() ?: return out
        files.sortBy { it.name }
        for (f in files) {
            if (!f.name.endsWith(".json")) continue
            try {
                val r = HttpJson.fromJson(JSONObject(f.readText(Charsets.UTF_8)))
                r.filePath = f.path
                out.add(r)
            } catch (e: Exception) {
                // skip a damaged file, keep the rest
            }
        }
        return out
    }

    fun listSessions(root: File): List<SessionInfo> {
        val out = ArrayList<SessionInfo>()
        val dirs = File(root, "sessions").listFiles() ?: return out
        for (d in dirs) {
            if (!d.isDirectory) continue
            var started = d.lastModified()
            var status = "interrupted"
            var packets = 0L
            var http = 0L
            var proxy = ""
            try {
                val m = JSONObject(File(d, "session.json").readText())
                started = m.optLong("startedAt", started)
                status = m.optString("status", "interrupted")
                packets = m.optLong("totalPackets")
                http = m.optLong("httpRequests") + m.optLong("httpsRequestsDecrypted")
                proxy = m.optString("proxy")
            } catch (e: Exception) {
                // no readable metadata
            }
            val size = Storage.dirSize(d) + Storage.dirSize(File(root, "web/" + d.name)) + Storage.dirSize(File(root, "tcp/" + d.name))
            out.add(SessionInfo(d.name, started, status, size, packets, http, proxy))
        }
        out.sortByDescending { it.startedAt }
        return out
    }

    fun deleteSession(root: File, id: String) {
        Storage.deleteRecursive(File(root, "sessions/$id"))
        Storage.deleteRecursive(File(root, "web/$id"))
        Storage.deleteRecursive(File(root, "tcp/$id"))
    }

    fun exportPcapng(root: File, id: String): File {
        val src = File(root, "sessions/$id/packets.pcapng")
        if (!src.exists()) throw IOException("This session has no packets.pcapng")
        val dst = File(root, "exports/pcapng/$id.pcapng")
        dst.parentFile?.mkdirs()
        src.copyTo(dst, overwrite = true)
        return dst
    }

    /** Converts the session's PCAPNG file to classic PCAP (link type RAW IP). */
    fun exportPcap(root: File, id: String): File {
        val src = File(root, "sessions/$id/packets.pcapng")
        if (!src.exists()) throw IOException("This session has no packets.pcapng")
        val dst = File(root, "exports/pcap/$id.pcap")
        dst.parentFile?.mkdirs()
        val ins = DataInputStream(BufferedInputStream(FileInputStream(src), 65536))
        val out = BufferedOutputStream(FileOutputStream(dst), 65536)
        try {
            val gh = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
            gh.putInt(0xA1B2C3D4.toInt())
            gh.putShort(2)
            gh.putShort(4)
            gh.putInt(0)
            gh.putInt(0)
            gh.putInt(65535)
            gh.putInt(101)
            out.write(gh.array())
            val head = ByteArray(8)
            while (true) {
                try {
                    ins.readFully(head)
                } catch (e: EOFException) {
                    break
                }
                val hb = ByteBuffer.wrap(head).order(ByteOrder.LITTLE_ENDIAN)
                val type = hb.getInt()
                val total = hb.getInt()
                if (total < 12 || total > 10_000_000) break
                val body = ByteArray(total - 8)
                try {
                    ins.readFully(body)
                } catch (e: EOFException) {
                    break
                }
                if (type == 6 && body.size >= 20) {
                    val bb = ByteBuffer.wrap(body).order(ByteOrder.LITTLE_ENDIAN)
                    bb.getInt()
                    val hi = bb.getInt().toLong() and 0xFFFFFFFFL
                    val lo = bb.getInt().toLong() and 0xFFFFFFFFL
                    val cap = bb.getInt()
                    val orig = bb.getInt()
                    if (cap < 0 || 20 + cap > body.size) break
                    val us = (hi shl 32) or lo
                    val rec = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
                    rec.putInt((us / 1_000_000L).toInt())
                    rec.putInt((us % 1_000_000L).toInt())
                    rec.putInt(cap)
                    rec.putInt(orig)
                    out.write(rec.array())
                    out.write(body, 20, cap)
                }
            }
        } finally {
            ins.close()
            out.close()
        }
        return dst
    }

    fun exportHar(root: File, id: String): File {
        val recs = loadHttp(File(root, "web/$id"))
        val dst = File(root, "exports/har/$id.har")
        Storage.atomicWrite(dst, HttpJson.har(recs).toString(2).toByteArray(Charsets.UTF_8))
        return dst
    }

    fun exportJson(root: File, id: String): File {
        val o = JSONObject()
        try { o.put("session", JSONObject(File(root, "sessions/$id/session.json").readText())) } catch (e: Exception) { o.put("session", JSONObject.NULL) }
        try { o.put("connections", JSONArray(File(root, "sessions/$id/connections.json").readText())) } catch (e: Exception) {
            o.put("connections", JSONArray())
            o.put("connectionsNote", "connections.json is written when the session ends")
        }
        val arr = JSONArray()
        for (r in loadHttp(File(root, "web/$id"))) arr.put(HttpJson.toJson(r))
        o.put("requests", arr)
        val dst = File(root, "exports/json/$id.json")
        Storage.atomicWrite(dst, o.toString(2).toByteArray(Charsets.UTF_8))
        return dst
    }

    fun exportTxt(root: File, id: String): File {
        val sb = StringBuilder()
        sb.append("Luffy Capture session ").append(id).append("\n")
        try {
            val m = JSONObject(File(root, "sessions/$id/session.json").readText())
            val keys = m.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                sb.append(k).append(": ").append(m.get(k).toString()).append("\n")
            }
        } catch (e: Exception) {
            sb.append("(session.json unavailable)\n")
        }
        sb.append("\n==== HTTP / HTTPS ====\n")
        for (r in loadHttp(File(root, "web/$id"))) {
            sb.append("\n#").append(r.id).append("  ").append(U.fmtDateTime(r.ts)).append("  ")
            if (r.isMetaOnly()) {
                sb.append("TLS ").append(r.host).append(":").append(r.port).append("\n")
                if (r.note != null) sb.append("  ").append(r.note).append("\n")
                for (t in r.tls) sb.append("  ").append(t.first).append(": ").append(t.second).append("\n")
                continue
            }
            sb.append(r.method).append(' ').append(r.url).append("  ->  ").append(r.status).append(' ').append(r.statusText)
                .append("  (").append(r.durationMs).append(" ms)\n")
            sb.append("-- request headers\n")
            for (h in r.reqHeaders) sb.append(h.first).append(": ").append(h.second).append("\n")
            if (r.reqBody.isNotEmpty()) {
                sb.append("-- request body (").append(r.reqBodyLen).append(" bytes)\n")
                sb.append(if (U.looksLikeText(r.reqBody)) String(r.reqBody, Charsets.UTF_8) else "[binary data]").append("\n")
            }
            sb.append("-- response headers\n")
            for (h in r.respHeaders) sb.append(h.first).append(": ").append(h.second).append("\n")
            if (r.respBody.isNotEmpty()) {
                sb.append("-- response body (").append(r.respBodyLen).append(" bytes)\n")
                sb.append(if (U.looksLikeText(r.respBody)) String(r.respBody, Charsets.UTF_8) else "[binary data]").append("\n")
            }
            if (r.bodyNote != null) sb.append("note: ").append(r.bodyNote).append("\n")
        }
        sb.append("\n==== TCP connections ====\n")
        try {
            val arr = JSONArray(File(root, "sessions/$id/connections.json").readText())
            for (i in 0 until arr.length()) {
                val c = arr.getJSONObject(i)
                sb.append(c.optString("protocol")).append(' ').append(c.optString("host", c.optString("destination")))
                    .append(':').append(c.optInt("port")).append("  up=").append(c.optLong("bytesUp"))
                    .append(" down=").append(c.optLong("bytesDown")).append("  ").append(c.optString("state"))
                    .append("  ").append(c.optString("mode")).append("\n")
            }
        } catch (e: Exception) {
            sb.append("(connections.json is written when the session ends)\n")
        }
        val dst = File(root, "exports/txt/$id.txt")
        Storage.atomicWrite(dst, sb.toString().toByteArray(Charsets.UTF_8))
        return dst
    }
}
