package com.luffy.capture.store

import android.util.Base64
import com.luffy.capture.HttpRecord
import com.luffy.capture.U
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/** JSON (de)serialisation of HTTP records, and HAR 1.2 generation. */
object HttpJson {
    private fun headersToJson(h: List<Pair<String, String>>): JSONArray {
        val a = JSONArray()
        for (p in h) a.put(JSONArray().put(p.first).put(p.second))
        return a
    }

    private fun headersFromJson(a: JSONArray?): List<Pair<String, String>> {
        val out = ArrayList<Pair<String, String>>()
        if (a == null) return out
        for (i in 0 until a.length()) {
            val x = a.getJSONArray(i)
            out.add(Pair(x.getString(0), x.getString(1)))
        }
        return out
    }

    private fun bodyToJson(o: JSONObject, body: ByteArray) {
        if (U.looksLikeText(body)) {
            o.put("body", String(body, Charsets.UTF_8))
            o.put("bodyEncoding", "utf8")
        } else {
            o.put("body", Base64.encodeToString(body, Base64.NO_WRAP))
            o.put("bodyEncoding", "base64")
        }
    }

    private fun bodyFromJson(o: JSONObject): ByteArray {
        val s = o.optString("body", "")
        return if (o.optString("bodyEncoding", "utf8") == "base64") Base64.decode(s, Base64.NO_WRAP) else s.toByteArray(Charsets.UTF_8)
    }

    fun toJson(r: HttpRecord): JSONObject {
        val o = JSONObject()
        o.put("id", r.id)
        o.put("connId", r.connId)
        o.put("timestamp", r.ts)
        o.put("time", U.fmtDateTime(r.ts))
        o.put("https", r.https)
        o.put("host", r.host)
        o.put("port", r.port)
        o.put("method", r.method)
        o.put("path", r.path)
        o.put("url", r.url)
        val req = JSONObject()
        req.put("headers", headersToJson(r.reqHeaders))
        bodyToJson(req, r.reqBody)
        req.put("bodyLength", r.reqBodyLen)
        req.put("truncated", r.reqTruncated)
        o.put("request", req)
        val resp = JSONObject()
        resp.put("status", r.status)
        resp.put("statusText", r.statusText)
        resp.put("headers", headersToJson(r.respHeaders))
        bodyToJson(resp, r.respBody)
        resp.put("bodyLength", r.respBodyLen)
        resp.put("truncated", r.respTruncated)
        o.put("response", resp)
        o.put("durationMs", r.durationMs)
        o.put("tls", headersToJson(r.tls))
        if (r.note != null) o.put("note", r.note)
        if (r.bodyNote != null) o.put("bodyNote", r.bodyNote)
        return o
    }

    fun fromJson(o: JSONObject): HttpRecord {
        val req = o.getJSONObject("request")
        val resp = o.getJSONObject("response")
        return HttpRecord(
            id = o.optLong("id"), connId = o.optInt("connId"), ts = o.optLong("timestamp"),
            https = o.optBoolean("https"), host = o.optString("host"), port = o.optInt("port"),
            method = o.optString("method"), path = o.optString("path"), url = o.optString("url"),
            reqHeaders = headersFromJson(req.optJSONArray("headers")), reqBody = bodyFromJson(req),
            reqBodyLen = req.optLong("bodyLength"), reqTruncated = req.optBoolean("truncated"),
            status = resp.optInt("status"), statusText = resp.optString("statusText"),
            respHeaders = headersFromJson(resp.optJSONArray("headers")), respBody = bodyFromJson(resp),
            respBodyLen = resp.optLong("bodyLength"), respTruncated = resp.optBoolean("truncated"),
            durationMs = o.optLong("durationMs"), tls = headersFromJson(o.optJSONArray("tls")),
            note = if (o.has("note")) o.getString("note") else null,
            bodyNote = if (o.has("bodyNote")) o.getString("bodyNote") else null
        )
    }

    private fun iso(ts: Long): String {
        val f = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        f.timeZone = TimeZone.getTimeZone("UTC")
        return f.format(Date(ts))
    }

    private fun harHeaders(h: List<Pair<String, String>>): JSONArray {
        val a = JSONArray()
        for (p in h) a.put(JSONObject().put("name", p.first).put("value", p.second))
        return a
    }

    private fun harBody(c: JSONObject, body: ByteArray, mime: String) {
        c.put("size", body.size)
        c.put("mimeType", mime)
        if (U.looksLikeText(body)) {
            c.put("text", String(body, Charsets.UTF_8))
        } else {
            c.put("text", Base64.encodeToString(body, Base64.NO_WRAP))
            c.put("encoding", "base64")
        }
    }

    private fun query(url: String): JSONArray {
        val a = JSONArray()
        val q = url.substringAfter('?', "")
        if (q.isEmpty()) return a
        for (part in q.substringBefore('#').split("&")) {
            if (part.isEmpty()) continue
            val n = part.substringBefore('=')
            val v = part.substringAfter('=', "")
            try {
                a.put(JSONObject().put("name", URLDecoder.decode(n, "UTF-8")).put("value", URLDecoder.decode(v, "UTF-8")))
            } catch (e: Exception) {
                a.put(JSONObject().put("name", n).put("value", v))
            }
        }
        return a
    }

    /** HAR 1.2. TLS metadata-only rows have no HTTP content and are left out. */
    fun har(records: List<HttpRecord>): JSONObject {
        val entries = JSONArray()
        for (r in records) {
            if (r.isMetaOnly()) continue
            val e = JSONObject()
            e.put("startedDateTime", iso(r.ts))
            e.put("time", r.durationMs)
            val req = JSONObject()
            req.put("method", r.method)
            req.put("url", r.url)
            req.put("httpVersion", "HTTP/1.1")
            req.put("cookies", JSONArray())
            req.put("headers", harHeaders(r.reqHeaders))
            req.put("queryString", query(r.url))
            req.put("headersSize", -1)
            req.put("bodySize", r.reqBodyLen)
            if (r.reqBody.isNotEmpty()) {
                val pd = JSONObject()
                pd.put("mimeType", r.header(r.reqHeaders, "content-type") ?: "")
                pd.put("text", if (U.looksLikeText(r.reqBody)) String(r.reqBody, Charsets.UTF_8) else Base64.encodeToString(r.reqBody, Base64.NO_WRAP))
                req.put("postData", pd)
            }
            e.put("request", req)
            val resp = JSONObject()
            resp.put("status", r.status)
            resp.put("statusText", r.statusText)
            resp.put("httpVersion", "HTTP/1.1")
            resp.put("cookies", JSONArray())
            resp.put("headers", harHeaders(r.respHeaders))
            val content = JSONObject()
            harBody(content, r.respBody, r.header(r.respHeaders, "content-type") ?: "")
            resp.put("content", content)
            resp.put("redirectURL", r.header(r.respHeaders, "location") ?: "")
            resp.put("headersSize", -1)
            resp.put("bodySize", r.respBodyLen)
            e.put("response", resp)
            e.put("cache", JSONObject())
            e.put("timings", JSONObject().put("send", 0).put("wait", r.durationMs).put("receive", 0))
            if (r.respTruncated || r.reqTruncated) e.put("comment", "Body truncated by the configured size limit")
            entries.put(e)
        }
        val log = JSONObject()
        log.put("version", "1.2")
        log.put("creator", JSONObject().put("name", "Luffy Capture").put("version", "1.0.0"))
        log.put("entries", entries)
        return JSONObject().put("log", log)
    }
}
