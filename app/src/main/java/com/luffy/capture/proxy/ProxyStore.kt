package com.luffy.capture.proxy

import android.util.Base64
import android.util.Log
import com.luffy.capture.Prefs
import com.luffy.capture.cert.SecretBox
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject

/** Holds the proxy list, the active proxy and the failover logic. Passwords are encrypted at rest. */
object ProxyStore {
    private const val TAG = "ProxyStore"
    val list = MutableStateFlow<List<ProxyConfig>>(emptyList())
    val activeId = MutableStateFlow("")
    private val lock = Any()

    @Volatile
    private var consecutiveFails = 0

    fun load() {
        synchronized(lock) {
            val items = ArrayList<ProxyConfig>()
            try {
                val txt = Prefs.proxiesJson
                if (txt.isNotEmpty()) {
                    val arr = JSONArray(txt)
                    for (i in 0 until arr.length()) {
                        val o = arr.getJSONObject(i)
                        items.add(
                            ProxyConfig(
                                id = o.getString("id"),
                                type = try { ProxyType.valueOf(o.optString("type", "AUTO")) } catch (e: Exception) { ProxyType.AUTO },
                                host = o.getString("host"),
                                port = o.getInt("port"),
                                user = o.optString("user", ""),
                                pass = decryptPass(o.optString("pass", "")),
                                status = o.optInt("status", 0),
                                latencyMs = o.optLong("latency", 0),
                                exitIp = o.optString("exitIp", ""),
                                country = o.optString("country", ""),
                                testedAt = o.optLong("testedAt", 0),
                                lastError = o.optString("err", "")
                            )
                        )
                    }
                }
            } catch (e: Exception) {
                Log.e(TAG, "Could not read saved proxies", e)
            }
            list.value = items
            activeId.value = Prefs.activeProxy
        }
    }

    private fun encryptPass(p: String): String {
        if (p.isEmpty()) return ""
        return try {
            "enc:" + Base64.encodeToString(SecretBox.encrypt(p.toByteArray(Charsets.UTF_8)), Base64.NO_WRAP)
        } catch (e: Exception) {
            Log.w(TAG, "Keystore unavailable, password stored without encryption", e)
            "plain:" + Base64.encodeToString(p.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
        }
    }

    private fun decryptPass(s: String): String {
        if (s.isEmpty()) return ""
        return try {
            if (s.startsWith("enc:")) String(SecretBox.decrypt(Base64.decode(s.substring(4), Base64.NO_WRAP)), Charsets.UTF_8)
            else if (s.startsWith("plain:")) String(Base64.decode(s.substring(6), Base64.NO_WRAP), Charsets.UTF_8)
            else ""
        } catch (e: Exception) {
            Log.e(TAG, "Could not decrypt a proxy password", e)
            ""
        }
    }

    private fun save() {
        val arr = JSONArray()
        for (p in list.value) {
            val o = JSONObject()
            o.put("id", p.id)
            o.put("type", p.type.name)
            o.put("host", p.host)
            o.put("port", p.port)
            o.put("user", p.user)
            o.put("pass", encryptPass(p.pass))
            o.put("status", p.status)
            o.put("latency", p.latencyMs)
            o.put("exitIp", p.exitIp)
            o.put("country", p.country)
            o.put("testedAt", p.testedAt)
            o.put("err", p.lastError)
            arr.put(o)
        }
        Prefs.proxiesJson = arr.toString()
        Prefs.activeProxy = activeId.value
    }

    fun get(id: String): ProxyConfig? = list.value.firstOrNull { it.id == id }

    fun current(): ProxyConfig? = get(activeId.value)

    fun add(items: List<ProxyConfig>): Int {
        synchronized(lock) {
            val cur = ArrayList(list.value)
            var added = 0
            for (p in items) {
                if (cur.none { it.id == p.id }) {
                    cur.add(p)
                    added++
                }
            }
            list.value = cur
            if (activeId.value.isEmpty() || get(activeId.value) == null) {
                if (cur.isNotEmpty()) activeId.value = cur[0].id
            }
            save()
            return added
        }
    }

    fun remove(id: String) {
        synchronized(lock) {
            list.value = list.value.filter { it.id != id }
            if (activeId.value == id) activeId.value = list.value.firstOrNull()?.id ?: ""
            save()
        }
    }

    fun removeDead(): Int {
        synchronized(lock) {
            val before = list.value.size
            list.value = list.value.filter { it.status != 2 }
            if (get(activeId.value) == null) activeId.value = list.value.firstOrNull()?.id ?: ""
            save()
            return before - list.value.size
        }
    }

    fun update(p: ProxyConfig) {
        synchronized(lock) {
            list.value = list.value.map { if (it.id == p.id) p else it }
            save()
        }
    }

    fun setType(id: String, t: ProxyType) {
        val p = get(id) ?: return
        if (p.type != t) update(p.copy(type = t))
    }

    fun setActive(id: String) {
        synchronized(lock) {
            activeId.value = id
            consecutiveFails = 0
            save()
        }
    }

    fun reportSuccess() {
        consecutiveFails = 0
    }

    /** Called when an outbound connection through the active proxy failed. Returns the new proxy if we switched. */
    fun reportFailure(): ProxyConfig? {
        consecutiveFails++
        if (consecutiveFails < 4 || !Prefs.failover) return null
        synchronized(lock) {
            consecutiveFails = 0
            val all = list.value
            if (all.size < 2) return null
            val idx = all.indexOfFirst { it.id == activeId.value }
            for (step in 1 until all.size) {
                val cand = all[(idx + step + all.size) % all.size]
                if (cand.status != 2) {
                    activeId.value = cand.id
                    save()
                    return cand
                }
            }
            return null
        }
    }
}
