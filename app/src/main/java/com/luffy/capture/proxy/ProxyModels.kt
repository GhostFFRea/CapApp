package com.luffy.capture.proxy

enum class ProxyType { AUTO, HTTP, HTTPS, SOCKS4, SOCKS5 }

/** status: 0 = untested, 1 = working, 2 = dead */
data class ProxyConfig(
    val id: String,
    val type: ProxyType,
    val host: String,
    val port: Int,
    val user: String = "",
    val pass: String = "",
    val status: Int = 0,
    val latencyMs: Long = 0,
    val exitIp: String = "",
    val country: String = "",
    val testedAt: Long = 0,
    val lastError: String = ""
) {
    fun label(): String = "$host:$port"
    fun hasAuth(): Boolean = user.isNotEmpty()
}

object ProxyParser {
    /**
     * Accepts one proxy per line, for example:
     *   1.2.3.4:8080
     *   user:pass@1.2.3.4:8080
     *   socks5://1.2.3.4:1080
     *   socks5://user:pass@1.2.3.4:1080
     *   1.2.3.4:8080:user:pass
     *   user:pass:1.2.3.4:8080
     * Lines starting with # are ignored. Without a scheme the type is detected automatically.
     */
    fun parse(text: String): List<ProxyConfig> {
        val out = ArrayList<ProxyConfig>()
        val seen = HashSet<String>()
        for (raw in text.split("\n", "\r")) {
            val p = parseLine(raw) ?: continue
            if (seen.add(p.id)) out.add(p)
        }
        return out
    }

    fun parseLine(raw: String): ProxyConfig? {
        var line = raw.trim()
        if (line.isEmpty() || line.startsWith("#")) return null
        line = line.split(" ", "\t", ",", ";")[0]
        var type = ProxyType.AUTO
        val schemeIdx = line.indexOf("://")
        if (schemeIdx > 0) {
            type = when (line.substring(0, schemeIdx).lowercase()) {
                "socks5", "socks5h" -> ProxyType.SOCKS5
                "socks4", "socks4a" -> ProxyType.SOCKS4
                "http" -> ProxyType.HTTP
                "https" -> ProxyType.HTTPS
                else -> ProxyType.AUTO
            }
            line = line.substring(schemeIdx + 3)
        }
        line = line.trimEnd('/')
        var user = ""
        var pass = ""
        var host: String
        var portStr: String
        val at = line.lastIndexOf('@')
        if (at > 0) {
            val cred = line.substring(0, at)
            val hp = line.substring(at + 1)
            val ci = cred.indexOf(':')
            if (ci >= 0) {
                user = cred.substring(0, ci)
                pass = cred.substring(ci + 1)
            } else user = cred
            val parts = hp.split(":")
            if (parts.size != 2) return null
            host = parts[0]
            portStr = parts[1]
        } else {
            val parts = line.split(":")
            when (parts.size) {
                2 -> { host = parts[0]; portStr = parts[1] }
                4 -> {
                    if (parts[1].toIntOrNull() != null) {
                        host = parts[0]; portStr = parts[1]; user = parts[2]; pass = parts[3]
                    } else if (parts[3].toIntOrNull() != null) {
                        user = parts[0]; pass = parts[1]; host = parts[2]; portStr = parts[3]
                    } else return null
                }
                else -> return null
            }
        }
        val port = portStr.toIntOrNull() ?: return null
        if (host.isEmpty() || port < 1 || port > 65535) return null
        return ProxyConfig(id = "$host:$port:$user", type = type, host = host, port = port, user = user, pass = pass)
    }
}
