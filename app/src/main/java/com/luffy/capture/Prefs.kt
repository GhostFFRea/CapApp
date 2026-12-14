package com.luffy.capture

import android.content.Context
import android.content.SharedPreferences

/** Simple settings storage (SharedPreferences). Call init() once from Application.onCreate. */
object Prefs {
    private var sp: SharedPreferences? = null

    fun init(ctx: Context) {
        sp = ctx.applicationContext.getSharedPreferences("luffy_prefs", Context.MODE_PRIVATE)
    }

    private fun s(): SharedPreferences = sp ?: throw IllegalStateException("Prefs not initialised")

    var interceptHttps: Boolean
        get() = s().getBoolean("intercept_https", true)
        set(v) { s().edit().putBoolean("intercept_https", v).apply() }

    var captureEnabled: Boolean
        get() = s().getBoolean("capture_enabled", true)
        set(v) { s().edit().putBoolean("capture_enabled", v).apply() }

    var failover: Boolean
        get() = s().getBoolean("failover", true)
        set(v) { s().edit().putBoolean("failover", v).apply() }

    var hideEmptyAcks: Boolean
        get() = s().getBoolean("hide_empty_acks", true)
        set(v) { s().edit().putBoolean("hide_empty_acks", v).apply() }

    /** Max stored body size per HTTP message in KB. */
    var maxBodyKb: Int
        get() = s().getInt("max_body_kb", 1024)
        set(v) { s().edit().putInt("max_body_kb", v).apply() }

    /** Comma separated package names that bypass the tunnel and are never captured. */
    var excludedApps: String
        get() = s().getString("excluded_apps", "") ?: ""
        set(v) { s().edit().putString("excluded_apps", v).apply() }

    var proxiesJson: String
        get() = s().getString("proxies_json", "") ?: ""
        set(v) { s().edit().putString("proxies_json", v).apply() }

    var activeProxy: String
        get() = s().getString("active_proxy", "") ?: ""
        set(v) { s().edit().putString("active_proxy", v).apply() }
}
