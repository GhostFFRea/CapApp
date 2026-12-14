package com.luffy.capture.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.background
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.foundation.layout.Box
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.luffy.capture.Capture
import com.luffy.capture.ConnRecord
import com.luffy.capture.Prefs
import com.luffy.capture.U
import com.luffy.capture.proxy.ProxyStore
import com.luffy.capture.store.Storage
import kotlinx.coroutines.delay

@Composable
fun HomeScreen(onToggle: () -> Unit, onOpenConn: (ConnRecord) -> Unit) {
    val ctx = LocalContext.current
    val running by Capture.running.collectAsState()
    val status by Capture.status.collectAsState()
    val error by Capture.error.collectAsState()
    val exit by Capture.exitInfo.collectAsState()
    val started by Capture.startedAt.collectAsState()
    val tick by Capture.tick.collectAsState()
    val proxies by ProxyStore.list.collectAsState()
    val activeId by ProxyStore.activeId.collectAsState()
    val proxy = proxies.firstOrNull { it.id == activeId }
    var now by remember { mutableStateOf(System.currentTimeMillis()) }
    var record by remember { mutableStateOf(Prefs.captureEnabled) }
    var storageOk by remember { mutableStateOf(Storage.hasAccess(ctx)) }

    LaunchedEffect(Unit) {
        while (true) {
            now = System.currentTimeMillis()
            storageOk = Storage.hasAccess(ctx)
            delay(1000)
        }
    }

    val st = Capture.stats
    // tick is read so the numbers below refresh about twice a second
    val t = tick

    Column(
        Modifier.verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("LUFFY CAPTURE", color = Accent, fontSize = 13.sp, fontWeight = FontWeight.Bold, letterSpacing = 3.sp)

        Panel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(12.dp).clip(CircleShape).background(if (running) Accent else Dim))
                Spacer(Modifier.size(10.dp))
                Text(
                    if (running) "Capturing" else "Not connected",
                    color = TextMain, fontSize = 22.sp, fontWeight = FontWeight.Bold
                )
            }
            Spacer(Modifier.height(4.dp))
            Dimmed(status)
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Stat("Proxy", proxy?.label() ?: "none", Modifier.weight(1f))
                Stat("Type", proxy?.type?.name ?: "-", Modifier.weight(1f))
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Stat("Exit IP / country", if (running) (if (exit.isEmpty()) "checking..." else exit) else "-", Modifier.weight(1f))
                Stat("Duration", if (running && started > 0) U.fmtDuration(now - started) else "00:00:00", Modifier.weight(1f))
            }
            Spacer(Modifier.height(14.dp))
            Button(
                onClick = onToggle,
                modifier = Modifier.fillMaxWidth().height(54.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (running) Danger else Accent,
                    contentColor = Bg
                )
            ) {
                Text(if (running) "DISCONNECT" else "CONNECT & CAPTURE", fontWeight = FontWeight.Bold)
            }
            if (!running && proxy == null) {
                Spacer(Modifier.height(8.dp))
                Text("Add a proxy in the Proxies tab first.", color = Amber, fontSize = 13.sp)
            }
        }

        if (error != null) {
            Panel {
                Label("Problem")
                Text(error ?: "", color = Danger, fontSize = 13.sp)
            }
        }

        if (!storageOk) {
            Panel {
                Label("Storage access")
                Text(
                    "Captures are saved to /storage/emulated/0/luffy-capture/. Android needs your permission for that; until then files go to the app's own folder.",
                    color = TextMain, fontSize = 13.sp
                )
                TextButton(onClick = { requestStorage(ctx) }) { Text("Allow storage access", color = Accent) }
            }
        }

        Panel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Record traffic", color = TextMain, fontWeight = FontWeight.Bold)
                    Dimmed("Turn off to use the proxy without saving anything")
                }
                Switch(checked = record, onCheckedChange = { record = it; Prefs.captureEnabled = it })
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Stat("Packets", st.total.get().toString(), Modifier.weight(1f))
            Stat("TCP", st.tcp.get().toString(), Modifier.weight(1f))
            Stat("UDP", st.udp.get().toString(), Modifier.weight(1f))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Stat("HTTP requests", st.httpReq.get().toString(), Modifier.weight(1f))
            Stat("HTTPS decrypted", st.httpsReq.get().toString(), Modifier.weight(1f), Green)
            Stat("TLS not decrypted", st.tlsNotDecrypted.get().toString(), Modifier.weight(1f), Amber)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Stat("Upload", U.fmtBytes(st.up.get()), Modifier.weight(1f))
            Stat("Download", U.fmtBytes(st.down.get()), Modifier.weight(1f))
            Stat("DNS queries", st.dnsQueries.get().toString(), Modifier.weight(1f))
        }
        if (st.captureDropped.get() > 0) {
            Text(
                "Capture file could not keep up: " + st.captureDropped.get() + " packets were not written to the pcapng file (traffic itself was not affected).",
                color = Amber, fontSize = 12.sp
            )
        }
        if (st.ipv6Dropped.get() > 0) {
            Dimmed("IPv6 packets blocked: " + st.ipv6Dropped.get() + " (apps fall back to IPv4 through the proxy)")
        }

        Panel {
            Label("Recent connections")
            Spacer(Modifier.height(6.dp))
            val recent = remember(t) { Capture.conns.snapshot().takeLast(6).asReversed() }
            if (recent.isEmpty()) Dimmed("Nothing yet. Connect, then use some apps.")
            for (c in recent) {
                Row(
                    Modifier.fillMaxWidth().clickable { onOpenConn(c) }.padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Pill(c.proto, if (c.proto == "TCP") Accent else Blue)
                    Spacer(Modifier.size(8.dp))
                    Column(Modifier.weight(1f)) {
                        Text(c.title(), color = TextMain, fontSize = 13.sp, maxLines = 1)
                        Dimmed(c.mode + "  ·  " + U.fmtBytes(c.up.get()) + " up / " + U.fmtBytes(c.down.get()) + " down", 11)
                    }
                    Dimmed(c.state, 11)
                }
            }
        }
    }
}

fun requestStorage(ctx: android.content.Context) {
    try {
        if (Build.VERSION.SDK_INT >= 30) {
            val i = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:" + ctx.packageName))
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            ctx.startActivity(i)
        } else {
            val i = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + ctx.packageName))
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            ctx.startActivity(i)
        }
    } catch (e: Exception) {
        val i = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + ctx.packageName))
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ctx.startActivity(i)
    }
}
