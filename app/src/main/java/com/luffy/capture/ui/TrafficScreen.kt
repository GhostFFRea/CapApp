package com.luffy.capture.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.luffy.capture.Capture
import com.luffy.capture.ConnRecord
import com.luffy.capture.HttpRecord
import com.luffy.capture.PacketRecord
import com.luffy.capture.Prefs
import com.luffy.capture.U
import com.luffy.capture.net.F_FIN
import com.luffy.capture.net.F_RST
import com.luffy.capture.net.F_SYN
import com.luffy.capture.store.HttpJson
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

@Composable
fun TrafficScreen(onOpenHttp: (HttpRecord) -> Unit, onOpenConn: (ConnRecord) -> Unit) {
    var top by rememberSaveable { mutableIntStateOf(0) }
    Column(Modifier.fillMaxSize()) {
        TabRow(selectedTabIndex = top, containerColor = Bg, contentColor = Accent) {
            Tab(selected = top == 0, onClick = { top = 0 }, text = { Text("HTTPS", fontWeight = FontWeight.Bold) })
            Tab(selected = top == 1, onClick = { top = 1 }, text = { Text("TCP", fontWeight = FontWeight.Bold) })
        }
        if (top == 0) HttpTab(onOpenHttp) else TcpTab(onOpenConn)
    }
}

private fun statusColor(code: Int): Color = when {
    code in 200..299 -> Green
    code in 300..399 -> Blue
    code in 400..499 -> Amber
    code >= 500 -> Danger
    else -> Dim
}

private fun methodColor(m: String): Color = when (m) {
    "GET" -> Accent
    "POST" -> Amber
    "PUT", "PATCH" -> Blue
    "DELETE" -> Danger
    "TLS" -> Purple
    else -> Dim
}

// ====================================================================== HTTPS tab

@Composable
fun HttpTab(onOpen: (HttpRecord) -> Unit) {
    val tick by Capture.tick.collectAsState()
    var query by rememberSaveable { mutableStateOf("") }
    var filter by rememberSaveable { mutableIntStateOf(0) }
    var refresh by remember { mutableIntStateOf(0) }
    val list = remember(tick, query, filter, refresh) {
        val q = query.trim().lowercase()
        Capture.http.snapshot().asReversed().filter { r ->
            val okFilter = when (filter) {
                1 -> !r.https
                2 -> r.https && !r.isMetaOnly()
                3 -> r.isMetaOnly()
                else -> true
            }
            okFilter && (q.isEmpty() || r.url.lowercase().contains(q) || r.method.lowercase() == q || r.status.toString() == q)
        }.take(3000)
    }
    Column(Modifier.fillMaxSize()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = query, onValueChange = { query = it }, singleLine = true,
                placeholder = { Text("Search URL, method or status") }, modifier = Modifier.fillMaxWidth()
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    ChipRow(listOf("All", "HTTP", "HTTPS decrypted", "TLS not decrypted"), filter) { filter = it }
                }
                TextButton(onClick = { Capture.http.clear(); refresh++ }) { Text("Clear", color = Danger, fontSize = 12.sp) }
            }
            Dimmed(list.size.toString() + " shown. HTTP and HTTPS are saved together in luffy-capture/web/")
        }
        if (list.isEmpty()) {
            Column(Modifier.padding(24.dp)) {
                Text("No requests yet", color = TextMain, fontWeight = FontWeight.Bold)
                Dimmed("Connect, then use an app. Readable HTTPS needs the Luffy Capture certificate installed (Settings tab) and an app that trusts user certificates.")
            }
        } else {
            LazyColumn(Modifier.fillMaxSize()) {
                items(list, key = { it.id }) { r -> HttpRow(r) { onOpen(r) } }
            }
        }
    }
}

@Composable
private fun HttpRow(r: HttpRecord, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 10.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Pill(if (r.isMetaOnly()) "TLS" else r.method, methodColor(r.method))
            Spacer(Modifier.size(8.dp))
            if (r.isMetaOnly()) {
                Text("not decrypted", color = Amber, fontSize = 12.sp, fontWeight = FontWeight.Bold)
            } else {
                Text(
                    if (r.status == 0) "no response" else r.status.toString() + " " + r.statusText,
                    color = statusColor(r.status), fontSize = 12.sp, fontWeight = FontWeight.Bold
                )
            }
            Spacer(Modifier.weight(1f))
            Dimmed(U.fmtTime(r.ts), 11)
        }
        Spacer(Modifier.height(3.dp))
        Text(
            if (r.isMetaOnly()) r.host + ":" + r.port else r.host + r.path,
            color = TextMain, fontSize = 13.sp, maxLines = 2, fontFamily = FontFamily.Monospace
        )
        if (r.isMetaOnly()) {
            Dimmed(r.note ?: "", 11)
        } else {
            Dimmed(
                (if (r.https) "HTTPS" else "HTTP") + "  ·  " + U.fmtBytes(r.respBodyLen) + "  ·  " + r.durationMs + " ms", 11
            )
        }
    }
    HorizontalDivider(color = Line)
}

// ====================================================================== HTTP detail

private fun httpText(r: HttpRecord): String {
    val sb = StringBuilder()
    sb.append(r.method).append(' ').append(r.url).append('\n')
    sb.append("\nREQUEST HEADERS\n").append(headersText(r.reqHeaders)).append('\n')
    if (r.reqBody.isNotEmpty()) sb.append("\nREQUEST BODY\n").append(String(r.reqBody, Charsets.UTF_8)).append('\n')
    sb.append("\nSTATUS\n").append(r.status).append(' ').append(r.statusText).append('\n')
    sb.append("\nRESPONSE HEADERS\n").append(headersText(r.respHeaders)).append('\n')
    if (r.respBody.isNotEmpty()) sb.append("\nRESPONSE BODY\n").append(String(r.respBody, Charsets.UTF_8)).append('\n')
    return sb.toString()
}

@Composable
fun DetailHeader(title: String, copyAll: (() -> String)?, onBack: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().background(Surface2).padding(horizontal = 6.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        TextButton(onClick = onBack) { Text("Back", color = Accent, fontWeight = FontWeight.Bold) }
        Text(title, color = TextMain, fontSize = 14.sp, fontWeight = FontWeight.Bold, maxLines = 1, modifier = Modifier.weight(1f))
        if (copyAll != null) CopyBtn("COPY ALL", copyAll)
    }
}

@Composable
fun HttpDetailScreen(rec0: HttpRecord, onBack: () -> Unit) {
    var rec by remember { mutableStateOf(rec0) }
    var loading by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    Column(Modifier.fillMaxSize().background(Bg)) {
        DetailHeader(
            if (rec.isMetaOnly()) "TLS " + rec.host else rec.method + " " + rec.path,
            { if (rec.isMetaOnly()) rec.note ?: "" else httpText(rec) }, onBack
        )
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(16.dp)) {
            SectionHead("URL") { rec.url }
            Code(rec.url)
            if (rec.memTrimmed && rec.filePath != null) {
                TextButton(onClick = {
                    loading = true
                    val path = rec.filePath
                    scope.launch {
                        val full = withContext(Dispatchers.IO) {
                            try { HttpJson.fromJson(JSONObject(File(path!!).readText())) } catch (e: Exception) { null }
                        }
                        if (full != null) {
                            full.filePath = path
                            rec = full
                        }
                        loading = false
                    }
                }) { Text(if (loading) "Loading..." else "Load full bodies from file", color = Accent, fontSize = 12.sp) }
            }
            if (rec.isMetaOnly()) {
                SectionHead("Why this is not readable")
                Text(rec.note ?: "", color = Amber, fontSize = 13.sp)
            } else {
                SectionHead("Request headers") { headersText(rec.reqHeaders) }
                KeyValues(rec.reqHeaders)
                SectionHead("Request body", if (rec.reqBody.isNotEmpty()) ({ String(rec.reqBody, Charsets.UTF_8) }) else null)
                BodyView(
                    rec.reqBody, rec.header(rec.reqHeaders, "content-type"), rec.reqBodyLen,
                    if (rec.reqTruncated) "Request body truncated at the size limit (" + U.fmtBytes(rec.reqBodyLen) + " total)" else null
                )
                SectionHead("Status")
                Text(
                    if (rec.status == 0) "No response received" else rec.status.toString() + " " + rec.statusText,
                    color = statusColor(rec.status), fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace
                )
                SectionHead("Response headers") { headersText(rec.respHeaders) }
                KeyValues(rec.respHeaders)
                SectionHead("Response body", if (rec.respBody.isNotEmpty()) ({ String(rec.respBody, Charsets.UTF_8) }) else null)
                BodyView(
                    rec.respBody, rec.header(rec.respHeaders, "content-type"), rec.respBodyLen,
                    if (rec.respTruncated) "Response body truncated at the size limit (" + U.fmtBytes(rec.respBodyLen) + " total)" else null
                )
                if (rec.bodyNote != null) Dimmed(rec.bodyNote ?: "")
                SectionHead("Timing")
                Code(
                    "Started   " + U.fmtDateTime(rec.ts) + "\nDuration  " + rec.durationMs + " ms\nSent      " +
                        U.fmtBytes(rec.reqBodyLen) + "\nReceived  " + U.fmtBytes(rec.respBodyLen)
                )
            }
            if (rec.https) {
                SectionHead("TLS info") { headersText(rec.tls) }
                KeyValues(rec.tls)
            }
            Spacer(Modifier.height(40.dp))
        }
    }
}

// ====================================================================== TCP tab

@Composable
fun TcpTab(onOpenConn: (ConnRecord) -> Unit) {
    val tick by Capture.tick.collectAsState()
    var mode by rememberSaveable { mutableIntStateOf(0) } // 0 connections, 1 packets
    var proto by rememberSaveable { mutableIntStateOf(0) } // 0 all, 1 TCP, 2 UDP, 3 DNS, 4 other
    var query by rememberSaveable { mutableStateOf("") }
    var hideAcks by remember { mutableStateOf(Prefs.hideEmptyAcks) }
    var refresh by remember { mutableIntStateOf(0) }
    var openId by remember { mutableLongStateOf(-1L) }

    Column(Modifier.fillMaxSize()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            ChipRow(listOf("Connections", "Packets"), mode) { mode = it }
            ChipRow(listOf("All", "TCP", "UDP", "DNS", "Other / IPv6"), proto) { proto = it }
            OutlinedTextField(
                value = query, onValueChange = { query = it }, singleLine = true,
                placeholder = { Text("Search host, IP, port or text") }, modifier = Modifier.fillMaxWidth()
            )
            if (mode == 1) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Hide empty ACKs", color = TextMain, fontSize = 13.sp, modifier = Modifier.weight(1f))
                    Switch(checked = hideAcks, onCheckedChange = { hideAcks = it; Prefs.hideEmptyAcks = it })
                }
            }
        }
        if (mode == 0) {
            val conns = remember(tick, proto, query, refresh) {
                val q = query.trim().lowercase()
                Capture.conns.snapshot().asReversed().filter { c ->
                    val okP = when (proto) {
                        1 -> c.proto == "TCP"
                        2 -> c.proto == "UDP"
                        3 -> c.proto == "DNS"
                        4 -> false
                        else -> true
                    }
                    okP && (q.isEmpty() || c.title().lowercase().contains(q) || c.dstIp.contains(q) || c.mode.lowercase().contains(q))
                }.take(1500)
            }
            Dimmed("  " + conns.size + " connections", 12)
            LazyColumn(Modifier.fillMaxSize()) {
                items(conns, key = { it.id }) { c -> ConnRow(c) { onOpenConn(c) } }
            }
        } else {
            val pkts = remember(tick, proto, query, hideAcks, refresh) {
                val q = query.trim().lowercase()
                Capture.packets.snapshot().asReversed().filter { p -> packetMatches(p, proto, q, hideAcks) }.take(2000)
            }
            Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                Dimmed(pkts.size.toString() + " packets shown (newest first)", 12)
                Spacer(Modifier.weight(1f))
                TextButton(onClick = { Capture.packets.clear(); refresh++ }) { Text("Clear", color = Danger, fontSize = 12.sp) }
            }
            LazyColumn(Modifier.fillMaxSize()) {
                items(pkts, key = { it.id }) { p ->
                    PacketItem(p, openId == p.id) { openId = if (openId == p.id) -1L else p.id }
                }
            }
        }
    }
}

fun packetMatches(p: PacketRecord, proto: Int, q: String, hideAcks: Boolean): Boolean {
    val okP = when (proto) {
        1 -> p.proto == 6
        2 -> p.proto == 17 && p.sport != 53 && p.dport != 53
        3 -> p.proto == 17 && (p.sport == 53 || p.dport == 53)
        4 -> p.proto != 6 && p.proto != 17
        else -> true
    }
    if (!okP) return false
    if (hideAcks && p.proto == 6 && p.payloadLen == 0 && (p.flags and (F_SYN or F_FIN or F_RST)) == 0) return false
    if (q.isEmpty()) return true
    return p.src.contains(q) || p.dst.contains(q) || p.sport.toString() == q || p.dport.toString() == q ||
        p.info.lowercase().contains(q) || p.protoName().lowercase() == q
}

@Composable
private fun ConnRow(c: ConnRecord, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 9.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Pill(c.proto, if (c.proto == "TCP") Accent else Blue)
            Spacer(Modifier.size(8.dp))
            Text(c.title(), color = TextMain, fontSize = 13.sp, maxLines = 1, modifier = Modifier.weight(1f), fontFamily = FontFamily.Monospace)
            Dimmed(c.state, 11)
        }
        Dimmed(
            c.mode + "  ·  " + U.fmtBytes(c.up.get()) + " up  ·  " + U.fmtBytes(c.down.get()) + " down  ·  " +
                c.packets.get() + " pkts  ·  " + U.fmtDuration(c.lastTs - c.startTs), 11
        )
    }
    HorizontalDivider(color = Line)
}

private fun packetHeaderText(p: PacketRecord): String {
    val sb = StringBuilder()
    sb.append("Time        ").append(U.fmtDateTime(p.ts)).append('.').append(String.format("%03d", p.ts % 1000)).append('\n')
    sb.append("Direction   ").append(if (p.out) "app -> internet (OUT)" else "internet -> app (IN)").append('\n')
    sb.append("IP          IPv").append(p.ver).append("  ").append(p.src).append(" -> ").append(p.dst).append("  TTL ").append(p.ttl)
        .append("  length ").append(p.len).append('\n')
    sb.append("Protocol    ").append(p.protoName()).append('\n')
    if (p.proto == 6) {
        sb.append("TCP         ").append(p.sport).append(" -> ").append(p.dport).append("  flags [").append(U.flagsStr(p.flags))
            .append("]  seq ").append(p.seq).append("  ack ").append(p.ack).append("  window ").append(p.win).append('\n')
    } else if (p.proto == 17) {
        sb.append("UDP         ").append(p.sport).append(" -> ").append(p.dport).append('\n')
    }
    sb.append("Payload     ").append(p.payloadLen).append(" bytes")
    if (p.info.isNotEmpty()) sb.append("\nInfo        ").append(p.info)
    return sb.toString()
}

@Composable
fun PacketItem(p: PacketRecord, expanded: Boolean, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Pill(if (p.out) "OUT" else "IN", if (p.out) Amber else Green)
            Spacer(Modifier.size(8.dp))
            Text(
                p.src + ":" + p.sport + " > " + p.dst + ":" + p.dport, color = TextMain, fontSize = 12.sp,
                maxLines = 1, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f)
            )
            Dimmed(U.fmtTime(p.ts), 10)
        }
        Dimmed(
            p.protoName() + (if (p.proto == 6) "  [" + U.flagsStr(p.flags) + "]" else "") + "  len " + p.len +
                (if (p.payloadLen > 0) "  data " + p.payloadLen else "") + (if (p.info.isNotEmpty()) "  " + p.info else ""), 11
        )
        if (expanded) {
            Spacer(Modifier.height(6.dp))
            androidx.compose.foundation.text.selection.SelectionContainer {
                Column {
                    Code(packetHeaderText(p))
                    if (p.snippet.isNotEmpty()) {
                        Spacer(Modifier.height(6.dp))
                        Label("Payload (first " + p.snippet.size + " bytes)")
                        Code(U.printable(p.snippet, 0, p.snippet.size))
                        Spacer(Modifier.height(4.dp))
                        Code(U.hexDump(p.snippet, 512))
                    }
                }
            }
            CopyBtn("COPY PACKET") { packetHeaderText(p) + "\n\n" + U.hexDump(p.snippet, 512) }
        }
    }
    HorizontalDivider(color = Line)
}

// ====================================================================== connection detail

@Composable
fun ConnDetailScreen(c: ConnRecord, onBack: () -> Unit) {
    var openId by remember { mutableLongStateOf(-1L) }
    var hideAcks by remember { mutableStateOf(Prefs.hideEmptyAcks) }
    val up = remember(c) { c.upBuf.bytes() }
    val down = remember(c) { c.downBuf.bytes() }
    val pkts = remember(c, hideAcks) {
        Capture.packets.snapshot().filter { it.connId == c.id && packetMatches(it, 0, "", hideAcks) }.take(500)
    }
    val encrypted = c.mode.startsWith("HTTPS") || c.mode.startsWith("TLS")
    Column(Modifier.fillMaxSize().background(Bg)) {
        DetailHeader(c.proto + " " + c.title(), { connText(c, pkts) }, onBack)
        LazyColumn(Modifier.weight(1f)) {
            item {
                Column(Modifier.padding(16.dp)) {
                    SectionHead("Overview")
                    Code(
                        "Destination  " + c.dstIp + ":" + c.dstPort + "\nHost         " + (c.host ?: "unknown") +
                            "\nApp port     " + c.srcPort + "\nMode         " + c.mode + "\nState        " + c.state +
                            "\nStarted      " + U.fmtDateTime(c.startTs) + "\nDuration     " + U.fmtDuration(c.lastTs - c.startTs) +
                            "\nSent         " + U.fmtBytes(c.up.get()) + "\nReceived     " + U.fmtBytes(c.down.get()) +
                            "\nPackets      " + c.packets.get()
                    )
                    if (c.error != null) {
                        Spacer(Modifier.height(6.dp))
                        Text(c.error ?: "", color = Danger, fontSize = 13.sp)
                    }
                    if (encrypted) {
                        Spacer(Modifier.height(6.dp))
                        Dimmed("This connection is TLS encrypted on the wire, so the raw stream below is unreadable. Decrypted requests are in the HTTPS tab.")
                    }
                    SectionHead("Request data (app to server)") { String(up, Charsets.ISO_8859_1) }
                    BodyView(up, null, c.up.get(), if (c.up.get() > up.size) "Showing the first " + up.size + " bytes. Full data is in packets.pcapng." else null)
                    SectionHead("Response data (server to app)") { String(down, Charsets.ISO_8859_1) }
                    BodyView(down, null, c.down.get(), if (c.down.get() > down.size) "Showing the first " + down.size + " bytes. Full data is in packets.pcapng." else null)
                    SectionHead("Packets (" + pkts.size + ")")
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("Hide empty ACKs", color = TextMain, fontSize = 13.sp, modifier = Modifier.weight(1f))
                        Switch(checked = hideAcks, onCheckedChange = { hideAcks = it })
                    }
                }
            }
            items(pkts, key = { it.id }) { p ->
                PacketItem(p, openId == p.id) { openId = if (openId == p.id) -1L else p.id }
            }
            item { Spacer(Modifier.height(40.dp)) }
        }
    }
}

private fun connText(c: ConnRecord, pkts: List<PacketRecord>): String {
    val sb = StringBuilder()
    sb.append(c.proto).append(' ').append(c.title()).append("  mode=").append(c.mode).append("  state=").append(c.state).append('\n')
    sb.append("sent ").append(c.up.get()).append(" bytes, received ").append(c.down.get()).append(" bytes\n\n")
    for (p in pkts) sb.append(packetHeaderText(p)).append("\n\n")
    return sb.toString()
}
