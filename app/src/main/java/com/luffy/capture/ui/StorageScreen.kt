package com.luffy.capture.ui

import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.luffy.capture.Capture
import com.luffy.capture.U
import com.luffy.capture.store.Exporter
import com.luffy.capture.store.SessionInfo
import com.luffy.capture.store.Storage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

@Composable
fun StorageScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val running by Capture.running.collectAsState()
    val activePath by Capture.sessionPath.collectAsState()
    var sessions by remember { mutableStateOf<List<SessionInfo>>(emptyList()) }
    var exportsSize by remember { mutableLongStateOf(0L) }
    var refresh by remember { mutableIntStateOf(0) }
    var message by remember { mutableStateOf<String?>(null) }
    var confirm by remember { mutableStateOf<SessionInfo?>(null) }
    var menuFor by remember { mutableStateOf<String?>(null) }
    var working by remember { mutableStateOf(false) }
    val root = remember(refresh) { Storage.rootDir(ctx) }
    val shared = remember(refresh) { Storage.isSharedRoot(ctx) }
    val access = remember(refresh) { Storage.hasAccess(ctx) }

    LaunchedEffect(refresh, running) {
        val r = withContext(Dispatchers.IO) {
            Pair(Exporter.listSessions(root), Storage.dirSize(File(root, "exports")))
        }
        sessions = r.first
        exportsSize = r.second
    }

    val doExport: (SessionInfo, String) -> Unit = { s, fmt ->
        working = true
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                try {
                    val f = when (fmt) {
                        "PCAP" -> Exporter.exportPcap(root, s.id)
                        "PCAPNG" -> Exporter.exportPcapng(root, s.id)
                        "HAR" -> Exporter.exportHar(root, s.id)
                        "JSON" -> Exporter.exportJson(root, s.id)
                        else -> Exporter.exportTxt(root, s.id)
                    }
                    "Saved: " + f.absolutePath
                } catch (e: Exception) {
                    "Export failed: " + (e.message ?: e.javaClass.simpleName)
                }
            }
            message = res
            working = false
            refresh++
        }
    }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("STORAGE", color = Accent, fontSize = 13.sp, fontWeight = FontWeight.Bold, letterSpacing = 3.sp)
                Panel {
                    Label("Capture folder")
                    Code(root.absolutePath)
                    Spacer(Modifier.height(6.dp))
                    if (!shared) {
                        Text(
                            "Using the app's own folder. Allow storage access to save in /storage/emulated/0/luffy-capture/.",
                            color = Amber, fontSize = 12.sp
                        )
                        TextButton(onClick = { requestStorage(ctx) }) { Text("Allow storage access", color = Accent) }
                    } else {
                        Dimmed("Shared storage, visible in any file manager.")
                    }
                    Spacer(Modifier.height(6.dp))
                    Dimmed(
                        sessions.size.toString() + " sessions  ·  " + U.fmtBytes(sessions.sumOf { it.sizeBytes }) +
                            " captured  ·  " + U.fmtBytes(exportsSize) + " exports"
                    )
                    Row {
                        TextButton(onClick = { refresh++ }) { Text("Refresh", color = Accent) }
                    }
                }
                if (message != null) {
                    Panel {
                        Label("Result")
                        Text(message ?: "", color = TextMain, fontSize = 13.sp)
                    }
                }
                if (sessions.isEmpty()) Dimmed("No sessions yet. A session is saved every time you connect.")
                if (working) Text("Working...", color = Amber, fontSize = 12.sp)
            }
        }
        items(sessions, key = { it.id }) { s ->
            val isActive = running && File(activePath).name == s.id
            Panel {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(s.id, color = TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Dimmed(U.fmtDateTime(s.startedAt))
                    }
                    Pill(
                        if (isActive) "RECORDING" else if (s.status == "ended") "SAVED" else "INTERRUPTED",
                        if (isActive) Accent else if (s.status == "ended") Green else Amber
                    )
                }
                Spacer(Modifier.height(6.dp))
                Dimmed(U.fmtBytes(s.sizeBytes) + "  ·  " + s.packets + " packets  ·  " + s.httpCount + " requests")
                if (s.proxy.isNotEmpty()) Dimmed("Proxy: " + s.proxy)
                if (!isActive && s.status != "ended") {
                    Dimmed("The app was stopped before this session finished. Everything saved up to that point is kept.", 11)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Box {
                        OutlinedButton(onClick = { menuFor = s.id }) { Text("Export") }
                        DropdownMenu(expanded = menuFor == s.id, onDismissRequest = { menuFor = null }) {
                            for (f in listOf("PCAP", "PCAPNG", "HAR", "JSON", "TXT")) {
                                DropdownMenuItem(text = { Text(f) }, onClick = { menuFor = null; doExport(s, f) })
                            }
                        }
                    }
                    OutlinedButton(onClick = { confirm = s }, enabled = !isActive) { Text("Delete", color = Danger) }
                }
            }
        }
    }

    val c = confirm
    if (c != null) {
        AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text("Delete session?") },
            text = { Text("This permanently deletes " + c.id + " (packets, requests and connections). Exports you already made are kept.") },
            confirmButton = {
                TextButton(onClick = {
                    confirm = null
                    scope.launch {
                        withContext(Dispatchers.IO) { Exporter.deleteSession(root, c.id) }
                        Toast.makeText(ctx, "Deleted", Toast.LENGTH_SHORT).show()
                        refresh++
                    }
                }) { Text("Delete", color = Danger) }
            },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } }
        )
    }
}
