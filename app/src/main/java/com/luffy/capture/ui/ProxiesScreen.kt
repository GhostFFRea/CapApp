package com.luffy.capture.ui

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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.luffy.capture.proxy.ProxyClient
import com.luffy.capture.proxy.ProxyConfig
import com.luffy.capture.proxy.ProxyParser
import com.luffy.capture.proxy.ProxyStore
import com.luffy.capture.proxy.ProxyType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

@Composable
fun ProxiesScreen() {
    val list by ProxyStore.list.collectAsState()
    val activeId by ProxyStore.activeId.collectAsState()
    val scope = rememberCoroutineScope()
    var showAdd by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(setOf<String>()) }
    var message by remember { mutableStateOf<String?>(null) }

    val testOne: (ProxyConfig) -> Unit = { p ->
        busy = busy + p.id
        scope.launch {
            val r = kotlinx.coroutines.withContext(Dispatchers.IO) { ProxyClient.test(p) }
            ProxyStore.update(r)
            busy = busy - p.id
        }
    }

    val testAll: () -> Unit = {
        val items = list
        busy = busy + items.map { it.id }
        scope.launch {
            val sem = Semaphore(8)
            coroutineScope {
                items.map { p ->
                    async(Dispatchers.IO) {
                        sem.withPermit {
                            val r = ProxyClient.test(p)
                            ProxyStore.update(r)
                            busy = busy - p.id
                        }
                    }
                }.awaitAll()
            }
        }
    }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("PROXIES", color = Accent, fontSize = 13.sp, fontWeight = FontWeight.Bold, letterSpacing = 3.sp)
                Panel {
                    Text(
                        "Your traffic leaves through the selected proxy, so websites see the proxy's country. " +
                            "HTTP, HTTPS, SOCKS4 and SOCKS5 are supported, with or without username and password.",
                        color = TextMain, fontSize = 13.sp
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Free proxies can read anything that is not encrypted and often die. Do not log into important accounts through them.",
                        color = Amber, fontSize = 12.sp
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { showAdd = true },
                            colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg)
                        ) { Text("Add proxies") }
                        OutlinedButton(onClick = testAll, enabled = list.isNotEmpty()) { Text("Test all") }
                        OutlinedButton(onClick = {
                            val n = ProxyStore.removeDead()
                            message = "Removed $n dead proxies"
                        }, enabled = list.any { it.status == 2 }) { Text("Remove dead") }
                    }
                    if (message != null) {
                        Spacer(Modifier.height(8.dp))
                        Text(message ?: "", color = Accent, fontSize = 12.sp)
                    }
                }
                if (list.isEmpty()) Dimmed("No proxies yet. Tap Add proxies and paste a list, one per line.")
            }
        }
        items(list, key = { it.id }) { p ->
            ProxyCard(p, p.id == activeId, p.id in busy, { ProxyStore.setActive(p.id) }, { testOne(p) }, { ProxyStore.remove(p.id) })
        }
    }

    if (showAdd) {
        AddProxyDialog(
            onDismiss = { showAdd = false },
            onAdd = { text, type ->
                val parsed = ProxyParser.parse(text).map { if (it.type == ProxyType.AUTO && type != ProxyType.AUTO) it.copy(type = type) else it }
                val lines = text.split("\n").count { it.trim().isNotEmpty() && !it.trim().startsWith("#") }
                val added = ProxyStore.add(parsed)
                message = "Added $added of $lines lines" + (if (parsed.size < lines) " (" + (lines - parsed.size) + " not understood)" else "")
                showAdd = false
            }
        )
    }
}

@Composable
private fun ProxyCard(p: ProxyConfig, active: Boolean, testing: Boolean, onSelect: () -> Unit, onTest: () -> Unit, onDelete: () -> Unit) {
    Panel(Modifier.clickable(onClick = onSelect)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            RadioButton(selected = active, onClick = onSelect)
            Column(Modifier.weight(1f)) {
                Text(p.label(), color = TextMain, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Pill(p.type.name, Blue)
                    if (p.hasAuth()) Pill("USER/PASS", Purple)
                    if (active) Pill("ACTIVE", Accent)
                }
            }
        }
        Spacer(Modifier.height(6.dp))
        when {
            testing -> Text("Testing...", color = Amber, fontSize = 12.sp)
            p.status == 1 -> Text(
                "Working  ·  " + p.latencyMs + " ms  ·  " + p.exitIp + (if (p.country.isNotEmpty()) "  " + p.country else ""),
                color = Green, fontSize = 12.sp
            )
            p.status == 2 -> Text("Not working: " + p.lastError, color = Danger, fontSize = 12.sp)
            else -> Dimmed("Not tested yet")
        }
        Row {
            TextButton(onClick = onTest, enabled = !testing) { Text("Test", color = Accent) }
            TextButton(onClick = onDelete) { Text("Delete", color = Danger) }
        }
    }
}

@Composable
private fun AddProxyDialog(onDismiss: () -> Unit, onAdd: (String, ProxyType) -> Unit) {
    var text by remember { mutableStateOf("") }
    var typeIdx by remember { mutableIntStateOf(0) }
    val clip = LocalClipboardManager.current
    val types = listOf(ProxyType.AUTO, ProxyType.HTTP, ProxyType.HTTPS, ProxyType.SOCKS4, ProxyType.SOCKS5)
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add proxies") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Dimmed("One per line. Examples:\n1.2.3.4:8080\nuser:pass@1.2.3.4:8080\nsocks5://1.2.3.4:1080\n1.2.3.4:8080:user:pass")
                OutlinedTextField(value = text, onValueChange = { text = it }, minLines = 4, maxLines = 8, modifier = Modifier.fillMaxWidth())
                TextButton(onClick = { text = clip.getText()?.text ?: text }) { Text("Paste from clipboard", color = Accent) }
                Dimmed("Type for lines without a scheme:")
                ChipRow(listOf("Auto-detect", "HTTP", "HTTPS", "SOCKS4", "SOCKS5"), typeIdx) { typeIdx = it }
            }
        },
        confirmButton = {
            TextButton(onClick = { onAdd(text, types[typeIdx]) }, enabled = text.isNotBlank()) { Text("Add", color = Accent) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}
