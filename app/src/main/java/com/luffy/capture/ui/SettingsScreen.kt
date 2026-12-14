package com.luffy.capture.ui

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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
import com.luffy.capture.Prefs
import com.luffy.capture.cert.CaManager
import com.luffy.capture.store.CertExport
import com.luffy.capture.store.Storage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private class CertState(val subject: String, val fingerprint: String, val expires: String, val installed: Boolean)

@Composable
fun SettingsScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var intercept by remember { mutableStateOf(Prefs.interceptHttps) }
    var failover by remember { mutableStateOf(Prefs.failover) }
    var maxKb by remember { mutableIntStateOf(Prefs.maxBodyKb) }
    var excluded by remember { mutableStateOf(Prefs.excludedApps) }
    var cert by remember { mutableStateOf<CertState?>(null) }
    var certLoaded by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var confirmReset by remember { mutableStateOf(false) }

    val loadCert: () -> Unit = {
        scope.launch {
            val st = withContext(Dispatchers.IO) {
                try {
                    if (CaManager.exists()) CertState(CaManager.subject(), CaManager.fingerprint(), CaManager.expires(), CaManager.isInstalledAsUserCert())
                    else null
                } catch (e: Exception) {
                    null
                }
            }
            cert = st
            certLoaded = true
        }
    }
    LaunchedEffect(Unit) { loadCert() }

    Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("SETTINGS", color = Accent, fontSize = 13.sp, fontWeight = FontWeight.Bold, letterSpacing = 3.sp)

        Panel {
            Label("HTTPS certificate (Luffy Capture CA)")
            Spacer(Modifier.height(6.dp))
            val c = cert
            if (c == null) {
                Text(if (certLoaded) "No certificate created yet." else "Checking...", color = Dim, fontSize = 13.sp)
            } else {
                Code("Subject      " + c.subject + "\nExpires      " + c.expires + "\nSHA-256\n" + c.fingerprint)
                Spacer(Modifier.height(6.dp))
                Text(
                    if (c.installed) "Installed as a user certificate on this phone" else "Not installed as a user certificate yet",
                    color = if (c.installed) Green else Amber, fontSize = 13.sp, fontWeight = FontWeight.Bold
                )
            }
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = {
                    busy = true
                    message = null
                    scope.launch {
                        val res = withContext(Dispatchers.IO) {
                            try {
                                CaManager.ensure()
                                "Certificate saved to " + CertExport.export(ctx)
                            } catch (e: Exception) {
                                "Could not export: " + (e.message ?: e.javaClass.simpleName)
                            }
                        }
                        message = res
                        busy = false
                        loadCert()
                    }
                },
                enabled = !busy,
                colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg),
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (busy) "Working..." else "Create / export certificate to Download/Luffy") }
            if (message != null) {
                Spacer(Modifier.height(6.dp))
                Text(message ?: "", color = TextMain, fontSize = 12.sp)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    try {
                        val i = Intent(Settings.ACTION_SECURITY_SETTINGS)
                        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        ctx.startActivity(i)
                    } catch (e: Exception) {
                        message = "Open Android Settings, then Security, then Encryption & credentials."
                    }
                }) { Text("Open security settings") }
                OutlinedButton(onClick = { loadCert() }) { Text("Check again") }
            }
            TextButton(onClick = { confirmReset = true }, enabled = cert != null) { Text("Reset certificate", color = Danger) }
        }

        Panel {
            Label("How to install it")
            Spacer(Modifier.height(6.dp))
            Text(
                "1. Tap the button above. The file is saved as\n   /storage/emulated/0/Download/Luffy/luffy-capture-ca.crt\n" +
                    "2. Open Settings, Security (or Security & privacy), More security settings, Encryption & credentials.\n" +
                    "3. Install a certificate, then CA certificate, tap Install anyway.\n" +
                    "4. Pick luffy-capture-ca.crt from Download/Luffy. A screen lock must be set.\n" +
                    "5. Come back here and tap Check again.",
                color = TextMain, fontSize = 13.sp
            )
            Spacer(Modifier.height(10.dp))
            Text("Three different things", color = Amber, fontSize = 12.sp, fontWeight = FontWeight.Bold)
            Dimmed(
                "1) You installed the certificate. 2) An app trusts user certificates. 3) The app allows interception (no pinning). " +
                    "Installing it only does step 1. Many apps ignore user certificates or pin their own, and those will show as " +
                    "'TLS not decrypted' with metadata only. Luffy Capture never fakes decrypted content and does not bypass pinning."
            )
        }

        Panel {
            Label("Inspection")
            Spacer(Modifier.height(6.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Decrypt HTTPS", color = TextMain, fontWeight = FontWeight.Bold)
                    Dimmed("Needs the certificate above. Off = HTTPS is passed through and only metadata is saved.")
                }
                Switch(checked = intercept, onCheckedChange = { intercept = it; Prefs.interceptHttps = it })
            }
            Spacer(Modifier.height(10.dp))
            Text("Largest body stored per request", color = TextMain, fontSize = 13.sp)
            ChipRow(listOf("256 KB", "1 MB", "5 MB"), when (maxKb) { 256 -> 0; 1024 -> 1; else -> 2 }) {
                maxKb = if (it == 0) 256 else if (it == 1) 1024 else 5120
                Prefs.maxBodyKb = maxKb
            }
            Dimmed("Bigger bodies are cut off (and marked as truncated). Applies to new connections.", 11)
        }

        Panel {
            Label("Proxy")
            Spacer(Modifier.height(6.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Auto-switch dead proxy", color = TextMain, fontWeight = FontWeight.Bold)
                    Dimmed("After several failed connections, move to the next working proxy in your list.")
                }
                Switch(checked = failover, onCheckedChange = { failover = it; Prefs.failover = it })
            }
        }

        Panel {
            Label("Excluded apps")
            Spacer(Modifier.height(6.dp))
            Dimmed("Package names (comma separated) that bypass the tunnel and are not captured. Applies the next time you connect.")
            OutlinedTextField(
                value = excluded,
                onValueChange = { excluded = it; Prefs.excludedApps = it },
                placeholder = { Text("com.example.bank, com.example.app") },
                modifier = Modifier.fillMaxWidth()
            )
        }

        Panel {
            Label("Storage")
            Spacer(Modifier.height(6.dp))
            val ok = Storage.hasAccess(ctx)
            Text(
                if (ok) "Access granted. Captures go to /storage/emulated/0/luffy-capture/" else "Storage access not granted. Captures go to the app's own folder.",
                color = if (ok) Green else Amber, fontSize = 13.sp
            )
            if (!ok) TextButton(onClick = { requestStorage(ctx) }) { Text("Allow storage access", color = Accent) }
        }

        Panel {
            Label("About")
            Spacer(Modifier.height(6.dp))
            Text("Luffy Capture 1.0.0", color = TextMain, fontWeight = FontWeight.Bold)
            Dimmed(
                "Everything stays on your phone: no telemetry, no uploads. Capture only traffic you own or are allowed to inspect.\n\n" +
                    "Limits: free proxies are slow and unreliable. UDP/QUIC is blocked (apps fall back to TCP). IPv6 is blocked so nothing leaks around the proxy. " +
                    "WebSocket frames are not decoded. HTTP/2 is avoided by asking for HTTP/1.1. Set Android's Private DNS to Off or Automatic.\n\n" +
                    "Third-party libraries: AndroidX, Jetpack Compose, Kotlin coroutines. No VPN protocol libraries are used."
            )
        }
        Spacer(Modifier.height(30.dp))
    }

    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text("Reset certificate?") },
            text = {
                Text(
                    "This deletes the certificate and its private key from this app. The copy you installed in Android will " +
                        "no longer work for new captures, and you will have to export and install the new one. " +
                        "Old saved captures are not affected."
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmReset = false
                    scope.launch {
                        withContext(Dispatchers.IO) { CaManager.reset() }
                        message = "Certificate deleted. Create a new one with the button above."
                        loadCert()
                    }
                }) { Text("Reset", color = Danger) }
            },
            dismissButton = { TextButton(onClick = { confirmReset = false }) { Text("Cancel") } }
        )
    }
}
