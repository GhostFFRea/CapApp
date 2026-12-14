package com.luffy.capture.ui

import android.Manifest
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.LocationOn
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.sp
import com.luffy.capture.Capture
import com.luffy.capture.ConnRecord
import com.luffy.capture.HttpRecord
import com.luffy.capture.vpn.CaptureVpnService

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            LuffyTheme {
                Root()
            }
        }
    }
}

private class TabDef(val name: String, val icon: ImageVector)

@Composable
fun Root() {
    val ctx = LocalContext.current
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var http by remember { mutableStateOf<HttpRecord?>(null) }
    var conn by remember { mutableStateOf<ConnRecord?>(null) }

    val vpnLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == android.app.Activity.RESULT_OK) {
            Capture.error.value = null
            CaptureVpnService.start(ctx)
        } else {
            Capture.error.value = "VPN permission was denied. Luffy Capture needs it to see your traffic."
        }
    }
    val notifLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= 33) notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    val toggle: () -> Unit = {
        if (Capture.running.value) {
            CaptureVpnService.stop(ctx)
        } else {
            val i = VpnService.prepare(ctx)
            if (i != null) vpnLauncher.launch(i) else {
                Capture.error.value = null
                CaptureVpnService.start(ctx)
            }
        }
    }

    BackHandler(enabled = http != null || conn != null) {
        http = null
        conn = null
    }

    val h = http
    val c = conn
    if (h != null) {
        HttpDetailScreen(h) { http = null }
    } else if (c != null) {
        ConnDetailScreen(c) { conn = null }
    } else {
        val tabs = listOf(
            TabDef("Home", Icons.Default.Home),
            TabDef("Traffic", Icons.Default.Share),
            TabDef("Proxies", Icons.Default.LocationOn),
            TabDef("Storage", Icons.Default.Menu),
            TabDef("Settings", Icons.Default.Settings)
        )
        Scaffold(
            containerColor = Bg,
            bottomBar = {
                NavigationBar(containerColor = Surface1) {
                    tabs.forEachIndexed { i, t ->
                        NavigationBarItem(
                            selected = tab == i,
                            onClick = { tab = i },
                            icon = { Icon(t.icon, contentDescription = t.name) },
                            label = { Text(t.name, fontSize = 11.sp) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = Bg,
                                selectedTextColor = Accent,
                                indicatorColor = Accent,
                                unselectedIconColor = Dim,
                                unselectedTextColor = Dim
                            )
                        )
                    }
                }
            }
        ) { pad ->
            Box(Modifier.padding(pad).fillMaxSize()) {
                when (tab) {
                    0 -> HomeScreen(toggle) { conn = it }
                    1 -> TrafficScreen({ http = it }, { conn = it })
                    2 -> ProxiesScreen()
                    3 -> StorageScreen()
                    else -> SettingsScreen()
                }
            }
        }
    }
}
