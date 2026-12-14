package com.luffy.capture.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val Bg = Color(0xFF0A0F1A)
val Surface1 = Color(0xFF111A2B)
val Surface2 = Color(0xFF172238)
val Accent = Color(0xFF38E1C6)
val Amber = Color(0xFFFFB454)
val Danger = Color(0xFFFF6B6B)
val TextMain = Color(0xFFE6EDF7)
val Dim = Color(0xFF8A9BB5)
val Line = Color(0xFF22304A)
val Blue = Color(0xFF6AA9FF)
val Green = Color(0xFF7EE787)
val Purple = Color(0xFFC792EA)

@Composable
fun LuffyTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = Accent,
            onPrimary = Bg,
            secondary = Amber,
            background = Bg,
            onBackground = TextMain,
            surface = Surface1,
            onSurface = TextMain,
            surfaceVariant = Surface2,
            onSurfaceVariant = Dim,
            outline = Line,
            error = Danger
        ),
        content = content
    )
}
