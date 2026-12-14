package com.luffy.capture.ui

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.luffy.capture.U
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder

@Composable
fun Panel(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(Surface1)
            .border(1.dp, Line, RoundedCornerShape(14.dp))
            .padding(14.dp),
        content = content
    )
}

@Composable
fun Label(text: String) {
    Text(text.uppercase(), color = Accent, fontSize = 11.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.2.sp)
}

@Composable
fun Dimmed(text: String, size: Int = 12) {
    Text(text, color = Dim, fontSize = size.sp)
}

@Composable
fun Pill(text: String, color: Color) {
    Text(
        text,
        color = color,
        fontSize = 11.sp,
        fontWeight = FontWeight.Bold,
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.16f))
            .padding(horizontal = 7.dp, vertical = 2.dp)
    )
}

@Composable
fun CopyBtn(label: String = "COPY", text: () -> String) {
    val cb = LocalClipboardManager.current
    val ctx = LocalContext.current
    TextButton(
        onClick = {
            cb.setText(AnnotatedString(text()))
            Toast.makeText(ctx, "Copied", Toast.LENGTH_SHORT).show()
        },
        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp)
    ) {
        Text(label, color = Accent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
fun SectionHead(title: String, copy: (() -> String)? = null) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(top = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Label(title)
        if (copy != null) CopyBtn(text = copy)
    }
    Spacer(Modifier.height(4.dp))
}

@Composable
fun Stat(label: String, value: String, modifier: Modifier = Modifier, color: Color = TextMain) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(Surface2)
            .padding(horizontal = 12.dp, vertical = 10.dp)
    ) {
        Text(value, color = color, fontSize = 18.sp, fontWeight = FontWeight.Bold)
        Text(label, color = Dim, fontSize = 11.sp)
    }
}

@Composable
fun Code(text: AnnotatedString) {
    Text(text, fontFamily = FontFamily.Monospace, fontSize = 12.sp, lineHeight = 17.sp, color = TextMain)
}

@Composable
fun Code(text: String) {
    Text(text, fontFamily = FontFamily.Monospace, fontSize = 12.sp, lineHeight = 17.sp, color = TextMain)
}

@Composable
fun ChipRow(options: List<String>, selected: Int, onSelect: (Int) -> Unit) {
    Row(
        modifier = Modifier.horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        options.forEachIndexed { i, o ->
            FilterChip(selected = selected == i, onClick = { onSelect(i) }, label = { Text(o, fontSize = 12.sp) })
        }
    }
}

/** key: value pairs shown as a monospace list, e.g. HTTP headers. */
@Composable
fun KeyValues(items: List<Pair<String, String>>) {
    if (items.isEmpty()) {
        Dimmed("(none)")
        return
    }
    SelectionContainer {
        Column {
            for (h in items) {
                Text(
                    buildAnnotatedString {
                        withStyle(SpanStyle(color = Blue)) { append(h.first) }
                        withStyle(SpanStyle(color = Dim)) { append(": ") }
                        append(h.second)
                    },
                    fontFamily = FontFamily.Monospace, fontSize = 12.sp, lineHeight = 17.sp, color = TextMain
                )
            }
        }
    }
}

fun headersText(items: List<Pair<String, String>>): String = items.joinToString("\n") { it.first + ": " + it.second }

// ------------------------------------------------------------------------------ body viewer

private fun prettify(s: String, contentType: String?): String {
    val t = s.trim()
    if (t.length > 400_000) return s
    try {
        if (t.startsWith("{")) return JSONObject(t).toString(2)
        if (t.startsWith("[")) return JSONArray(t).toString(2)
    } catch (e: Exception) {
        // not valid JSON: show as is
    }
    if (contentType != null && contentType.contains("x-www-form-urlencoded") && !t.contains("\n") && t.contains("=")) {
        try {
            return t.split("&").joinToString("\n") {
                URLDecoder.decode(it.substringBefore('='), "UTF-8") + " = " + URLDecoder.decode(it.substringAfter('=', ""), "UTF-8")
            }
        } catch (e: Exception) {
            // keep raw
        }
    }
    return s
}

fun highlightJson(s: String): AnnotatedString = buildAnnotatedString {
    var i = 0
    val n = s.length
    while (i < n) {
        val c = s[i]
        if (c == '"') {
            var j = i + 1
            while (j < n) {
                if (s[j] == '\\') j += 2
                else if (s[j] == '"') break
                else j++
            }
            val end = minOf(j + 1, n)
            var k = end
            while (k < n && s[k].isWhitespace()) k++
            val isKey = k < n && s[k] == ':'
            withStyle(SpanStyle(color = if (isKey) Blue else Green)) { append(s.substring(i, end)) }
            i = end
        } else if (c == '-' || c.isDigit()) {
            var j = i + 1
            while (j < n && (s[j].isDigit() || s[j] in ".eE+-")) j++
            withStyle(SpanStyle(color = Amber)) { append(s.substring(i, j)) }
            i = j
        } else if (s.startsWith("true", i) || s.startsWith("false", i) || s.startsWith("null", i)) {
            val len = if (s.startsWith("false", i)) 5 else 4
            withStyle(SpanStyle(color = Purple)) { append(s.substring(i, i + len)) }
            i += len
        } else {
            append(c)
            i++
        }
    }
}

/** Shows a request/response body: pretty JSON with colours, plain text, or a hex dump. Large bodies load in chunks. */
@Composable
fun BodyView(body: ByteArray, contentType: String?, totalLen: Long, truncatedNote: String?) {
    if (body.isEmpty()) {
        Dimmed(if (totalLen > 0) "($totalLen bytes, not stored)" else "(empty)")
        return
    }
    val isText = remember(body) { U.looksLikeText(body) }
    val text = remember(body) { if (isText) prettify(String(body, Charsets.UTF_8), contentType) else "" }
    var mode by remember(body) { mutableIntStateOf(if (isText) 0 else 1) }
    var limit by remember(body) { mutableIntStateOf(20000) }
    if (isText) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = mode == 0, onClick = { mode = 0 }, label = { Text("Text", fontSize = 12.sp) })
            FilterChip(selected = mode == 1, onClick = { mode = 1 }, label = { Text("Hex", fontSize = 12.sp) })
        }
    } else {
        Dimmed("Binary data (${U.fmtBytes(totalLen)}), shown as hex")
    }
    if (mode == 0 && isText) {
        val shown = text.substring(0, minOf(limit, text.length))
        val ann = remember(shown) {
            val t = shown.trimStart()
            if (t.startsWith("{") || t.startsWith("[")) highlightJson(shown) else AnnotatedString(shown)
        }
        SelectionContainer { Code(ann) }
        if (text.length > limit) {
            TextButton(onClick = { limit += 20000 }) {
                Text("Show more (" + (text.length - limit) + " characters left)", color = Accent, fontSize = 12.sp)
            }
        }
    } else {
        SelectionContainer { Code(U.hexDump(body, 4096)) }
    }
    if (truncatedNote != null) Dimmed(truncatedNote)
}
