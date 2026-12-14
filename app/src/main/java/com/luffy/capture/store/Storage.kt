package com.luffy.capture.store

import android.Manifest
import android.content.ContentValues
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import com.luffy.capture.cert.CaManager
import java.io.File
import java.io.IOException

object Storage {
    fun hasAccess(ctx: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= 30) Environment.isExternalStorageManager()
        else ctx.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
    }

    /** /storage/emulated/0/luffy-capture when allowed, otherwise the app's own external folder. */
    fun rootDir(ctx: Context): File {
        if (hasAccess(ctx)) {
            val f = File(Environment.getExternalStorageDirectory(), "luffy-capture")
            if ((f.exists() || f.mkdirs()) && f.canWrite()) return f
        }
        val base = ctx.getExternalFilesDir(null) ?: ctx.filesDir
        val f = File(base, "luffy-capture")
        f.mkdirs()
        return f
    }

    fun isSharedRoot(ctx: Context): Boolean {
        return rootDir(ctx).absolutePath == File(Environment.getExternalStorageDirectory(), "luffy-capture").absolutePath
    }

    fun ensureLayout(root: File) {
        val subs = listOf(
            "sessions", "web", "tcp", "exports/pcap", "exports/pcapng", "exports/har", "exports/json",
            "exports/txt", "certificates/public", "settings-backup", "logs"
        )
        for (s in subs) File(root, s).mkdirs()
    }

    fun atomicWrite(f: File, bytes: ByteArray) {
        f.parentFile?.mkdirs()
        val tmp = File(f.parentFile, f.name + ".tmp")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(f)) {
            f.delete()
            if (!tmp.renameTo(f)) throw IOException("Could not write " + f.path)
        }
    }

    fun dirSize(f: File): Long {
        if (!f.exists()) return 0
        if (f.isFile) return f.length()
        var n = 0L
        val kids = f.listFiles() ?: return 0
        for (k in kids) n += dirSize(k)
        return n
    }

    fun deleteRecursive(f: File) {
        if (f.isDirectory) {
            val kids = f.listFiles()
            if (kids != null) for (k in kids) deleteRecursive(k)
        }
        f.delete()
    }
}

/** Exports the public CA certificate where the Android certificate installer can find it. */
object CertExport {
    const val DOWNLOAD_FOLDER = "/storage/emulated/0/Download/Luffy"

    /** Writes luffy-capture-ca.crt (and a .pem copy) to Download/Luffy and to luffy-capture/certificates/public. */
    fun export(ctx: Context): String {
        val pem = CaManager.pem().toByteArray(Charsets.US_ASCII)
        // copy inside the app folder, as required by the storage layout
        try {
            val pub = File(Storage.rootDir(ctx), "certificates/public")
            pub.mkdirs()
            File(pub, "luffy-capture-ca.crt").writeBytes(pem)
        } catch (e: Exception) {
            // not fatal: the Download copy below is what matters for installing
        }
        val names = listOf("luffy-capture-ca.crt", "luffy-capture-ca.pem")
        if (Storage.hasAccess(ctx)) {
            val dir = File(DOWNLOAD_FOLDER)
            if (dir.exists() || dir.mkdirs()) {
                for (n in names) File(dir, n).writeBytes(pem)
                return DOWNLOAD_FOLDER + "/luffy-capture-ca.crt"
            }
        }
        if (Build.VERSION.SDK_INT >= 29) {
            for (n in names) {
                try {
                    ctx.contentResolver.delete(
                        MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                        MediaStore.MediaColumns.DISPLAY_NAME + "=? AND " + MediaStore.MediaColumns.RELATIVE_PATH + "=?",
                        arrayOf(n, "Download/Luffy/")
                    )
                } catch (e: Exception) {
                    // old copy may belong to someone else; a new numbered copy will be created
                }
                val v = ContentValues()
                v.put(MediaStore.MediaColumns.DISPLAY_NAME, n)
                v.put(MediaStore.MediaColumns.MIME_TYPE, "application/x-x509-ca-cert")
                v.put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/Luffy")
                val uri = ctx.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v)
                    ?: throw IOException("Could not create " + n + " in Downloads")
                val os = ctx.contentResolver.openOutputStream(uri) ?: throw IOException("Could not open " + n)
                os.use { it.write(pem) }
            }
            return DOWNLOAD_FOLDER + "/luffy-capture-ca.crt"
        }
        throw IOException("Storage permission is needed to write to Downloads")
    }
}
