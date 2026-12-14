package com.luffy.capture.store

import com.luffy.capture.Capture
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Writes raw IP packets (link type 101) to a PCAPNG file on a background thread.
 * The queue is bounded: if the disk cannot keep up, packets are counted as dropped instead of
 * blocking the network loop. Every block is self-contained, so a file cut short by a crash stays readable.
 */
class PcapNgWriter(file: File) {
    private class Item(val ts: Long, val data: ByteArray)

    private val q = LinkedBlockingQueue<Item>(4096)
    private val out = BufferedOutputStream(FileOutputStream(file), 65536)

    @Volatile
    private var running = true
    private val thread: Thread

    init {
        val shb = ByteBuffer.allocate(28).order(ByteOrder.LITTLE_ENDIAN)
        shb.putInt(0x0A0D0D0A)
        shb.putInt(28)
        shb.putInt(0x1A2B3C4D)
        shb.putShort(1)
        shb.putShort(0)
        shb.putLong(-1L)
        shb.putInt(28)
        out.write(shb.array())
        val idb = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN)
        idb.putInt(1)
        idb.putInt(20)
        idb.putShort(101)
        idb.putShort(0)
        idb.putInt(65535)
        idb.putInt(20)
        out.write(idb.array())
        out.flush()
        thread = Thread({ loop() }, "pcapng-writer")
        thread.isDaemon = true
        thread.start()
    }

    fun offer(ts: Long, raw: ByteArray, len: Int) {
        if (!running) return
        if (!q.offer(Item(ts, raw.copyOf(len)))) Capture.stats.captureDropped.incrementAndGet()
    }

    private fun loop() {
        try {
            while (running || q.isNotEmpty()) {
                val it = q.poll(500, TimeUnit.MILLISECONDS)
                if (it != null) writeBlock(it) else out.flush()
            }
        } catch (e: Exception) {
            // disk full or file removed: stop writing, the rest of the app keeps working
        } finally {
            try { out.flush(); out.close() } catch (e: Exception) { /* ignore */ }
        }
    }

    private fun writeBlock(it: Item) {
        val len = it.data.size
        val padded = (len + 3) and 3.inv()
        val total = 32 + padded
        val bb = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN)
        val us = it.ts * 1000L
        bb.putInt(6)
        bb.putInt(total)
        bb.putInt(0)
        bb.putInt((us ushr 32).toInt())
        bb.putInt(us.toInt())
        bb.putInt(len)
        bb.putInt(len)
        bb.put(it.data)
        bb.position(28 + padded)
        bb.putInt(total)
        out.write(bb.array())
    }

    fun close() {
        running = false
        try { thread.join(5000) } catch (e: InterruptedException) { /* ignore */ }
    }
}
