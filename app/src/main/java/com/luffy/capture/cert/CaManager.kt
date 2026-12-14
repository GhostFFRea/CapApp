package com.luffy.capture.cert

import android.content.Context
import android.util.Base64
import android.util.Log
import com.luffy.capture.U
import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Collections
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

/**
 * The app's own Certificate Authority. The private key is generated on this device, encrypted with an
 * Android Keystore key and never leaves the app. Only the PUBLIC certificate is exported.
 */
object CaManager {
    private const val TAG = "CaManager"
    private const val KS_PASS = "luffy-mem"

    private var dir: File? = null
    private var cert: X509Certificate? = null
    private var key: PrivateKey? = null
    private var leafKeys: KeyPair? = null

    private val ctxCache = object : LinkedHashMap<String, SSLContext>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, SSLContext>?): Boolean = size > 150
    }

    fun init(context: Context) {
        dir = File(context.filesDir, "ca").also { it.mkdirs() }
    }

    private fun d(): File = dir ?: throw IllegalStateException("CaManager not initialised")

    fun exists(): Boolean = File(d(), "ca.der").exists() && File(d(), "ca.key").exists()

    @Synchronized
    fun ensure(): X509Certificate {
        val c = cert
        if (c != null && key != null) return c
        if (exists()) {
            try {
                val der = File(d(), "ca.der").readBytes()
                val pk = SecretBox.decrypt(File(d(), "ca.key").readBytes())
                cert = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
                key = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(pk))
                return cert!!
            } catch (e: Exception) {
                Log.e(TAG, "Stored CA could not be loaded, creating a new one", e)
            }
        }
        generate()
        return cert!!
    }

    private fun randomHex(n: Int): String {
        val b = ByteArray(n)
        SecureRandom().nextBytes(b)
        return U.hex(b, 0, n).uppercase()
    }

    private fun sha1(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-1").digest(b)

    private fun generate() {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048)
        val kp = kpg.generateKeyPair()
        val now = System.currentTimeMillis()
        val spki = kp.public.encoded
        val keyId = sha1(spki)
        val subject = Der.name("Luffy Capture CA " + randomHex(3), "Luffy Capture")
        val exts = listOf(
            Der.extension("2.5.29.19", true, Der.seq(Der.bool(true))),
            Der.extension("2.5.29.15", true, Der.bitString(byteArrayOf(0x06), 1)),
            Der.extension("2.5.29.14", false, Der.octet(keyId))
        )
        val c = build(randomSerial(), subject, subject, now - 86400000L, now + 3650L * 86400000L, spki, exts, kp.private)
        val pk = kp.private.encoded
        File(d(), "ca.der").writeBytes(c.encoded)
        File(d(), "ca.key").writeBytes(SecretBox.encrypt(pk))
        cert = c
        key = kp.private
        ctxCache.clear()
    }

    private fun randomSerial(): BigInteger = BigInteger(63, SecureRandom()).add(BigInteger.ONE)

    private fun build(
        serial: BigInteger, issuer: ByteArray, subject: ByteArray, notBefore: Long, notAfter: Long,
        spki: ByteArray, extensions: List<ByteArray>, signer: PrivateKey
    ): X509Certificate {
        val sigAlg = Der.seq(Der.oid("1.2.840.113549.1.1.11"), Der.nul())
        val tbs = Der.seq(
            Der.tlv(0xA0, Der.integer(BigInteger.valueOf(2))),
            Der.integer(serial),
            sigAlg,
            issuer,
            Der.seq(Der.time(notBefore), Der.time(notAfter)),
            subject,
            spki,
            Der.tlv(0xA3, Der.seq(*extensions.toTypedArray()))
        )
        val sig = Signature.getInstance("SHA256withRSA")
        sig.initSign(signer)
        sig.update(tbs)
        val signature = sig.sign()
        val der = Der.seq(tbs, sigAlg, Der.bitString(signature, 0))
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    @Synchronized
    private fun leafKeyPair(): KeyPair {
        val k = leafKeys
        if (k != null) return k
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048)
        val kp = kpg.generateKeyPair()
        leafKeys = kp
        return kp
    }

    /** Pre-generates the shared leaf key in the background so the first HTTPS connection is not slow. */
    fun warmUp() {
        try {
            ensure()
            leafKeyPair()
        } catch (e: Exception) {
            Log.e(TAG, "warm up failed", e)
        }
    }

    /** SSLContext presenting a certificate for [host], signed by our CA. Cached per host. */
    @Synchronized
    fun contextFor(host: String): SSLContext {
        val cached = ctxCache[host]
        if (cached != null) return cached
        val ca = ensure()
        val caKey = key ?: throw IllegalStateException("CA key missing")
        val lk = leafKeyPair()
        val now = System.currentTimeMillis()
        val spki = lk.public.encoded
        val keyId = sha1(ca.publicKey.encoded)
        val ip = U.parseIp4(host)
        val san = if (ip != null) {
            Der.tlv(0x87, byteArrayOf((ip ushr 24).toByte(), (ip ushr 16).toByte(), (ip ushr 8).toByte(), ip.toByte()))
        } else {
            Der.tlv(0x82, host.toByteArray(Charsets.US_ASCII))
        }
        val exts = listOf(
            Der.extension("2.5.29.19", true, Der.seq()),
            Der.extension("2.5.29.15", true, Der.bitString(byteArrayOf(0xA0.toByte()), 5)),
            Der.extension("2.5.29.37", false, Der.seq(Der.oid("1.3.6.1.5.5.7.3.1"))),
            Der.extension("2.5.29.17", false, Der.seq(san)),
            Der.extension("2.5.29.35", false, Der.seq(Der.tlv(0x80, keyId)))
        )
        val cn = if (host.length > 60) host.substring(0, 60) else host
        val leaf = build(
            randomSerial(), ca.subjectX500Principal.encoded, Der.name(cn, null),
            now - 86400000L, now + 365L * 86400000L, spki, exts, caKey
        )
        val ks = KeyStore.getInstance(KeyStore.getDefaultType())
        ks.load(null, null)
        ks.setKeyEntry("k", lk.private, KS_PASS.toCharArray(), arrayOf(leaf, ca))
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, KS_PASS.toCharArray())
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(kmf.keyManagers, null, null)
        ctxCache[host] = ctx
        return ctx
    }

    fun pem(): String {
        val der = ensure().encoded
        val b64 = Base64.encodeToString(der, Base64.NO_WRAP)
        val sb = StringBuilder("-----BEGIN CERTIFICATE-----\n")
        var i = 0
        while (i < b64.length) {
            sb.append(b64, i, minOf(b64.length, i + 64)).append('\n')
            i += 64
        }
        sb.append("-----END CERTIFICATE-----\n")
        return sb.toString()
    }

    fun fingerprint(): String {
        val h = MessageDigest.getInstance("SHA-256").digest(ensure().encoded)
        val sb = StringBuilder()
        for (i in h.indices) {
            if (i > 0) sb.append(':')
            sb.append(String.format("%02X", h[i].toInt() and 0xFF))
        }
        return sb.toString()
    }

    fun subject(): String = ensure().subjectX500Principal.name
    fun expires(): String = U.fmtDateTime(ensure().notAfter.time)

    /** Is OUR CA present in the Android user certificate store? (This does NOT mean apps trust it.) */
    fun isInstalledAsUserCert(): Boolean {
        if (!exists()) return false
        return try {
            val enc = ensure().encoded
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null, null)
            var found = false
            for (a in Collections.list(ks.aliases())) {
                if (a.startsWith("user:")) {
                    val c = ks.getCertificate(a)
                    if (c != null && c.encoded.contentEquals(enc)) { found = true; break }
                }
            }
            found
        } catch (e: Exception) {
            Log.w(TAG, "Could not read the user certificate store", e)
            false
        }
    }

    fun writePublicTo(folder: File): File {
        folder.mkdirs()
        val f = File(folder, "luffy-capture-ca.crt")
        f.writeText(pem())
        return f
    }

    /** Deletes the CA. Previously installed copies on the phone stop working for new captures. */
    @Synchronized
    fun reset() {
        File(d(), "ca.der").delete()
        File(d(), "ca.key").delete()
        cert = null
        key = null
        leafKeys = null
        ctxCache.clear()
    }
}
