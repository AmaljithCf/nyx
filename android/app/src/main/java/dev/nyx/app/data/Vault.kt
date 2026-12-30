package dev.nyx.app.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores the 32-byte identity seed and the SQLCipher database passphrase.
 *
 * Both secrets are encrypted with an AES-256-GCM key that never leaves the Android Keystore.
 * Losing the Keystore key (e.g. after "Wipe everything") makes the stored data unrecoverable.
 */
class Vault(context: Context) {
    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun hasIdentity(): Boolean {
        if (!prefs.contains(KEY_SEED) || !prefs.contains(KEY_DB)) return false
        return seed() != null && dbPassphrase() != null
    }

    fun seed(): ByteArray? = prefs.getString(KEY_SEED, null)?.let { unwrap(it) }

    fun dbPassphrase(): ByteArray? = prefs.getString(KEY_DB, null)?.let { unwrap(it) }

    fun displayName(): String = prefs.getString(KEY_NAME, null)?.takeIf { it.isNotBlank() } ?: "anonymous"

    fun createIdentity(name: String): ByteArray {
        val rng = SecureRandom()
        val seed = ByteArray(32).also { rng.nextBytes(it) }
        val pass = ByteArray(32).also { rng.nextBytes(it) }
        val ok = prefs.edit()
            .putString(KEY_SEED, wrap(seed))
            .putString(KEY_DB, wrap(pass))
            .putString(KEY_NAME, sanitizeName(name))
            .commit()
        if (!ok) throw IllegalStateException("Unable to persist identity secrets")
        pass.fill(0)
        return seed
    }

    fun setName(name: String) {
        prefs.edit().putString(KEY_NAME, sanitizeName(name)).apply()
    }

    fun wipeAll() {
        prefs.edit().clear().commit()
        try {
            val ks = keyStore()
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
        } catch (_: Exception) {
        }
    }

    private fun sanitizeName(name: String): String {
        val trimmed = name.trim().take(64)
        return if (trimmed.isEmpty()) "anonymous" else trimmed
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun getOrCreateKey(): SecretKey {
        val ks = keyStore()
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun wrap(plain: ByteArray): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val ct = cipher.doFinal(plain)
        val blob = ByteArray(1 + iv.size + ct.size)
        blob[0] = iv.size.toByte()
        System.arraycopy(iv, 0, blob, 1, iv.size)
        System.arraycopy(ct, 0, blob, 1 + iv.size, ct.size)
        return Base64.encodeToString(blob, Base64.NO_WRAP)
    }

    private fun unwrap(encoded: String): ByteArray? {
        return try {
            val blob = Base64.decode(encoded, Base64.NO_WRAP)
            if (blob.size < 1 + 12 + 16) return null
            val ivLen = blob[0].toInt() and 0xff
            if (ivLen <= 0 || 1 + ivLen + 16 > blob.size) return null
            val iv = blob.copyOfRange(1, 1 + ivLen)
            val ct = blob.copyOfRange(1 + ivLen, blob.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
            cipher.doFinal(ct)
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        private const val PREFS_NAME = "nyx_vault"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "nyx_vault_key"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEY_SEED = "seed"
        private const val KEY_DB = "db_pass"
        private const val KEY_NAME = "name"
    }
}
