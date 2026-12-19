package com.host39.headquarter

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The key that seals the agent's state files (ADR-013, "Identity"). It lives in `noBackupFilesDir`
 * encrypted by an AES-256-GCM key the Android Keystore holds and never exports, so a copy of the
 * app's files cannot be opened on another phone. The core gets the plain key for each call only.
 */
internal object Seal {
    private const val ALIAS = "headquarter-seal"
    private const val FILE = "seal"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val CIPHER = "AES/GCM/NoPadding"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128

    /**
     * The seal key as base64, made on first use. With [fresh] a key that no longer opens (the
     * files came from another phone, or the Keystore lost its key) is replaced: enrollment starts
     * over anyway.
     */
    @Synchronized
    fun key(context: Context, fresh: Boolean): String {
        val file = File(context.noBackupFilesDir, FILE)
        val wrapping = wrapping()
        val key =
            if (!file.exists()) {
                create(wrapping, file)
            } else {
                try {
                    open(wrapping, file.readBytes())
                } catch (error: GeneralSecurityException) {
                    if (!fresh) throw error
                    create(wrapping, file)
                }
            }
        return Base64.encodeToString(key, Base64.NO_WRAP)
    }

    private fun wrapping(): SecretKey {
        val store = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (store.getKey(ALIAS, null) as SecretKey?)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    private fun create(wrapping: SecretKey, file: File): ByteArray {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance(CIPHER)
        cipher.init(Cipher.ENCRYPT_MODE, wrapping)
        val temporary = File(file.parentFile, "$FILE.tmp")
        temporary.writeBytes(cipher.iv + cipher.doFinal(key))
        if (!temporary.renameTo(file)) throw GeneralSecurityException("agent.android.seal.not-saved")
        return key
    }

    private fun open(wrapping: SecretKey, bytes: ByteArray): ByteArray {
        if (bytes.size <= IV_BYTES) throw GeneralSecurityException("agent.android.seal.short")
        val cipher = Cipher.getInstance(CIPHER)
        cipher.init(Cipher.DECRYPT_MODE, wrapping, GCMParameterSpec(TAG_BITS, bytes, 0, IV_BYTES))
        return cipher.doFinal(bytes, IV_BYTES, bytes.size - IV_BYTES)
    }
}
