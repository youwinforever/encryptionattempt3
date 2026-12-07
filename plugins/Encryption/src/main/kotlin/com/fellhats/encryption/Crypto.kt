package com.fellhats.encryption

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Wire-compatible with hmerritt/discord-encryption (BetterDiscord) v3.x:
 *   "#!enc/" + base64( salt[16] | iv[12] | AES-256-GCM ciphertext+tag )
 *   key = PBKDF2-HMAC-SHA256(utf8(password), salt, 100000 iterations, 32 bytes)
 * Pure JVM on purpose (no android.* imports) so it can be tested off-device.
 */
object Crypto {
    const val PREFIX = "#!enc/"
    private const val ITERATIONS = 100_000
    private val random = SecureRandom()

    fun isEncrypted(text: String?) = text != null && text.startsWith(PREFIX)

    fun encrypt(plain: String, password: String): String {
        val salt = ByteArray(16).also(random::nextBytes)
        val iv = ByteArray(12).also(random::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(deriveKey(password, salt), "AES"), GCMParameterSpec(128, iv))
        val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        return PREFIX + Base64.encode(salt + iv + ct)
    }

    /** Returns the plaintext, or throws if the password is wrong / data is corrupt. */
    fun decrypt(message: String, password: String): String {
        val data = Base64.decode(message.removePrefix(PREFIX).trim())
        require(data.size >= 28 + 16) { "Data too short" }
        val salt = data.copyOfRange(0, 16)
        val iv = data.copyOfRange(16, 28)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(deriveKey(password, salt), "AES"), GCMParameterSpec(128, iv))
        return String(cipher.doFinal(data, 28, data.size - 28), Charsets.UTF_8)
    }

    /** PBKDF2-HMAC-SHA256 with a 32-byte output (exactly one block). Done by hand so the
     *  password is always UTF-8 encoded, matching WebCrypto, on every Android version. */
    private fun deriveKey(password: String, salt: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        // SecretKeySpec refuses empty keys; HMAC zero-pads keys to the block size, so a single
        // 0x00 byte is equivalent to an empty password.
        val pw = password.toByteArray(Charsets.UTF_8).let { if (it.isEmpty()) byteArrayOf(0) else it }
        mac.init(SecretKeySpec(pw, "HmacSHA256"))
        mac.update(salt)
        mac.update(byteArrayOf(0, 0, 0, 1))
        var u = mac.doFinal()
        val t = u.copyOf()
        for (i in 1 until ITERATIONS) {
            u = mac.doFinal(u)
            for (j in t.indices) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
        }
        return t
    }
}

/** Standard base64 with padding (same as the browser's btoa/atob). */
object Base64 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private val LOOKUP = IntArray(128) { -1 }.also { t -> ALPHABET.forEachIndexed { i, c -> t[c.code] = i } }

    fun encode(b: ByteArray): String {
        val sb = StringBuilder((b.size + 2) / 3 * 4)
        var i = 0
        while (i < b.size) {
            val n = (b[i].toInt() and 0xff shl 16) or
                ((if (i + 1 < b.size) b[i + 1].toInt() and 0xff else 0) shl 8) or
                (if (i + 2 < b.size) b[i + 2].toInt() and 0xff else 0)
            sb.append(ALPHABET[n shr 18 and 63]).append(ALPHABET[n shr 12 and 63])
            sb.append(if (i + 1 < b.size) ALPHABET[n shr 6 and 63] else '=')
            sb.append(if (i + 2 < b.size) ALPHABET[n and 63] else '=')
            i += 3
        }
        return sb.toString()
    }

    fun decode(s: String): ByteArray {
        val out = java.io.ByteArrayOutputStream(s.length * 3 / 4)
        var buf = 0
        var bits = 0
        for (c in s) {
            if (c == '=') break
            val v = if (c.code < 128) LOOKUP[c.code] else -1
            if (v < 0) {
                if (c.isWhitespace()) continue
                throw IllegalArgumentException("Invalid base64")
            }
            buf = (buf shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write(buf shr bits and 0xff)
            }
        }
        return out.toByteArray()
    }
}
