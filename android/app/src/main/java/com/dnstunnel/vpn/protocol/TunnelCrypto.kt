package com.dnstunnel.vpn.protocol

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom

object TunnelCrypto {
    const val DIR_C2S: Byte = 0x01
    const val DIR_S2C: Byte = 0x02

    data class SessionKeys(val c2sKey: ByteArray, val s2cKey: ByteArray)

    data class EphemeralPair(
        val priv: X25519PrivateKeyParameters,
        val pubBytes: ByteArray
    )

    fun generateEphemeral(): EphemeralPair {
        val priv = X25519PrivateKeyParameters(SecureRandom())
        val pub = priv.generatePublicKey().encoded
        return EphemeralPair(priv, pub)
    }

    fun deriveSessionKeys(
        priv: X25519PrivateKeyParameters,
        peerPub: ByteArray,
        clientPub: ByteArray,
        serverPub: ByteArray
    ): SessionKeys {
        val agreement = X25519Agreement()
        agreement.init(priv)
        val shared = ByteArray(32)
        agreement.calculateAgreement(X25519PublicKeyParameters(peerPub, 0), shared, 0)

        val salt = ByteArray(64)
        System.arraycopy(clientPub, 0, salt, 0, 32)
        System.arraycopy(serverPub, 0, salt, 32, 32)

        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(shared, salt, "dnstunnel-v1-keys".toByteArray(Charsets.US_ASCII)))
        val okm = ByteArray(64)
        hkdf.generateBytes(okm, 0, 64)

        return SessionKeys(
            c2sKey = okm.copyOfRange(0, 32),
            s2cKey = okm.copyOfRange(32, 64)
        )
    }

    fun computeInitTag(psk: ByteArray, clientEphPub: ByteArray, timestampSec: Long): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("INIT".toByteArray(Charsets.US_ASCII))
        md.update(psk)
        md.update(clientEphPub)
        val tsBytes = ByteBuffer.allocate(8).putLong(timestampSec).array()
        md.update(tsBytes)
        return md.digest()
    }

    fun computeRespTag(
        psk: ByteArray,
        serverEphPub: ByteArray,
        clientEphPub: ByteArray,
        sessionId: Int,
        assignedIp: ByteArray
    ): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("RESP".toByteArray(Charsets.US_ASCII))
        md.update(psk)
        md.update(serverEphPub)
        md.update(clientEphPub)
        md.update(ByteBuffer.allocate(4).putInt(sessionId).array())
        md.update(assignedIp)
        return md.digest()
    }

    fun buildNonce(direction: Byte, seq: Int): ByteArray {
        val nonce = ByteArray(12)
        nonce[0] = direction
        ByteBuffer.wrap(nonce, 8, 4).putInt(seq)
        return nonce
    }

    fun aeadEncrypt(key: ByteArray, direction: Byte, seq: Int, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = ChaCha20Poly1305()
        val params = AEADParameters(KeyParameter(key), 128, buildNonce(direction, seq), aad)
        cipher.init(true, params)
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val len = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        cipher.doFinal(out, len)
        return out
    }

    fun aeadDecrypt(key: ByteArray, direction: Byte, seq: Int, aad: ByteArray, ciphertext: ByteArray): ByteArray? {
        return try {
            val cipher = ChaCha20Poly1305()
            val params = AEADParameters(KeyParameter(key), 128, buildNonce(direction, seq), aad)
            cipher.init(false, params)
            val out = ByteArray(cipher.getOutputSize(ciphertext.size))
            val len = cipher.processBytes(ciphertext, 0, ciphertext.size, out, 0)
            cipher.doFinal(out, len)
            out
        } catch (_: Exception) {
            null
        }
    }
}
