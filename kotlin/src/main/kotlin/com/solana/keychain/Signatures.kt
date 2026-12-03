package com.solana.keychain

import org.bouncycastle.math.ec.rfc8032.Ed25519
import java.util.Base64

private val ED25519_SPKI_PREFIX = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)

fun signatureFromBytes(
    raw: ByteArray,
    provider: String,
): ByteArray {
    if (raw.size != Ed25519.SIGNATURE_SIZE) {
        throw SignerError(
            SignerErrorCode.SIGNING_FAILED,
            "invalid signature length from $provider: expected ${Ed25519.SIGNATURE_SIZE} bytes, got ${raw.size}",
        )
    }
    return raw
}

fun verifyEd25519(
    pubkey: ByteArray,
    message: ByteArray,
    signature: ByteArray,
): Boolean =
    pubkey.size == Ed25519.PUBLIC_KEY_SIZE &&
        signature.size == Ed25519.SIGNATURE_SIZE &&
        Ed25519.verify(signature, 0, pubkey, 0, message, 0, message.size)

fun verifySignature(
    pubkey: ByteArray,
    message: ByteArray,
    signature: ByteArray,
) {
    if (!verifyEd25519(pubkey, message, signature)) {
        throw SignerError(
            SignerErrorCode.SIGNING_FAILED,
            "signature verification failed: the returned signature does not match the public key",
        )
    }
}

fun extractAndVerifyReturnedSignature(
    returnedTransaction: ByteArray,
    pubkey: ByteArray,
    originalMessage: ByteArray,
    provider: String,
): ByteArray {
    val parsed =
        try {
            parseWireTransaction(returnedTransaction, pubkey)
        } catch (e: SignerError) {
            if (e.code != SignerErrorCode.SERIALIZATION_ERROR) throw e
            throw SignerError(
                SignerErrorCode.SERIALIZATION_ERROR,
                "failed to deserialize signed transaction returned by $provider",
            ).apply { initCause(e) }
        }
    val signature = parsed.signatures.getOrNull(parsed.position)
    if (signature == null || signature.all { it == 0.toByte() }) {
        throw SignerError(SignerErrorCode.SIGNING_FAILED, "signed transaction returned by $provider is missing the signer's signature")
    }
    verifySignature(pubkey, originalMessage, signature)
    return signature
}

fun publicKeyFromSpkiDer(der: ByteArray): ByteArray? =
    der
        .takeIf {
            it.size == ED25519_SPKI_PREFIX.size + Ed25519.PUBLIC_KEY_SIZE &&
                it.copyOf(ED25519_SPKI_PREFIX.size).contentEquals(ED25519_SPKI_PREFIX)
        }?.copyOfRange(ED25519_SPKI_PREFIX.size, der.size)

fun publicKeyFromSpkiPem(pem: String): ByteArray? {
    val body =
        pem
            .lines()
            .filterNot { it.startsWith("-----") }
            .joinToString("")
            .filterNot { it.isWhitespace() }
    val der =
        try {
            Base64.getDecoder().decode(body)
        } catch (e: IllegalArgumentException) {
            return null
        }
    return publicKeyFromSpkiDer(der)
}

fun publicKeyFromRawEd25519(raw: ByteArray): ByteArray? = raw.takeIf { it.size == Ed25519.PUBLIC_KEY_SIZE }
