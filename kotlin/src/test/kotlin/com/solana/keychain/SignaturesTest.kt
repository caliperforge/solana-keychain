package com.solana.keychain

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull

private const val VERIFY_FAILED = "signature verification failed: the returned signature does not match the public key"
private const val MISSING = "signed transaction returned by test is missing the signer's signature"

private val seed = ByteArray(32) { (it + 1).toByte() }
private val otherSeed = ByteArray(32) { (it + 33).toByte() }
private val publicKey = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
private val otherKey = Ed25519PrivateKeyParameters(otherSeed, 0).generatePublicKey().encoded
private val message = byteArrayOf(2, 0, 0, 3) + otherKey + publicKey + ByteArray(32) + ByteArray(32) + byteArrayOf(0)
private val spki = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00) + publicKey

private fun sign(
    seed: ByteArray,
    bytes: ByteArray,
) = Ed25519Signer().run {
    init(true, Ed25519PrivateKeyParameters(seed, 0))
    update(bytes, 0, bytes.size)
    generateSignature()
}

private fun returned(signature: ByteArray) = byteArrayOf(2) + ByteArray(64) + signature + message

private fun assertRefused(
    code: SignerErrorCode,
    detail: String,
    block: () -> Unit,
) = assertFailsWith<SignerError> { block() }.let { assertEquals(code to detail, it.code to it.detail) }

class SignaturesTest {
    @Test
    fun `wrong length`() {
        listOf(0, 63, 65).forEach { size ->
            assertRefused(SignerErrorCode.SIGNING_FAILED, "invalid signature length from test: expected 64 bytes, got $size") {
                signatureFromBytes(ByteArray(size), "test")
            }
        }
        assertContentEquals(ByteArray(64) { 1 }, signatureFromBytes(ByteArray(64) { 1 }, "test"))
    }

    @Test
    fun `other key`() {
        val foreign = sign(otherSeed, message)
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) {
            extractAndVerifyReturnedSignature(returned(foreign), publicKey, message, "test")
        }
        assertRefused(
            SignerErrorCode.SIGNING_FAILED,
            VERIFY_FAILED,
        ) { signWireTransaction(byteArrayOf(0) + message, publicKey) { foreign } }
    }

    @Test
    fun `other bytes`() {
        val tampered = message.copyOf().also { it[it.size - 1] = 1 }
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) {
            extractAndVerifyReturnedSignature(returned(sign(seed, message)), publicKey, tampered, "test")
        }
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) {
            signWireTransaction(byteArrayOf(0) + message, publicKey) { sign(seed, tampered) }
        }
    }

    @Test
    fun `unsigned slot`() {
        assertRefused(SignerErrorCode.SIGNING_FAILED, MISSING) {
            extractAndVerifyReturnedSignature(returned(ByteArray(64)), publicKey, message, "test")
        }
        assertRefused(SignerErrorCode.SIGNING_FAILED, MISSING) {
            extractAndVerifyReturnedSignature(byteArrayOf(0) + message, publicKey, message, "test")
        }
    }

    @Test
    fun `malformed`() {
        assertEquals(
            SignerErrorCode.SERIALIZATION_ERROR,
            assertFailsWith<SignerError> {
                extractAndVerifyReturnedSignature(byteArrayOf(0xFF.toByte(), 0x01, 0x02), publicKey, message, "test")
            }.code,
        )
    }

    @Test
    fun `good signature`() {
        val signature = sign(seed, message)
        assertContentEquals(signature, extractAndVerifyReturnedSignature(returned(signature), publicKey, message, "test"))
        val signed = signWireTransaction(byteArrayOf(0) + message, publicKey) { sign(seed, it) }
        assertContentEquals(returned(signature), Base64.getDecoder().decode(signed.encodedTransaction))
        assertContentEquals(signature, signed.signature)
        assertFalse(signed.isComplete)
    }

    @Test
    fun `spki der`() {
        assertContentEquals(publicKey, publicKeyFromSpkiDer(spki))
        assertNull(publicKeyFromSpkiDer(spki.copyOf().also { it[8] = 0x71 }))
        assertNull(publicKeyFromSpkiDer(spki.copyOf(40)))
    }

    @Test
    fun `spki pem`() {
        val pem = "-----BEGIN PUBLIC KEY-----\n${Base64.getEncoder().encodeToString(spki)}\n-----END PUBLIC KEY-----\n"
        assertContentEquals(publicKey, publicKeyFromSpkiPem(pem))
        assertNull(publicKeyFromSpkiPem("not a pem"))
    }

    @Test
    fun `raw key`() {
        assertContentEquals(publicKey, publicKeyFromRawEd25519(publicKey))
        assertNull(publicKeyFromRawEd25519(publicKey.copyOf(31)))
    }
}
