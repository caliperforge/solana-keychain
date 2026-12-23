package com.solana.keychain.awskms

import com.solana.keychain.Base58
import com.solana.keychain.HttpsStub
import com.solana.keychain.SignerError
import com.solana.keychain.SignerErrorCode
import com.solana.keychain.StubResponse
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.jupiter.api.parallel.ResourceLock
import org.junit.jupiter.api.parallel.Resources
import software.amazon.awssdk.core.SdkBytes
import software.amazon.awssdk.http.SdkHttpService
import software.amazon.awssdk.services.kms.KmsClient
import software.amazon.awssdk.services.kms.model.DescribeKeyRequest
import software.amazon.awssdk.services.kms.model.DescribeKeyResponse
import software.amazon.awssdk.services.kms.model.GetPublicKeyRequest
import software.amazon.awssdk.services.kms.model.GetPublicKeyResponse
import software.amazon.awssdk.services.kms.model.KeyMetadata
import software.amazon.awssdk.services.kms.model.KeySpec
import software.amazon.awssdk.services.kms.model.KeyUsageType
import software.amazon.awssdk.services.kms.model.MessageType
import software.amazon.awssdk.services.kms.model.SignRequest
import software.amazon.awssdk.services.kms.model.SignResponse
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec
import java.util.Base64
import java.util.ServiceLoader
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail

private const val KEY_ID = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"
private const val VERIFY_FAILED = "signature verification failed: the returned signature does not match the public key"

private val seed = ByteArray(32) { (it + 1).toByte() }
private val publicKey = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
private val address = Base58.encode(publicKey)
private val spkiPrefix = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)
private val message = byteArrayOf(1, 0, 0, 1) + publicKey + ByteArray(32) + byteArrayOf(0)

private fun sign(
    seed: ByteArray,
    bytes: ByteArray,
) = Ed25519Signer().run {
    init(true, Ed25519PrivateKeyParameters(seed, 0))
    update(bytes, 0, bytes.size)
    generateSignature()
}

private fun signResponse(signature: ByteArray?) = SignResponse.builder().signature(signature?.let(SdkBytes::fromByteArray)).build()

private fun assertRefused(
    code: SignerErrorCode,
    detail: String,
    block: () -> Unit,
) = assertFailsWith<SignerError> { block() }.let { assertEquals(code to detail, it.code to it.detail) }

private class FakeKms(
    private val onSign: (SignRequest) -> SignResponse = { fail("unexpected sign") },
    private val onDescribe: () -> DescribeKeyResponse = { fail("unexpected describeKey") },
    private val onPublicKey: () -> GetPublicKeyResponse = { fail("unexpected getPublicKey") },
) : KmsClient {
    var closed = false

    override fun sign(signRequest: SignRequest): SignResponse = onSign(signRequest)

    override fun describeKey(describeKeyRequest: DescribeKeyRequest): DescribeKeyResponse = onDescribe()

    override fun getPublicKey(getPublicKeyRequest: GetPublicKeyRequest): GetPublicKeyResponse = onPublicKey()

    override fun serviceName(): String = "kms"

    override fun close() {
        closed = true
    }
}

private fun signer(client: KmsClient) = AwsKmsSigner(KEY_ID, address, client = client)

class AwsKmsSignerTest {
    @Test
    fun `invalid public key`() {
        listOf("", "not-a-valid-pubkey", Base58.encode(publicKey.copyOf(31)), Base58.encode(publicKey + byteArrayOf(1))).forEach { key ->
            assertRefused(SignerErrorCode.INVALID_PUBLIC_KEY, "invalid public key") { AwsKmsSigner(KEY_ID, key, client = FakeKms()) }
            assertRefused(SignerErrorCode.INVALID_PUBLIC_KEY, "invalid public key") { AwsKmsSigner(KEY_ID, key, region = " ") }
        }
    }

    @Test
    fun `key id forms`() {
        listOf(KEY_ID, "12345678-1234-1234-1234-123456789012", "alias/my-key").forEach { keyId ->
            val signer = AwsKmsSigner(keyId, address, client = FakeKms())
            assertEquals(keyId to address, signer.keyId to signer.address)
        }
    }

    @Test
    fun `regions`() {
        listOf("us-east-1", "", null).forEach { region ->
            val fake = FakeKms()
            AwsKmsSigner(KEY_ID, address, region, client = fake).use { assertEquals(address, it.address) }
            assertFalse(fake.closed)
        }
        assertRefused(SignerErrorCode.CONFIG_ERROR, "failed to load aws configuration") { AwsKmsSigner(KEY_ID, address, " ") }
    }

    @Test
    @ResourceLock(Resources.SYSTEM_PROPERTIES)
    fun `default chain`() {
        assertEquals(
            listOf("software.amazon.awssdk.http.urlconnection.UrlConnectionSdkHttpService"),
            ServiceLoader.load(SdkHttpService::class.java).map { it.javaClass.name },
        )
        withSystemProperties(defaultChain) {
            listOf("us-east-1", "us-west-2", "eu-west-1").forEach { region ->
                AwsKmsSigner(KEY_ID, address, region).use { assertEquals(address, it.address) }
            }
        }
    }

    @Test
    fun `sign request`() {
        var seen: SignRequest? = null
        val signature =
            signer(
                FakeKms(onSign = {
                    seen = it
                    signResponse(sign(seed, it.message().asByteArray()))
                }),
            ).signMessage(message)
        assertContentEquals(sign(seed, message), signature)
        val request = assertNotNull(seen)
        assertEquals(KEY_ID, request.keyId())
        assertContentEquals(message, request.message().asByteArray())
        assertEquals(MessageType.RAW to SigningAlgorithmSpec.ED25519_SHA_512, request.messageType() to request.signingAlgorithm())
    }

    @Test
    fun `wrong signer`() {
        val foreign = sign(ByteArray(32) { (it + 33).toByte() }, message)
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) {
            signer(FakeKms(onSign = { signResponse(foreign) })).signMessage(message)
        }
    }

    @Test
    fun `signature lengths`() {
        listOf(null, ByteArray(0)).forEach { raw ->
            assertRefused(SignerErrorCode.SIGNING_FAILED, "no signature in aws kms response") {
                signer(FakeKms(onSign = { signResponse(raw) })).signMessage(message)
            }
        }
        listOf(32, 63, 65).forEach { size ->
            assertRefused(SignerErrorCode.SIGNING_FAILED, "invalid signature length from aws kms: expected 64 bytes, got $size") {
                signer(FakeKms(onSign = { signResponse(ByteArray(size)) })).signMessage(message)
            }
        }
    }

    @Test
    fun `sign api error`() {
        val responses =
            listOf(
                400 to """{"__type":"InvalidKeyUsageException","message":"Key is not valid for signing"}""",
                403 to """{"__type":"AccessDeniedException","message":"User is not authorized to perform kms:Sign"}""",
                400 to "{\"__type\":\"InvalidKeyUsageException\",\"message\":\"evil\u0000\u001b[2Jsecret-leak\"}",
            ).map { (status, body) -> StubResponse(status, body, mapOf("Content-Type" to KMS_JSON)) }
        HttpsStub(*responses.toTypedArray()).use { stub ->
            stubKms(stub.url).use { kms ->
                repeat(responses.size) {
                    assertRefused(SignerErrorCode.REMOTE_API_ERROR, "aws kms sign operation failed") { signer(kms).signMessage(message) }
                }
            }
        }
    }

    @Test
    fun `is available`() {
        fun metadata(
            spec: KeySpec = KeySpec.ECC_NIST_EDWARDS25519,
            usage: KeyUsageType = KeyUsageType.SIGN_VERIFY,
            enabled: Boolean? = true,
        ) = {
            DescribeKeyResponse
                .builder()
                .keyMetadata(
                    KeyMetadata
                        .builder()
                        .keySpec(spec)
                        .keyUsage(usage)
                        .enabled(enabled)
                        .build(),
                ).build()
        }

        fun key(bytes: ByteArray) = { GetPublicKeyResponse.builder().publicKey(SdkBytes.fromByteArray(spkiPrefix + bytes)).build() }
        val boom = SignerError(SignerErrorCode.REMOTE_API_ERROR, "boom")
        listOf(
            FakeKms(onDescribe = metadata(), onPublicKey = key(publicKey)) to true,
            FakeKms(onDescribe = metadata(), onPublicKey = key(ByteArray(32) { 1 })) to false,
            FakeKms(onDescribe = metadata(), onPublicKey = { throw boom }) to false,
            FakeKms(onDescribe = metadata(spec = KeySpec.RSA_2048)) to false,
            FakeKms(onDescribe = metadata(usage = KeyUsageType.ENCRYPT_DECRYPT)) to false,
            FakeKms(onDescribe = metadata(enabled = false)) to false,
            FakeKms(onDescribe = metadata(enabled = null)) to false,
            FakeKms(onDescribe = { DescribeKeyResponse.builder().build() }) to false,
            FakeKms(onDescribe = { throw boom }) to false,
        ).forEachIndexed { row, (fake, available) -> assertEquals(available, signer(fake).isAvailable(), "row $row") }
    }

    @Test
    fun `sign transaction`() {
        val signed =
            signer(FakeKms(onSign = { signResponse(sign(seed, it.message().asByteArray())) }))
                .signTransaction(byteArrayOf(1) + ByteArray(64) + message)
        val signature = sign(seed, message)
        assertContentEquals(signature, signed.signature)
        assertTrue(signed.isComplete)
        assertContentEquals(byteArrayOf(1) + signature + message, Base64.getDecoder().decode(signed.encodedTransaction))
    }

    @Test
    fun `to string`() {
        assertEquals("AwsKmsSigner(address=$address)", signer(FakeKms()).toString())
    }
}
