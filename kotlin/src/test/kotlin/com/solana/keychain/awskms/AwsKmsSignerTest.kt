package com.solana.keychain.awskms

import com.solana.keychain.Base58
import com.solana.keychain.SignerError
import com.solana.keychain.SignerErrorCode
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import software.amazon.awssdk.core.SdkBytes
import software.amazon.awssdk.core.exception.SdkClientException
import software.amazon.awssdk.regions.Region
import software.amazon.awssdk.services.kms.KmsClient
import software.amazon.awssdk.services.kms.model.DescribeKeyRequest
import software.amazon.awssdk.services.kms.model.DescribeKeyResponse
import software.amazon.awssdk.services.kms.model.GetPublicKeyRequest
import software.amazon.awssdk.services.kms.model.GetPublicKeyResponse
import software.amazon.awssdk.services.kms.model.KeyMetadata
import software.amazon.awssdk.services.kms.model.KmsException
import software.amazon.awssdk.services.kms.model.SignRequest
import software.amazon.awssdk.services.kms.model.SignResponse
import software.amazon.awssdk.services.sso.SsoClient
import software.amazon.awssdk.services.sts.StsClient
import java.security.KeyPairGenerator
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

private const val KEY_ID = "arn:aws:kms:us-east-1:111122223333:key/hidden-key-id"
private const val VERIFY_FAILED = "signature verification failed: the returned signature does not match the public key"

private val seed = ByteArray(32) { (it + 1).toByte() }
private val otherSeed = ByteArray(32) { (it + 33).toByte() }
private val publicKey = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
private val otherKey = Ed25519PrivateKeyParameters(otherSeed, 0).generatePublicKey().encoded
private val message = byteArrayOf(2, 0, 0, 3) + otherKey + publicKey + ByteArray(32) + ByteArray(32) + byteArrayOf(0)
private val spkiPrefix = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)

private fun ed25519(
    seed: ByteArray,
    bytes: ByteArray,
) = Ed25519Signer().run {
    init(true, Ed25519PrivateKeyParameters(seed, 0))
    update(bytes, 0, bytes.size)
    generateSignature()
}

private fun metadata(
    spec: String = "ECC_NIST_EDWARDS25519",
    usage: String = "SIGN_VERIFY",
    enabled: Boolean = true,
): KeyMetadata =
    KeyMetadata
        .builder()
        .keySpec(spec)
        .keyUsage(usage)
        .enabled(enabled)
        .build()

private fun kms(
    requests: MutableList<SignRequest> = mutableListOf(),
    describe: () -> KeyMetadata? = { metadata() },
    spki: ByteArray = spkiPrefix + publicKey,
    signature: (ByteArray) -> SdkBytes = { SdkBytes.fromByteArray(ed25519(seed, it)) },
    closed: AtomicBoolean = AtomicBoolean(),
): KmsClient =
    object : KmsClient {
        override fun serviceName() = "kms"

        override fun close() = closed.set(true)

        override fun sign(request: SignRequest): SignResponse {
            requests += request
            return SignResponse.builder().signature(signature(request.message().asByteArray())).build()
        }

        override fun describeKey(request: DescribeKeyRequest): DescribeKeyResponse =
            DescribeKeyResponse.builder().keyMetadata(describe()).build()

        override fun getPublicKey(request: GetPublicKeyRequest): GetPublicKeyResponse =
            GetPublicKeyResponse.builder().publicKey(SdkBytes.fromByteArray(spki)).build()
    }

private fun denied(): KmsException =
    KmsException
        .builder()
        .message("AccessDeniedException: remote text")
        .statusCode(400)
        .build() as KmsException

private fun signer(client: KmsClient = kms()) = AwsKmsSigner(KEY_ID, Base58.encode(publicKey), client = client)

private fun assertRefused(
    code: SignerErrorCode,
    detail: String,
    block: () -> Unit,
) = assertFailsWith<SignerError> { block() }.also { assertEquals(code to detail, it.code to it.detail) }

class AwsKmsSignerTest {
    @Test
    fun `key parsed`() {
        val signer = signer()
        assertEquals(Base58.encode(publicKey), signer.address)
        assertTrue(signer.isAvailable())
    }

    @Test
    fun `non-ed25519 key refused`() {
        val p256 =
            KeyPairGenerator
                .getInstance("EC")
                .generateKeyPair()
                .public.encoded
        listOf(
            kms(spki = p256),
            kms(spki = spkiPrefix + otherKey),
            kms(describe = { metadata(spec = "ECC_NIST_P256") }),
            kms(describe = { metadata(usage = "ENCRYPT_DECRYPT") }),
            kms(describe = { metadata(enabled = false) }),
            kms(describe = { null }),
            kms(describe = { throw denied() }),
        ).forEach { assertFalse(signer(it).isAvailable()) }
    }

    @Test
    fun `bad public key`() {
        listOf("", "0OIl", Base58.encode(publicKey.copyOf(31)), Base58.encode(publicKey + byteArrayOf(1))).forEach {
            assertRefused(SignerErrorCode.INVALID_PUBLIC_KEY, "invalid public key") { AwsKmsSigner(KEY_ID, it) }
        }
    }

    @Test
    fun `sign request`() {
        val requests = mutableListOf<SignRequest>()
        val signature = signer(kms(requests)).signMessage(message)
        assertContentEquals(ed25519(seed, message), signature)
        val request = requests.single()
        assertEquals(KEY_ID, request.keyId())
        assertContentEquals(message, request.message().asByteArray())
        assertEquals("RAW", request.messageTypeAsString())
        assertEquals("ED25519_SHA_512", request.signingAlgorithmAsString())
    }

    @Test
    fun `signature at slot`() {
        val signed = signer().signTransaction(byteArrayOf(0) + message)
        val signature = ed25519(seed, message)
        assertContentEquals(byteArrayOf(2) + ByteArray(64) + signature + message, Base64.getDecoder().decode(signed.encodedTransaction))
        assertContentEquals(signature, signed.signature)
        assertFalse(signed.isComplete)
    }

    @Test
    fun `other key`() {
        val signer = signer(kms(signature = { SdkBytes.fromByteArray(ed25519(otherSeed, it)) }))
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) { signer.signMessage(message) }
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) { signer.signTransaction(byteArrayOf(0) + message) }
    }

    @Test
    fun `other bytes`() {
        val signer = signer(kms(signature = { SdkBytes.fromByteArray(ed25519(seed, it + byteArrayOf(1))) }))
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) { signer.signMessage(message) }
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) { signer.signTransaction(byteArrayOf(0) + message) }
    }

    @Test
    fun `provider error`() {
        val remote = denied()
        val refused =
            assertRefused(SignerErrorCode.REMOTE_API_ERROR, "aws kms sign operation failed") {
                signer(kms(signature = { throw remote })).signMessage(message)
            }
        assertSame(remote, refused.cause)

        val inner = SignerError(SignerErrorCode.CONFIG_ERROR, "https required")
        val wrapped = kms(signature = { throw SdkClientException.create("transport failed", inner) })
        assertSame(inner, assertFailsWith<SignerError> { signer(wrapped).signMessage(message) })

        assertRefused(SignerErrorCode.SIGNING_FAILED, "no signature in aws kms response") {
            signer(kms(signature = { SdkBytes.fromByteArray(ByteArray(0)) })).signMessage(message)
        }
    }

    @Test
    fun `no key id in toString`() {
        val text = signer().toString()
        assertTrue(Base58.encode(publicKey) in text)
        assertFalse(KEY_ID in text)
    }

    @Test
    fun `close closes client`() {
        val closed = AtomicBoolean()
        signer(kms(closed = closed)).close()
        assertTrue(closed.get())
    }

    @Test
    fun `sts and sso clients build`() {
        StsClient
            .builder()
            .region(Region.US_EAST_1)
            .build()
            .use { assertEquals("sts", it.serviceName()) }
        SsoClient
            .builder()
            .region(Region.US_EAST_1)
            .build()
            .use { assertEquals("awsssoportal", it.serviceName()) }
    }
}
