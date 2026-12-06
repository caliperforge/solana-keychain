package com.solana.keychain.gcpkms

import com.google.api.core.ApiFuture
import com.google.api.core.ApiFutures
import com.google.api.gax.httpjson.HttpJsonStatusCode
import com.google.api.gax.rpc.ApiCallContext
import com.google.api.gax.rpc.PermissionDeniedException
import com.google.api.gax.rpc.StatusCode
import com.google.api.gax.rpc.UnaryCallable
import com.google.cloud.kms.v1.AsymmetricSignRequest
import com.google.cloud.kms.v1.AsymmetricSignResponse
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm
import com.google.cloud.kms.v1.GetPublicKeyRequest
import com.google.cloud.kms.v1.KeyManagementServiceClient
import com.google.cloud.kms.v1.PublicKey
import com.google.cloud.kms.v1.stub.KeyManagementServiceStub
import com.google.protobuf.ByteString
import com.solana.keychain.Base58
import com.solana.keychain.SignerError
import com.solana.keychain.SignerErrorCode
import com.solana.keychain.reply
import com.sun.net.httpserver.HttpServer
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

private const val KEY_NAME = "projects/p/locations/global/keyRings/hidden-ring/cryptoKeys/k/cryptoKeyVersions/1"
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

internal fun pem(der: ByteArray) = "-----BEGIN PUBLIC KEY-----\n${Base64.getEncoder().encodeToString(der)}\n-----END PUBLIC KEY-----\n"

private fun key(
    der: ByteArray = spkiPrefix + publicKey,
    algorithm: CryptoKeyVersionAlgorithm = CryptoKeyVersionAlgorithm.EC_SIGN_ED25519,
): PublicKey =
    PublicKey
        .newBuilder()
        .setPem(pem(der))
        .setAlgorithm(algorithm)
        .build()

private fun <Q : Any, R : Any> callable(handle: (Q) -> R) =
    object : UnaryCallable<Q, R>() {
        override fun futureCall(
            request: Q,
            context: ApiCallContext?,
        ): ApiFuture<R> = ApiFutures.immediateFuture(handle(request))
    }

private fun kms(
    requests: MutableList<AsymmetricSignRequest> = mutableListOf(),
    publicKey: () -> PublicKey = { key() },
    signature: (ByteArray) -> ByteArray = { ed25519(seed, it) },
    closed: AtomicBoolean = AtomicBoolean(),
): KeyManagementServiceClient =
    KeyManagementServiceClient.create(
        object : KeyManagementServiceStub() {
            override fun asymmetricSignCallable() =
                callable<AsymmetricSignRequest, AsymmetricSignResponse> {
                    requests += it
                    AsymmetricSignResponse.newBuilder().setSignature(ByteString.copyFrom(signature(it.data.toByteArray()))).build()
                }

            override fun getPublicKeyCallable() = callable<GetPublicKeyRequest, PublicKey> { publicKey() }

            override fun close() = closed.set(true)

            override fun shutdown() = Unit

            override fun isShutdown() = false

            override fun isTerminated() = false

            override fun shutdownNow() = Unit

            override fun awaitTermination(
                duration: Long,
                unit: TimeUnit,
            ) = true
        },
    )

private fun denied() =
    PermissionDeniedException(RuntimeException("remote text"), HttpJsonStatusCode.of(StatusCode.Code.PERMISSION_DENIED), false)

private fun signer(client: KeyManagementServiceClient = kms()) = GcpKmsSigner(KEY_NAME, Base58.encode(publicKey), client = client)

private fun assertRefused(
    code: SignerErrorCode,
    detail: String,
    block: () -> Unit,
) = assertFailsWith<SignerError> { block() }.also { assertEquals(code to detail, it.code to it.detail) }

class GcpKmsSignerTest {
    @Test
    fun `bad public key`() {
        listOf("", "0OIl", Base58.encode(publicKey.copyOf(31)), Base58.encode(publicKey + byteArrayOf(1))).forEach {
            assertRefused(SignerErrorCode.INVALID_PUBLIC_KEY, "invalid public key") { GcpKmsSigner(KEY_NAME, it, client = kms()) }
        }
    }

    @Test
    fun `sign request`() {
        val requests = mutableListOf<AsymmetricSignRequest>()
        val signature = signer(kms(requests)).signMessage(message)
        assertContentEquals(ed25519(seed, message), signature)
        val request = requests.single()
        assertEquals(KEY_NAME, request.name)
        assertContentEquals(message, request.data.toByteArray())
        assertFalse(request.hasDigest())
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
        val signer = signer(kms(signature = { ed25519(otherSeed, it) }))
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) { signer.signMessage(message) }
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) { signer.signTransaction(byteArrayOf(0) + message) }
    }

    @Test
    fun `other bytes`() {
        val signer = signer(kms(signature = { ed25519(seed, it + byteArrayOf(1)) }))
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) { signer.signMessage(message) }
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) { signer.signTransaction(byteArrayOf(0) + message) }
    }

    @Test
    fun `bad signature`() {
        assertRefused(SignerErrorCode.SIGNING_FAILED, "no signature in GCP KMS response") {
            signer(kms(signature = { ByteArray(0) })).signMessage(message)
        }
        assertRefused(SignerErrorCode.SIGNING_FAILED, "invalid signature length from gcp kms: expected 64 bytes, got 32") {
            signer(kms(signature = { ed25519(seed, it).copyOf(32) })).signMessage(message)
        }
    }

    @Test
    fun `provider error`() {
        val remote = denied()
        val refused =
            assertRefused(SignerErrorCode.REMOTE_API_ERROR, "GCP KMS Sign operation failed") {
                signer(kms(signature = { throw remote })).signMessage(message)
            }
        assertSame(remote, refused.cause)
    }

    @Test
    fun `is available`() {
        assertTrue(signer().isAvailable())
        val p256 =
            KeyPairGenerator
                .getInstance("EC")
                .generateKeyPair()
                .public.encoded
        listOf(
            kms(publicKey = { key(spkiPrefix + otherKey) }),
            kms(publicKey = { key(p256) }),
            kms(publicKey = { key(algorithm = CryptoKeyVersionAlgorithm.RSA_SIGN_PSS_2048_SHA256) }),
            kms(publicKey = { throw denied() }),
        ).forEach { assertFalse(signer(it).isAvailable()) }
    }

    @Test
    fun `no key name in toString`() {
        val text = signer().toString()
        assertTrue(Base58.encode(publicKey) in text)
        assertFalse(KEY_NAME in text)
    }

    @Test
    fun `close closes client`() {
        val closed = AtomicBoolean()
        signer(kms(closed = closed)).close()
        assertTrue(closed.get())
    }

    @Test
    fun `adc token over http`() {
        val tokenRequests = AtomicInteger()
        val server = HttpServer.create(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
        server.createContext("/token") {
            tokenRequests.incrementAndGet()
            it.reply(400, """{"error":"invalid_grant"}""".toByteArray())
        }
        server.start()
        val home = Files.createTempDirectory("adc")
        Files.createDirectories(home.resolve(".config/gcloud")).resolve("application_default_credentials.json").writeText(
            """{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r",""" +
                """"token_uri":"http://127.0.0.1:${server.address.port}/token"}""",
        )
        val userHome = System.getProperty("user.home")
        System.setProperty("user.home", home.toString())
        try {
            GcpKmsSigner(KEY_NAME, Base58.encode(publicKey)).use { signer ->
                assertRefused(SignerErrorCode.REMOTE_API_ERROR, "GCP KMS Sign operation failed") { signer.signMessage(message) }
            }
        } finally {
            System.setProperty("user.home", userHome)
            server.stop(0)
        }
        assertTrue(tokenRequests.get() > 0)
    }
}
