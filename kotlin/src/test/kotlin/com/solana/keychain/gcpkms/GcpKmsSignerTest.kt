package com.solana.keychain.gcpkms

import com.google.auth.oauth2.AccessToken
import com.google.auth.oauth2.GoogleCredentials
import com.solana.keychain.Base58
import com.solana.keychain.HttpsStub
import com.solana.keychain.SignerError
import com.solana.keychain.SignerErrorCode
import com.solana.keychain.StubResponse
import com.solana.keychain.localhostHttp
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.io.IOException
import java.net.URI
import java.util.Base64
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail

private const val KEY_NAME = "projects/test-project/locations/us-east1/keyRings/test-ring/cryptoKeys/test-key/cryptoKeyVersions/1"
private const val TOKEN = "secret-token"
private const val VERIFY_FAILED = "signature verification failed: the returned signature does not match the public key"

private val seed = ByteArray(32) { (it + 1).toByte() }
private val publicKey = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
private val address = Base58.encode(publicKey)
private val spkiPrefix = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)
private val message = byteArrayOf(1, 0, 0, 1) + publicKey + ByteArray(32) + byteArrayOf(0)
private val token = GoogleCredentials.create(AccessToken(TOKEN, null))

private fun sign(
    seed: ByteArray,
    bytes: ByteArray,
) = Ed25519Signer().run {
    init(true, Ed25519PrivateKeyParameters(seed, 0))
    update(bytes, 0, bytes.size)
    generateSignature()
}

private fun assertRefused(
    code: SignerErrorCode,
    detail: String,
    block: () -> Unit,
) = assertFailsWith<SignerError> { block() }.also { assertEquals(code to detail, it.code to it.detail) }

private fun signed(signature: String) = StubResponse(200, """{"signature":"$signature"}""")

private fun signed(signature: ByteArray) = signed(Base64.getEncoder().encodeToString(signature))

private fun pem(key: ByteArray) =
    "-----BEGIN PUBLIC KEY-----\\n${Base64.getEncoder().encodeToString(spkiPrefix + key)}\\n-----END PUBLIC KEY-----\\n"

private fun signer(
    baseUrl: String = "https://localhost:1",
    credentials: GoogleCredentials? = token,
    keyName: String = KEY_NAME,
    publicKey: String = address,
    load: () -> GoogleCredentials = { fail("unexpected credential load") },
) = GcpKmsSigner(keyName, publicKey, credentials, localhostHttp(), baseUrl, load)

private fun assertEachRefused(
    responses: List<StubResponse>,
    code: SignerErrorCode,
    detail: (Int) -> String,
) = HttpsStub(*responses.toTypedArray()).use { stub ->
    responses.indices.forEach { row -> assertRefused(code, detail(row)) { signer(stub.url).signMessage(message) } }
}

class GcpKmsSignerTest {
    @Test
    fun `sign request`() {
        val credentials =
            object : GoogleCredentials() {
                override fun getRequestMetadata(uri: URI?) =
                    mapOf(
                        "Authorization" to listOf("Bearer $TOKEN"),
                        "x-goog-user-project" to listOf("quota-project"),
                        "x-goog-api-client" to listOf("gl-java/17", "auth/1.61.0"),
                    )
            }
        HttpsStub(signed(sign(seed, message))).use { stub ->
            val signer = signer(stub.url, credentials, keyName = "/$KEY_NAME")
            assertContentEquals(sign(seed, message), signer.signMessage(message))
            assertEquals(KEY_NAME, signer.keyName)
            val request = stub.requests.single()
            assertEquals("POST /v1/$KEY_NAME:asymmetricSign HTTP/1.1", request.line)
            assertEquals("""{"data":"${Base64.getEncoder().encodeToString(message)}"}""", request.body.decodeToString())
            val expected =
                listOf(
                    "Authorization" to "Bearer $TOKEN",
                    "x-goog-user-project" to "quota-project",
                    "x-goog-api-client" to "gl-java/17,auth/1.61.0",
                    "Content-Type" to "application/json",
                )
            assertTrue(request.headers.containsAll(expected), request.headers.toString())
        }
    }

    @Test
    fun `invalid public key`() {
        listOf("", "not-a-valid-pubkey", Base58.encode(publicKey.copyOf(31)), Base58.encode(publicKey + byteArrayOf(1))).forEach { key ->
            assertRefused(
                SignerErrorCode.INVALID_PUBLIC_KEY,
                "invalid public key",
            ) { signer(credentials = null, keyName = "", publicKey = key) }
        }
    }

    @Test
    fun `invalid key name`() {
        listOf(
            "",
            "/",
            "//",
            KEY_NAME.substringBefore("/cryptoKeyVersions"),
            KEY_NAME.replace("/locations", "//locations"),
            "$KEY_NAME?alt=json",
            "$KEY_NAME#fragment",
            "${KEY_NAME}%2F",
            KEY_NAME.replace("test-ring", "test ring"),
            KEY_NAME.replace("test-key", "test!key"),
            "$KEY_NAME:asymmetricSign",
            "$KEY_NAME\n",
        ).forEach { keyName ->
            assertRefused(SignerErrorCode.CONFIG_ERROR, "invalid GCP KMS keyName format") { signer(credentials = null, keyName = keyName) }
        }
    }

    @Test
    fun `sign api error`() {
        val statuses = listOf(400, 403, 404, 500)
        val body = """{"error":{"message":"leaked-body $KEY_NAME $TOKEN"}}"""
        HttpsStub(*statuses.map { StubResponse(it, body) }.toTypedArray()).use { stub ->
            statuses.forEach { status ->
                val error =
                    assertRefused(SignerErrorCode.REMOTE_API_ERROR, "GCP KMS Sign operation failed with status $status") {
                        signer(stub.url).signMessage(message)
                    }
                listOf(error.message, error.detail, error.toString()).forEach { text ->
                    listOf("leaked-body", KEY_NAME, TOKEN).forEach { secret -> assertFalse(secret in text.orEmpty(), text) }
                }
            }
        }
    }

    @Test
    fun `token failure`() {
        val unreachable = IOException("token endpoint unreachable")
        val failing =
            object : GoogleCredentials() {
                override fun refreshAccessToken(): AccessToken = throw unreachable
            }
        val io =
            assertRefused(
                SignerErrorCode.REMOTE_API_ERROR,
                "GCP KMS Sign operation failed",
            ) { signer(credentials = failing).signMessage(message) }
        assertSame(unreachable, io.cause)
        val expired = GoogleCredentials.create(AccessToken(TOKEN, Date(0)))
        val runtime =
            assertRefused(
                SignerErrorCode.REMOTE_API_ERROR,
                "GCP KMS Sign operation failed",
            ) { signer(credentials = expired).signMessage(message) }
        assertIs<IllegalStateException>(runtime.cause)
        HttpsStub(StubResponse(302, headers = mapOf("Location" to "https://elsewhere.example"))).use { stub ->
            assertRefused(SignerErrorCode.HTTP_ERROR, "HTTP redirect blocked: remote signer APIs must respond directly") {
                signer(stub.url).signMessage(message)
            }
        }
    }

    @Test
    fun `missing signature`() {
        val bodies = listOf("{}", """{"signature":null}""", """{"signature":""}""", """{"signature":64}""", """{"signature":["a"]}""")
        assertEachRefused(bodies.map { StubResponse(200, it) }, SignerErrorCode.SIGNING_FAILED) { "no signature in GCP KMS response" }
    }

    @Test
    fun `non canonical signature`() {
        val canonical = Base64.getEncoder().encodeToString(sign(seed, message))
        val signatures =
            listOf(
                canonical.trimEnd('='),
                Base64.getUrlEncoder().encodeToString(ByteArray(64) { -1 }),
                canonical.chunked(44).joinToString(" "),
                canonical.chunked(44).joinToString("\\n"),
                "AB==",
                "!!!!",
            )
        assertEachRefused(signatures.map(::signed), SignerErrorCode.SERIALIZATION_ERROR) {
            "signature in GCP KMS response is not canonical base64"
        }
    }

    @Test
    fun `malformed response`() {
        val bodies = listOf("", "not json", "[]", "\"signature\"", "null", """{"signature":""")
        assertEachRefused(bodies.map { StubResponse(200, it) }, SignerErrorCode.SERIALIZATION_ERROR) { "failed to parse gcp kms response" }
    }

    @Test
    fun `signature lengths`() {
        val sizes = listOf(32, 63, 65)
        assertEachRefused(sizes.map { signed(ByteArray(it)) }, SignerErrorCode.SIGNING_FAILED) {
            "invalid signature length from gcp kms: expected 64 bytes, got ${sizes[it]}"
        }
    }

    @Test
    fun `wrong signer`() {
        val foreign = sign(ByteArray(32) { (it + 33).toByte() }, message)
        assertEachRefused(listOf(signed(foreign)), SignerErrorCode.SIGNING_FAILED) { VERIFY_FAILED }
    }

    @Test
    fun `credential load`() {
        listOf(IOException("no default credentials"), IllegalStateException("bad credentials file")).forEach { failure ->
            val error =
                assertRefused(SignerErrorCode.REMOTE_API_ERROR, "failed to create KMS client") {
                    signer(credentials = null, load = { throw failure })
                }
            assertSame(failure, error.cause)
        }
        HttpsStub(signed(sign(seed, message))).use { stub ->
            assertContentEquals(sign(seed, message), signer(stub.url, credentials = null, load = { token }).signMessage(message))
        }
    }

    @Test
    fun `is available`() {
        fun key(
            status: Int = 200,
            algorithm: String = "EC_SIGN_ED25519",
            pem: String? = pem(publicKey),
        ) = StubResponse(status, """{"algorithm":"$algorithm"${pem?.let { ""","pem":"$it"""" }.orEmpty()}}""")
        val rows =
            listOf(
                key() to true,
                key(pem = pem(ByteArray(32) { 1 })) to false,
                key(algorithm = "RSA_SIGN_PSS_2048_SHA256") to false,
                key(pem = null) to false,
                key(status = 403) to false,
                StubResponse(200, "not json") to false,
            )
        HttpsStub(*rows.map { it.first }.toTypedArray()).use { stub ->
            rows.forEachIndexed { row, (_, available) -> assertEquals(available, signer(stub.url).isAvailable(), "row $row") }
            val request = stub.requests.first()
            assertEquals("GET /v1/$KEY_NAME/publicKey HTTP/1.1", request.line)
            assertTrue("Authorization" to "Bearer $TOKEN" in request.headers)
        }
    }

    @Test
    fun `sign transaction`() {
        val signature = sign(seed, message)
        HttpsStub(signed(signature)).use { stub ->
            val signed = signer(stub.url).signTransaction(byteArrayOf(1) + ByteArray(64) + message)
            assertContentEquals(signature, signed.signature)
            assertTrue(signed.isComplete)
            assertContentEquals(byteArrayOf(1) + signature + message, Base64.getDecoder().decode(signed.encodedTransaction))
        }
    }

    @Test
    fun `to string`() {
        val text = signer().toString()
        assertEquals("GcpKmsSigner(address=$address)", text)
        assertFalse(KEY_NAME in text)
    }
}
