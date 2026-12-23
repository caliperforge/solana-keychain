package com.solana.keychain.awskms

import com.solana.keychain.Base58
import com.solana.keychain.HttpsStub
import com.solana.keychain.SignerError
import com.solana.keychain.SignerErrorCode
import com.solana.keychain.StubResponse
import com.solana.keychain.localhostHttp
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.jupiter.api.parallel.ResourceLock
import org.junit.jupiter.api.parallel.Resources
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider
import software.amazon.awssdk.awscore.retry.AwsRetryStrategy
import software.amazon.awssdk.core.exception.SdkServiceException
import software.amazon.awssdk.http.HttpExecuteRequest
import software.amazon.awssdk.http.SdkHttpFullRequest
import software.amazon.awssdk.http.SdkHttpMethod
import software.amazon.awssdk.regions.Region
import software.amazon.awssdk.services.kms.KmsClient
import java.net.URI
import java.util.Base64
import javax.net.ssl.HttpsURLConnection
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

internal const val KMS_JSON = "application/x-amz-json-1.1"

private val anyAddress = Base58.encode(ByteArray(32) { 1 })

internal fun stubKms(endpoint: String): KmsClient =
    KmsClient
        .builder()
        .region(Region.US_EAST_1)
        .credentialsProvider(StaticCredentialsProvider.create(AwsBasicCredentials.create("test", "test")))
        .endpointOverride(URI(endpoint))
        .httpClient(KmsHttpClient(localhostHttp()))
        .overrideConfiguration { it.retryStrategy(AwsRetryStrategy.doNotRetry()) }
        .build()

internal val defaultChain =
    mapOf("aws.accessKeyId" to "test", "aws.secretAccessKey" to "test", "aws.disableEc2Metadata" to "true", "aws.maxAttempts" to "1")

internal fun withSystemProperties(
    properties: Map<String, String>,
    block: () -> Unit,
) {
    val saved = properties.keys.associateWith { System.getProperty(it) }
    properties.forEach { (key, value) -> System.setProperty(key, value) }
    try {
        block()
    } finally {
        saved.forEach { (key, value) -> if (value == null) System.clearProperty(key) else System.setProperty(key, value) }
    }
}

private fun List<Pair<String, String>>.named(name: String) = filter { it.first.equals(name, ignoreCase = true) }.map { it.second }

class KmsHttpClientTest {
    @Test
    fun `signs through the stub`() {
        val platform = HttpsURLConnection.getDefaultSSLSocketFactory()
        val message = "test message".toByteArray()
        val key = Ed25519PrivateKeyParameters(ByteArray(32) { (it + 1).toByte() }, 0)
        val signature =
            Ed25519Signer().run {
                init(true, key)
                update(message, 0, message.size)
                generateSignature()
            }
        val body = """{"Signature":"${Base64.getEncoder().encodeToString(signature)}","SigningAlgorithm":"ED25519_SHA_512"}"""
        HttpsStub(StubResponse(200, body, mapOf("Content-Type" to KMS_JSON))).use { stub ->
            stubKms(stub.url).use { kms ->
                val signer = AwsKmsSigner("key", Base58.encode(key.generatePublicKey().encoded), client = kms)
                assertContentEquals(signature, signer.signMessage(message))
            }
            val request = stub.requests.single()
            assertEquals(1, request.headers.named("Host").size)
            assertEquals(listOf(request.body.size.toString()), request.headers.named("Content-Length"))
            assertSame(platform, HttpsURLConnection.getDefaultSSLSocketFactory())
        }
    }

    @Test
    fun `headers and status`() {
        HttpsStub(StubResponse(503, "busy", mapOf("x-amzn-RequestId" to "req-2"))).use { stub ->
            val request =
                SdkHttpFullRequest
                    .builder()
                    .uri(URI(stub.url))
                    .method(SdkHttpMethod.POST)
                    .putHeader("host", "attacker.example")
                    .putHeader("CONTENT-LENGTH", "999")
                    .putHeader("X-Multi", listOf("a", "b"))
                    .build()
            val execute =
                HttpExecuteRequest
                    .builder()
                    .request(request)
                    .contentStreamProvider { "ping".byteInputStream() }
                    .build()
            val response = KmsHttpClient(localhostHttp()).prepareRequest(execute).call()
            val seen = stub.requests.single()
            assertEquals(listOf(stub.url.removePrefix("https://")), seen.headers.named("Host"))
            assertEquals(listOf("4"), seen.headers.named("Content-Length"))
            assertTrue("X-Multi" to "a,b" in seen.headers)
            assertEquals("ping", String(seen.body))
            assertEquals(503, response.httpResponse().statusCode())
            assertEquals("req-2", response.httpResponse().firstMatchingHeader("x-amzn-RequestId").orElse(null))
            assertEquals("busy", String(response.responseBody().get().readBytes()))
        }
    }

    @Test
    fun `request id`() {
        val headers = mapOf("Content-Type" to KMS_JSON, "x-amzn-RequestId" to "req-1")
        HttpsStub(StubResponse(400, """{"__type":"AccessDeniedException","message":"denied"}""", headers)).use { stub ->
            stubKms(stub.url).use { kms ->
                val refused = assertFailsWith<SignerError> { AwsKmsSigner("key", anyAddress, client = kms).signMessage(byteArrayOf(1)) }
                assertEquals(SignerErrorCode.REMOTE_API_ERROR, refused.code)
                assertEquals("req-1", assertIs<SdkServiceException>(refused.cause).requestId())
            }
        }
    }

    @Test
    fun `http endpoint`() {
        stubKms("http://127.0.0.1:1").use { kms ->
            val refused = assertFailsWith<SignerError> { AwsKmsSigner("key", anyAddress, client = kms).signMessage(byteArrayOf(1)) }
            val detail = "non-HTTPS request blocked: signer requests must use https"
            assertEquals(SignerErrorCode.CONFIG_ERROR to detail, refused.code to refused.detail)
        }
    }

    @Test
    @ResourceLock(Resources.SYSTEM_PROPERTIES)
    fun `default client rejects http endpoint`() {
        withSystemProperties(defaultChain + ("aws.endpointUrlKms" to "http://127.0.0.1:1")) {
            AwsKmsSigner("key", anyAddress, "us-east-1").use { signer ->
                val refused = assertFailsWith<SignerError> { signer.signMessage(byteArrayOf(1)) }
                assertEquals(SignerErrorCode.CONFIG_ERROR, refused.code)
                assertFalse(signer.isAvailable())
            }
        }
    }
}
