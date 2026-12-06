package com.solana.keychain.awskms

import com.solana.keychain.MAX_RESPONSE_BYTES
import com.solana.keychain.RemoteHttp
import com.solana.keychain.SignerError
import com.solana.keychain.SignerErrorCode
import com.solana.keychain.reply
import com.solana.keychain.serving
import com.solana.keychain.stubTrust
import com.solana.keychain.trustManager
import software.amazon.awssdk.http.ContentStreamProvider
import software.amazon.awssdk.http.HttpExecuteRequest
import software.amazon.awssdk.http.HttpExecuteResponse
import software.amazon.awssdk.http.SdkHttpMethod
import software.amazon.awssdk.http.SdkHttpRequest
import java.net.URI
import java.time.Duration
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

private fun assertRefused(
    code: SignerErrorCode,
    detail: String,
    block: () -> Unit,
) = assertFailsWith<SignerError> { block() }.let { assertEquals(code to detail, it.code to it.detail) }

private fun KmsHttpClient.execute(
    uri: URI,
    method: SdkHttpMethod = SdkHttpMethod.GET,
    headers: Map<String, String> = emptyMap(),
    body: ByteArray? = null,
): HttpExecuteResponse {
    val request =
        SdkHttpRequest
            .builder()
            .uri(uri)
            .method(method)
            .apply { headers.forEach { (name, value) -> putHeader(name, value) } }
            .build()
    val execute =
        HttpExecuteRequest
            .builder()
            .request(request)
            .contentStreamProvider(body?.let(ContentStreamProvider::fromByteArray))
            .build()
    return prepareRequest(execute).call()
}

class KmsHttpClientTest {
    @Test
    fun `http refused`() {
        assertRefused(SignerErrorCode.CONFIG_ERROR, "non-HTTPS request blocked: signer requests must use https") {
            KmsHttpClient().execute(URI("http://127.0.0.1:1/"))
        }
    }

    @Test
    fun `no redirects`() {
        assertRefused(SignerErrorCode.HTTP_ERROR, "HTTP redirect blocked: remote signer APIs must respond directly") {
            serving({
                it.responseHeaders.add("Location", "https://example.com/")
                it.reply(302)
            }) { KmsHttpClient().execute(it) }
        }
    }

    @Test
    fun `system roots kept`() {
        assertEquals(200, serving({ it.reply(200) }) { KmsHttpClient().execute(it).httpResponse().statusCode() })
        assertTrue(stubTrust.acceptedIssuers.toList().containsAll(trustManager(null).acceptedIssuers.toList()))
    }

    @Test
    fun `body capped`() {
        val exact = serving({ it.reply(200, ByteArray(MAX_RESPONSE_BYTES)) }) { KmsHttpClient().execute(it).responseBody().get() }
        assertEquals(MAX_RESPONSE_BYTES, exact.readAllBytes().size)
        assertRefused(SignerErrorCode.SERIALIZATION_ERROR, "aws kms response exceeded maximum size") {
            serving({ it.reply(200, ByteArray(MAX_RESPONSE_BYTES + 1)) }) { KmsHttpClient().execute(it) }
        }
    }

    @Test
    fun `timeouts`() {
        val started = System.nanoTime()
        assertRefused(SignerErrorCode.HTTP_ERROR, "failed to read aws kms response body") {
            serving({
                it.sendResponseHeaders(200, 10)
                it.responseBody.write("ab".toByteArray())
                it.responseBody.flush()
                Thread.sleep(Duration.ofMinutes(1).toMillis())
            }) { KmsHttpClient(RemoteHttp(requestTimeout = Duration.ofSeconds(3))).execute(it) }
        }
        assertTrue(System.nanoTime() - started < Duration.ofSeconds(10).toNanos())
    }

    @Test
    fun `relays request`() {
        val seen = AtomicReference<List<String>>()
        val response =
            serving({
                seen.set(listOf(it.requestMethod, it.requestHeaders.getFirst("X-Amz-Target"), String(it.requestBody.readAllBytes())))
                it.reply(400, """{"__type":"NotFoundException"}""".toByteArray())
            }) {
                KmsHttpClient().execute(
                    it,
                    SdkHttpMethod.POST,
                    mapOf("Host" to "127.0.0.1", "Content-Length" to "2", "X-Amz-Target" to "TrentService.Sign"),
                    "{}".toByteArray(),
                )
            }
        assertEquals(listOf("POST", "TrentService.Sign", "{}"), seen.get())
        assertEquals(400, response.httpResponse().statusCode())
        assertEquals("""{"__type":"NotFoundException"}""", String(response.responseBody().get().readAllBytes()))
    }
}
