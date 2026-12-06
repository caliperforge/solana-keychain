package com.solana.keychain.gcpkms

import com.google.api.client.http.ByteArrayContent
import com.google.api.client.http.GenericUrl
import com.google.api.client.http.HttpResponse
import com.google.api.gax.core.NoCredentialsProvider
import com.solana.keychain.Base58
import com.solana.keychain.MAX_RESPONSE_BYTES
import com.solana.keychain.RemoteHttp
import com.solana.keychain.SignerError
import com.solana.keychain.SignerErrorCode
import com.solana.keychain.reply
import com.solana.keychain.serving
import java.net.URI
import java.security.KeyPairGenerator
import java.time.Duration
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

private const val KEY_NAME = "projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
private const val REDIRECT_BLOCKED = "HTTP redirect blocked: remote signer APIs must respond directly"

private fun assertRefused(
    code: SignerErrorCode,
    detail: String,
    block: () -> Unit,
) = assertFailsWith<SignerError> { block() }.let { assertEquals(code to detail, it.code to it.detail) }

private fun KmsHttpTransport.execute(
    uri: URI,
    body: ByteArray? = null,
    headers: Map<String, String> = emptyMap(),
): HttpResponse =
    createRequestFactory()
        .buildRequest(if (body == null) "GET" else "POST", GenericUrl(uri), body?.let { ByteArrayContent("application/json", it) })
        .apply { headers.forEach { (name, value) -> this.headers.set(name, value) } }
        .setThrowExceptionOnExecuteError(false)
        .execute()

private fun endpoint(uri: URI) = "${uri.host}:${uri.port}"

class KmsHttpTransportTest {
    @Test
    fun `http refused`() {
        assertRefused(SignerErrorCode.CONFIG_ERROR, "non-HTTPS request blocked: signer requests must use https") {
            KmsHttpTransport().execute(URI("http://127.0.0.1:1/"))
        }
    }

    @Test
    fun `no redirects`() {
        assertRefused(SignerErrorCode.HTTP_ERROR, REDIRECT_BLOCKED) {
            serving({
                it.responseHeaders.add("Location", "https://example.com/")
                it.reply(302)
            }) { KmsHttpTransport().execute(it) }
        }
    }

    @Test
    fun `body capped`() {
        val exact = serving({ it.reply(200, ByteArray(MAX_RESPONSE_BYTES)) }) { KmsHttpTransport().execute(it).content.readAllBytes() }
        assertEquals(MAX_RESPONSE_BYTES, exact.size)
        assertRefused(SignerErrorCode.SERIALIZATION_ERROR, "gcp kms response exceeded maximum size") {
            serving({ it.reply(200, ByteArray(MAX_RESPONSE_BYTES + 1)) }) { KmsHttpTransport().execute(it) }
        }
    }

    @Test
    fun `timeouts`() {
        val started = System.nanoTime()
        assertRefused(SignerErrorCode.HTTP_ERROR, "failed to read gcp kms response body") {
            serving({
                it.sendResponseHeaders(200, 10)
                it.responseBody.write("ab".toByteArray())
                it.responseBody.flush()
                Thread.sleep(Duration.ofMinutes(1).toMillis())
            }) { KmsHttpTransport(RemoteHttp(requestTimeout = Duration.ofMillis(500))).execute(it) }
        }
        assertTrue(System.nanoTime() - started < Duration.ofSeconds(10).toNanos())
    }

    @Test
    fun `relays request`() {
        val seen = AtomicReference<List<String?>>()
        val response =
            serving({
                val headers = it.requestHeaders
                seen.set(
                    listOf(
                        it.requestMethod,
                        headers.getFirst("X-Goog-Request-Params"),
                        headers.getFirst("Content-Type"),
                        headers.getFirst("Accept-Encoding"),
                        String(it.requestBody.readAllBytes()),
                    ),
                )
                it.reply(400, """{"error":{}}""".toByteArray())
            }) { KmsHttpTransport().execute(it, "{}".toByteArray(), mapOf("X-Goog-Request-Params" to "name=k")) }
        assertEquals(listOf("POST", "name=k", "application/json", null, "{}"), seen.get())
        assertEquals(400, response.statusCode)
        assertEquals("""{"error":{}}""", String(response.content.readAllBytes()))
    }

    @Test
    fun `real client`() {
        val der =
            KeyPairGenerator
                .getInstance("Ed25519")
                .generateKeyPair()
                .public.encoded
        val address = Base58.encode(der.copyOfRange(der.size - 32, der.size))
        val reply = """{"pem":"${pem(der).replace("\n", "\\n")}","algorithm":"EC_SIGN_ED25519"}"""
        val available =
            serving({ it.reply(200, reply.toByteArray()) }) {
                kmsClient(KmsHttpTransport(), NoCredentialsProvider.create(), endpoint(it)).use { client ->
                    GcpKmsSigner(KEY_NAME, address, client = client).isAvailable()
                }
            }
        assertTrue(available)
        assertRefused(SignerErrorCode.HTTP_ERROR, REDIRECT_BLOCKED) {
            serving({
                it.responseHeaders.add("Location", "https://example.com/")
                it.reply(302)
            }) {
                kmsClient(KmsHttpTransport(), NoCredentialsProvider.create(), endpoint(it)).use { client ->
                    GcpKmsSigner(KEY_NAME, address, client = client).signMessage(ByteArray(1))
                }
            }
        }
    }
}
