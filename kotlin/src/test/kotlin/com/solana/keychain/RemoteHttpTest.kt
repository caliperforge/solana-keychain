package com.solana.keychain

import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.time.Duration
import java.util.Optional
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

private fun assertRefused(
    code: SignerErrorCode,
    detail: String,
    block: () -> Unit,
) = assertFailsWith<SignerError> { block() }.let { assertEquals(code to detail, it.code to it.detail) }

private fun builder(url: String) = HttpRequest.newBuilder(URI(url))

class RemoteHttpTest {
    @Test
    fun `http refused`() {
        assertRefused(SignerErrorCode.CONFIG_ERROR, "non-HTTPS request blocked: signer requests must use https") {
            RemoteHttp().send(builder("http://example.com"), "test")
        }
    }

    @Test
    fun `no redirects`() {
        assertEquals(HttpClient.Redirect.NEVER, RemoteHttp().client.followRedirects())
        assertRefused(SignerErrorCode.HTTP_ERROR, "HTTP redirect blocked: remote signer APIs must respond directly") {
            RemoteHttp().read(302, ByteArrayInputStream(ByteArray(0)), "test")
        }
    }

    @Test
    fun `timeouts`() {
        val defaults = RemoteHttp()
        assertEquals(Optional.of(Duration.ofSeconds(5)), defaults.client.connectTimeout())
        assertEquals(Optional.of(Duration.ofSeconds(30)), defaults.request(builder("https://example.com")).timeout())
        val configured = RemoteHttp(Duration.ofSeconds(1), Duration.ofSeconds(2))
        assertEquals(Optional.of(Duration.ofSeconds(1)), configured.client.connectTimeout())
        assertEquals(Optional.of(Duration.ofSeconds(2)), configured.request(builder("https://example.com")).timeout())
        val nonPositive = RemoteHttp(Duration.ZERO, Duration.ofSeconds(-1))
        assertEquals(Optional.of(Duration.ofSeconds(5)), nonPositive.client.connectTimeout())
        assertEquals(Optional.of(Duration.ofSeconds(30)), nonPositive.request(builder("https://example.com")).timeout())
    }

    @Test
    fun `body capped`() {
        val http = RemoteHttp()
        assertEquals(MAX_RESPONSE_BYTES, http.read(200, ByteArrayInputStream(ByteArray(MAX_RESPONSE_BYTES)), "test").body.size)
        assertRefused(SignerErrorCode.SERIALIZATION_ERROR, "test response exceeded maximum size") {
            http.read(200, ByteArrayInputStream(ByteArray(MAX_RESPONSE_BYTES + 1)), "test")
        }
        val failing =
            object : InputStream() {
                override fun read(): Int = throw IOException("reset")
            }
        assertRefused(SignerErrorCode.HTTP_ERROR, "failed to read test response body") { http.read(200, failing, "test") }
        assertRefused(SignerErrorCode.HTTP_ERROR, "request to test api failed") { http.send(builder("https://127.0.0.1:1/"), "test") }
    }

    @Test
    fun `remote api error`() {
        val body = " bad\u0000\u0007\t\n${Char(0x2028)}${Char(0x2029)}${Char(0xFEFF)}request\r\n"
        val error = remoteApiError("create transaction", 500, body.toByteArray())
        assertEquals(SignerErrorCode.REMOTE_API_ERROR, error.code)
        assertEquals("create transaction 500: bad request", error.detail)
        assertEquals("Remote API error", error.message)
        assertEquals("op 400: [empty remote response]", remoteApiError("op", 400, " \u0001 ".toByteArray()).detail)
        assertEquals("op 502: ${"é".repeat(256)} [truncated]", remoteApiError("op", 502, "é".repeat(257).toByteArray()).detail)
        assertEquals("op 502: ${"é".repeat(256)}", remoteApiError("op", 502, "é".repeat(256).toByteArray()).detail)
    }
}
