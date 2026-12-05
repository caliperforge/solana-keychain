package com.solana.keychain.awskms

import com.solana.keychain.MAX_RESPONSE_BYTES
import com.solana.keychain.RemoteHttp
import com.solana.keychain.SignerError
import com.solana.keychain.SignerErrorCode
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpHandler
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import software.amazon.awssdk.http.ContentStreamProvider
import software.amazon.awssdk.http.HttpExecuteRequest
import software.amazon.awssdk.http.HttpExecuteResponse
import software.amazon.awssdk.http.SdkHttpMethod
import software.amazon.awssdk.http.SdkHttpRequest
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.security.KeyStore
import java.time.Duration
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

private val PASSWORD = "changeit".toCharArray()

// HttpClient takes the default SSLContext when built, so this runs before any RemoteHttp() the stub serves.
private val tls: SSLContext by lazy {
    val store = File.createTempFile("kms-stub", ".p12").apply { delete() }
    store.deleteOnExit()
    val keytool =
        ProcessBuilder(
            "${System.getProperty("java.home")}/bin/keytool",
            "-genkeypair",
            "-alias",
            "stub",
            "-keyalg",
            "EC",
            "-groupname",
            "secp256r1",
            "-dname",
            "CN=127.0.0.1",
            "-ext",
            "san=ip:127.0.0.1",
            "-storetype",
            "PKCS12",
            "-keystore",
            store.path,
            "-storepass",
            String(PASSWORD),
        ).inheritIO().start()
    check(keytool.waitFor() == 0) { "keytool failed" }
    val keys = KeyStore.getInstance("PKCS12").apply { store.inputStream().use { load(it, PASSWORD) } }
    val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keys, PASSWORD) }
    val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(keys) }
    SSLContext.getInstance("TLS").apply {
        init(keyManagers.keyManagers, trustManagers.trustManagers, null)
        SSLContext.setDefault(this)
    }
}

private fun assertRefused(
    code: SignerErrorCode,
    detail: String,
    block: () -> Unit,
) = assertFailsWith<SignerError> { block() }.let { assertEquals(code to detail, it.code to it.detail) }

private fun <T> serving(
    handler: HttpHandler,
    block: (URI) -> T,
): T {
    val server = HttpsServer.create(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
    server.httpsConfigurator = HttpsConfigurator(tls)
    server.executor = Executor { thread(isDaemon = true, block = it::run) }
    server.createContext("/", handler)
    server.start()
    return try {
        block(URI("https://127.0.0.1:${server.address.port}/"))
    } finally {
        server.stop(0)
    }
}

private fun HttpExchange.reply(
    status: Int,
    body: ByteArray = ByteArray(0),
) {
    sendResponseHeaders(status, if (body.isEmpty()) -1 else body.size.toLong())
    responseBody.write(body)
    close()
}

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
            }) { KmsHttpClient(RemoteHttp(requestTimeout = Duration.ofMillis(500))).execute(it) }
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
