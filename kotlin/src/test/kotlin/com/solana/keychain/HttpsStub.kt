package com.solana.keychain

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpHandler
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.security.KeyStore
import java.util.concurrent.Executor
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

private val PASSWORD = "changeit".toCharArray()

private val keys: KeyStore by lazy {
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
    KeyStore.getInstance("PKCS12").apply { store.inputStream().use { load(it, PASSWORD) } }
}

internal fun trustManager(store: KeyStore?): X509TrustManager =
    TrustManagerFactory
        .getInstance(TrustManagerFactory.getDefaultAlgorithm())
        .apply { init(store) }
        .trustManagers
        .filterIsInstance<X509TrustManager>()
        .single()

// Keeps the JDK roots: integration tests in the same JVM reach the real KMS endpoints.
internal val stubTrust: X509TrustManager by lazy {
    trustManager(null).acceptedIssuers.forEachIndexed { index, root -> keys.setCertificateEntry("root$index", root) }
    trustManager(keys)
}

// HttpClient takes the default SSLContext when built, so this runs before any RemoteHttp() the stub serves.
private val tls: SSLContext by lazy {
    val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keys, PASSWORD) }
    SSLContext.getInstance("TLS").apply {
        init(keyManagers.keyManagers, arrayOf(stubTrust), null)
        SSLContext.setDefault(this)
    }
}

internal fun <T> serving(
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

internal fun HttpExchange.reply(
    status: Int,
    body: ByteArray = ByteArray(0),
) {
    sendResponseHeaders(status, if (body.isEmpty()) -1 else body.size.toLong())
    responseBody.write(body)
    close()
}
