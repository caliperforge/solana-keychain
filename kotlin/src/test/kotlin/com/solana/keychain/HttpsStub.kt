package com.solana.keychain

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import javax.net.ssl.HttpsURLConnection
import kotlin.concurrent.thread

internal class StubResponse(
    val status: Int,
    val body: String = "",
    val headers: Map<String, String> = emptyMap(),
)

internal class StubRequest(
    val headers: List<Pair<String, String>>,
    val body: ByteArray,
)

internal class HttpsStub(
    vararg responses: StubResponse,
) : AutoCloseable {
    private val server = localhostTls.serverSocketFactory.createServerSocket(0, 0, InetAddress.getByName("127.0.0.1"))
    private val platform = HttpsURLConnection.getDefaultSSLSocketFactory()
    val url = "https://localhost:${server.localPort}"
    val requests: MutableList<StubRequest> = CopyOnWriteArrayList()

    init {
        HttpsURLConnection.setDefaultSSLSocketFactory(localhostTls.socketFactory)
        thread(isDaemon = true) {
            server.use { responses.forEach { response -> it.accept().use { socket -> exchange(socket, response) } } }
        }
    }

    private fun exchange(
        socket: Socket,
        response: StubResponse,
    ) {
        val input = socket.getInputStream()
        val lines = generateSequence { readLine(input) }.takeWhile { it.isNotEmpty() }.toList()
        val headers = lines.drop(1).map { it.substringBefore(":") to it.substringAfter(":").trim() }
        val length = headers.firstOrNull { it.first.equals("Content-Length", ignoreCase = true) }?.second?.toInt() ?: 0
        requests += StubRequest(headers, input.readNBytes(length))
        val body = response.body.toByteArray()
        val head = response.headers.entries.joinToString("") { "${it.key}: ${it.value}\r\n" }
        val status = "HTTP/1.1 ${response.status} Stub\r\n${head}Content-Length: ${body.size}\r\nConnection: close\r\n\r\n"
        socket.getOutputStream().write(status.toByteArray() + body)
    }

    override fun close() {
        HttpsURLConnection.setDefaultSSLSocketFactory(platform)
        server.close()
    }
}

private fun readLine(input: InputStream): String {
    val line = ByteArrayOutputStream()
    while (true) {
        val byte = input.read()
        check(byte >= 0) { "connection closed mid-line" }
        if (byte == '\n'.code) return line.toString(Charsets.UTF_8).removeSuffix("\r")
        line.write(byte)
    }
}
