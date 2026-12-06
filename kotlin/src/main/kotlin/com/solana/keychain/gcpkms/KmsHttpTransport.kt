package com.solana.keychain.gcpkms

import com.google.api.client.http.HttpTransport
import com.google.api.client.http.LowLevelHttpRequest
import com.google.api.client.http.LowLevelHttpResponse
import com.solana.keychain.RemoteHttp
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.URI
import java.net.http.HttpRequest
import java.net.http.HttpRequest.BodyPublishers

// java.net.http refuses the first five; no response headers are relayed, so a gzip reply would be read raw.
private val DROPPED_HEADERS = setOf("host", "content-length", "connection", "expect", "upgrade", "accept-encoding")

internal class KmsHttpTransport(
    private val http: RemoteHttp = RemoteHttp(),
) : HttpTransport() {
    override fun buildRequest(
        method: String,
        url: String,
    ): LowLevelHttpRequest =
        object : LowLevelHttpRequest() {
            private val builder = HttpRequest.newBuilder(URI(url))

            override fun addHeader(
                name: String,
                value: String,
            ) {
                if (name.lowercase() !in DROPPED_HEADERS) builder.header(name, value)
            }

            override fun execute(): LowLevelHttpResponse {
                val body = ByteArrayOutputStream().also { streamingContent?.writeTo(it) }.toByteArray()
                contentType?.let { builder.header("Content-Type", it) }
                contentEncoding?.let { builder.header("Content-Encoding", it) }
                val response = http.send(builder.method(method, BodyPublishers.ofByteArray(body)), "gcp kms")
                return Response(response.status, response.body)
            }
        }
}

private class Response(
    private val status: Int,
    private val body: ByteArray,
) : LowLevelHttpResponse() {
    override fun getContent(): InputStream = ByteArrayInputStream(body)

    override fun getContentEncoding(): String? = null

    override fun getContentLength() = body.size.toLong()

    override fun getContentType(): String? = null

    override fun getStatusLine(): String? = null

    override fun getStatusCode() = status

    override fun getReasonPhrase(): String? = null

    override fun getHeaderCount() = 0

    override fun getHeaderName(index: Int): String? = null

    override fun getHeaderValue(index: Int): String? = null
}
