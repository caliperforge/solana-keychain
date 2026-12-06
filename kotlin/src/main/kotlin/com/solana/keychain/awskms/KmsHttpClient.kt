package com.solana.keychain.awskms

import com.solana.keychain.RemoteHttp
import software.amazon.awssdk.http.AbortableInputStream
import software.amazon.awssdk.http.ExecutableHttpRequest
import software.amazon.awssdk.http.HttpExecuteRequest
import software.amazon.awssdk.http.HttpExecuteResponse
import software.amazon.awssdk.http.SdkHttpClient
import software.amazon.awssdk.http.SdkHttpResponse
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.net.http.HttpRequest
import java.net.http.HttpRequest.BodyPublishers

// java.net.http refuses these; HttpClient writes Host and Content-Length itself from the same URI and body the SDK signed.
private val RESTRICTED_HEADERS = setOf("host", "content-length", "connection", "expect", "upgrade")

internal class KmsHttpClient(
    private val http: RemoteHttp = RemoteHttp(),
) : SdkHttpClient {
    override fun prepareRequest(request: HttpExecuteRequest): ExecutableHttpRequest =
        object : ExecutableHttpRequest {
            override fun call(): HttpExecuteResponse = send(request)

            override fun abort() = Unit
        }

    override fun clientName() = "RemoteHttpSync"

    override fun close() = Unit

    private fun send(request: HttpExecuteRequest): HttpExecuteResponse {
        val sdk = request.httpRequest()
        val body = request.contentStreamProvider().map { it.newStream().use(InputStream::readAllBytes) }.orElse(ByteArray(0))
        val builder = HttpRequest.newBuilder(sdk.uri).method(sdk.method().name, BodyPublishers.ofByteArray(body))
        sdk.forEachHeader { name, values ->
            if (name.lowercase() !in RESTRICTED_HEADERS) values.forEach { builder.header(name, it) }
        }
        val response = http.send(builder, "aws kms")
        return HttpExecuteResponse
            .builder()
            .response(SdkHttpResponse.builder().statusCode(response.status).build())
            .responseBody(AbortableInputStream.create(ByteArrayInputStream(response.body)))
            .build()
    }
}
