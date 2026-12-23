package com.solana.keychain.awskms

import com.solana.keychain.RemoteHttp
import com.solana.keychain.RemoteRequest
import software.amazon.awssdk.http.AbortableInputStream
import software.amazon.awssdk.http.ExecutableHttpRequest
import software.amazon.awssdk.http.HttpExecuteRequest
import software.amazon.awssdk.http.HttpExecuteResponse
import software.amazon.awssdk.http.SdkHttpClient
import software.amazon.awssdk.http.SdkHttpResponse

// HttpURLConnection sets these itself and drops them when set by hand.
private val CONNECTION_HEADERS = setOf("host", "content-length")

internal class KmsHttpClient(
    private val http: RemoteHttp,
) : SdkHttpClient {
    override fun prepareRequest(request: HttpExecuteRequest): ExecutableHttpRequest =
        object : ExecutableHttpRequest {
            override fun call(): HttpExecuteResponse = send(request)

            override fun abort() {}
        }

    override fun close() {}

    private fun send(request: HttpExecuteRequest): HttpExecuteResponse {
        val sdk = request.httpRequest()
        val headers = sdk.headers().filterKeys { it.lowercase() !in CONNECTION_HEADERS }.mapValues { it.value.joinToString(",") }
        val body = request.contentStreamProvider().map { provider -> provider.newStream().use { it.readBytes() } }.orElse(null)
        val response = http.send(RemoteRequest(sdk.uri, sdk.method().name, headers, body), "aws kms")
        return HttpExecuteResponse
            .builder()
            .response(
                SdkHttpResponse
                    .builder()
                    .statusCode(response.status)
                    .headers(response.headers)
                    .build(),
            ).responseBody(AbortableInputStream.create(response.body.inputStream()))
            .build()
    }
}
