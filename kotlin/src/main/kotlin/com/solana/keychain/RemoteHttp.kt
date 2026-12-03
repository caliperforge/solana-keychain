package com.solana.keychain

import java.io.IOException
import java.io.InputStream
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

const val MAX_RESPONSE_BYTES = 1 shl 20
private const val REMOTE_RESPONSE_MAX_LENGTH = 256
private val DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(5)
private val DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(30)
private val UNSAFE_WHITESPACE_RUN = Regex("""[\x00-\x20\x7f\p{Zs}\x{2028}\x{2029}\x{FEFF}]+""")

class RemoteResponse(
    val status: Int,
    val body: ByteArray,
)

class RemoteHttp(
    connectTimeout: Duration = DEFAULT_CONNECT_TIMEOUT,
    requestTimeout: Duration = DEFAULT_REQUEST_TIMEOUT,
) {
    private val requestTimeout = positiveOr(requestTimeout, DEFAULT_REQUEST_TIMEOUT)
    internal val client: HttpClient =
        HttpClient
            .newBuilder()
            .connectTimeout(positiveOr(connectTimeout, DEFAULT_CONNECT_TIMEOUT))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build()

    internal fun request(builder: HttpRequest.Builder): HttpRequest {
        val request = builder.timeout(requestTimeout).build()
        if (!request.uri().scheme.equals("https", ignoreCase = true)) {
            throw SignerError(SignerErrorCode.CONFIG_ERROR, "non-HTTPS request blocked: signer requests must use https")
        }
        return request
    }

    fun send(
        builder: HttpRequest.Builder,
        provider: String,
    ): RemoteResponse {
        val request = request(builder)
        val response =
            try {
                client.send(request, HttpResponse.BodyHandlers.ofInputStream())
            } catch (e: IOException) {
                throw SignerError(SignerErrorCode.HTTP_ERROR, "request to $provider api failed").apply { initCause(e) }
            }
        return response.body().use { read(response.statusCode(), it, provider) }
    }

    internal fun read(
        status: Int,
        body: InputStream,
        provider: String,
    ): RemoteResponse {
        if (status in 300..399) {
            throw SignerError(SignerErrorCode.HTTP_ERROR, "HTTP redirect blocked: remote signer APIs must respond directly")
        }
        val bytes =
            try {
                body.readNBytes(MAX_RESPONSE_BYTES + 1)
            } catch (e: IOException) {
                throw SignerError(SignerErrorCode.HTTP_ERROR, "failed to read $provider response body").apply { initCause(e) }
            }
        if (bytes.size > MAX_RESPONSE_BYTES) {
            throw SignerError(SignerErrorCode.SERIALIZATION_ERROR, "$provider response exceeded maximum size")
        }
        return RemoteResponse(status, bytes)
    }
}

fun remoteApiError(
    opContext: String,
    status: Int,
    body: ByteArray,
): SignerError = SignerError(SignerErrorCode.REMOTE_API_ERROR, "$opContext $status: ${sanitizeRemoteResponse(String(body))}")

private fun positiveOr(
    value: Duration,
    default: Duration,
): Duration = value.takeUnless { it.isNegative || it.isZero } ?: default

private fun sanitizeRemoteResponse(text: String): String {
    val normalized = UNSAFE_WHITESPACE_RUN.replace(text, " ").trim()
    return when {
        normalized.isEmpty() -> "[empty remote response]"
        normalized.codePointCount(0, normalized.length) <= REMOTE_RESPONSE_MAX_LENGTH -> normalized
        else -> normalized.substring(0, normalized.offsetByCodePoints(0, REMOTE_RESPONSE_MAX_LENGTH)) + " [truncated]"
    }
}
