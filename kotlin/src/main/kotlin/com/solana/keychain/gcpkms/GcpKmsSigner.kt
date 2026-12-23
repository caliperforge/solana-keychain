package com.solana.keychain.gcpkms

import com.google.api.client.json.GenericJson
import com.google.api.client.json.JsonObjectParser
import com.google.api.client.json.gson.GsonFactory
import com.google.api.client.util.Data
import com.google.auth.oauth2.GoogleCredentials
import com.solana.keychain.Base58
import com.solana.keychain.RemoteHttp
import com.solana.keychain.RemoteRequest
import com.solana.keychain.RemoteResponse
import com.solana.keychain.SignedTransaction
import com.solana.keychain.SignerError
import com.solana.keychain.SignerErrorCode
import com.solana.keychain.TransactionSigner
import com.solana.keychain.publicKeyFromRawEd25519
import com.solana.keychain.publicKeyFromSpkiPem
import com.solana.keychain.remoteApiError
import com.solana.keychain.signWireTransaction
import com.solana.keychain.signatureFromBytes
import com.solana.keychain.verifySignature
import java.io.IOException
import java.net.URI
import java.time.Duration
import java.util.Base64

private const val PROVIDER = "gcp kms"
private val GCP_KMS_KEY_NAME_PATTERN =
    Regex(
        "projects/[A-Za-z0-9._-]+/locations/[A-Za-z0-9._-]+/keyRings/[A-Za-z0-9._-]+" +
            "/cryptoKeys/[A-Za-z0-9._-]+/cryptoKeyVersions/[A-Za-z0-9._-]+",
    )
private val JSON = JsonObjectParser(GsonFactory.getDefaultInstance())

class GcpKmsSigner internal constructor(
    keyName: String,
    publicKey: String,
    credentials: GoogleCredentials?,
    private val http: RemoteHttp,
    private val baseUrl: String,
    loadCredentials: () -> GoogleCredentials,
) : TransactionSigner {
    constructor(
        keyName: String,
        publicKey: String,
        connectTimeout: Duration = Duration.ZERO,
        requestTimeout: Duration = Duration.ZERO,
        credentials: GoogleCredentials? = null,
    ) : this(
        keyName,
        publicKey,
        credentials,
        RemoteHttp(connectTimeout, requestTimeout),
        "https://cloudkms.googleapis.com",
        GoogleCredentials::getApplicationDefault,
    )

    private val pubkey =
        Base58.decode(publicKey)?.let(::publicKeyFromRawEd25519)
            ?: throw SignerError(SignerErrorCode.INVALID_PUBLIC_KEY, "invalid public key")
    override val address: String = Base58.encode(pubkey)
    val keyName: String =
        keyName.trimStart('/').takeIf(GCP_KMS_KEY_NAME_PATTERN::matches)
            ?: throw SignerError(SignerErrorCode.CONFIG_ERROR, "invalid GCP KMS keyName format")
    private val credentials =
        credentials ?: failingAs(SignerErrorCode.REMOTE_API_ERROR, "failed to create KMS client") {
            loadCredentials().createScoped(listOf("https://www.googleapis.com/auth/cloud-platform"))
        }

    override fun signMessage(message: ByteArray): ByteArray {
        val response = request(":asymmetricSign", """{"data":"${Base64.getEncoder().encodeToString(message)}"}""".toByteArray())
        if (response.status !in 200..299) throw remoteApiError("GCP KMS Sign operation", response.status)
        val signature = parse(response.body)["signature"] as? String
        if (signature.isNullOrEmpty()) throw SignerError(SignerErrorCode.SIGNING_FAILED, "no signature in GCP KMS response")
        val raw =
            canonicalBase64(signature)
                ?: throw SignerError(SignerErrorCode.SERIALIZATION_ERROR, "signature in GCP KMS response is not canonical base64")
        return signatureFromBytes(raw, PROVIDER).also { verifySignature(pubkey, message, it) }
    }

    override fun signTransaction(transaction: ByteArray): SignedTransaction = signWireTransaction(transaction, pubkey, ::signMessage)

    override fun isAvailable(): Boolean =
        try {
            val response = request("/publicKey", null)
            response.status in 200..299 &&
                parse(response.body).let { json ->
                    json["algorithm"] == "EC_SIGN_ED25519" &&
                        (json["pem"] as? String)?.let(::publicKeyFromSpkiPem)?.contentEquals(pubkey) == true
                }
        } catch (e: Exception) {
            false
        }

    override fun toString(): String = "GcpKmsSigner(address=$address)"

    private fun request(
        suffix: String,
        body: ByteArray?,
    ): RemoteResponse {
        val uri = URI("$baseUrl/v1/$keyName$suffix")
        val auth = failingAs(SignerErrorCode.REMOTE_API_ERROR, "GCP KMS Sign operation failed") { credentials.getRequestMetadata(uri) }
        val headers = auth.mapValues { it.value.joinToString(",") } + listOfNotNull(body?.let { "Content-Type" to "application/json" })
        return http.send(RemoteRequest(uri, if (body == null) "GET" else "POST", headers, body), PROVIDER)
    }
}

private fun parse(body: ByteArray): GenericJson =
    failingAs(SignerErrorCode.SERIALIZATION_ERROR, "failed to parse $PROVIDER response") {
        JSON.parseAndClose(body.inputStream(), Charsets.UTF_8, GenericJson::class.java).also { require(!Data.isNull(it)) }
    }

// The JDK decoder accepts missing padding and nonzero trailing bits, which re-encoding exposes.
private fun canonicalBase64(value: String): ByteArray? =
    try {
        Base64.getDecoder().decode(value)
    } catch (e: IllegalArgumentException) {
        null
    }?.takeIf { Base64.getEncoder().encodeToString(it) == value }

private inline fun <T> failingAs(
    code: SignerErrorCode,
    detail: String,
    block: () -> T,
): T =
    try {
        block()
    } catch (e: IOException) {
        throw SignerError(code, detail, e)
    } catch (e: RuntimeException) {
        throw SignerError(code, detail, e)
    }
