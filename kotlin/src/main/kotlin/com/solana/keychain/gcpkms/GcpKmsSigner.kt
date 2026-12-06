package com.solana.keychain.gcpkms

import com.google.api.client.http.HttpTransport
import com.google.api.gax.core.CredentialsProvider
import com.google.api.gax.core.FixedCredentialsProvider
import com.google.api.gax.rpc.ApiException
import com.google.auth.oauth2.GoogleCredentials
import com.google.cloud.kms.v1.AsymmetricSignRequest
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm
import com.google.cloud.kms.v1.KeyManagementServiceClient
import com.google.cloud.kms.v1.KeyManagementServiceSettings
import com.google.protobuf.ByteString
import com.solana.keychain.Base58
import com.solana.keychain.RemoteHttp
import com.solana.keychain.SignedTransaction
import com.solana.keychain.SignerError
import com.solana.keychain.SignerErrorCode
import com.solana.keychain.TransactionSigner
import com.solana.keychain.publicKeyFromRawEd25519
import com.solana.keychain.publicKeyFromSpkiPem
import com.solana.keychain.signWireTransaction
import com.solana.keychain.signatureFromBytes
import com.solana.keychain.verifySignature
import java.io.IOException

class GcpKmsSigner(
    private val keyName: String,
    publicKey: String,
    http: RemoteHttp = RemoteHttp(),
    client: KeyManagementServiceClient? = null,
) : TransactionSigner,
    AutoCloseable {
    private val pubkey =
        Base58.decode(publicKey)?.let(::publicKeyFromRawEd25519)
            ?: throw SignerError(SignerErrorCode.INVALID_PUBLIC_KEY, "invalid public key")
    override val address: String = Base58.encode(pubkey)
    private val client = client ?: defaultClient(http)

    override fun signMessage(message: ByteArray): ByteArray {
        val request =
            AsymmetricSignRequest
                .newBuilder()
                .setName(keyName)
                .setData(ByteString.copyFrom(message))
                .build()
        val response =
            try {
                client.asymmetricSign(request)
            } catch (e: ApiException) {
                throw generateSequence<Throwable>(e) { it.cause }.filterIsInstance<SignerError>().firstOrNull()
                    ?: SignerError(SignerErrorCode.REMOTE_API_ERROR, "GCP KMS Sign operation failed").apply { initCause(e) }
            }
        val raw = response.signature.toByteArray()
        if (raw.isEmpty()) {
            throw SignerError(SignerErrorCode.SIGNING_FAILED, "no signature in GCP KMS response")
        }
        return signatureFromBytes(raw, "gcp kms").also { verifySignature(pubkey, message, it) }
    }

    override fun signTransaction(transaction: ByteArray): SignedTransaction = signWireTransaction(transaction, pubkey, ::signMessage)

    override fun isAvailable(): Boolean =
        try {
            val key = client.getPublicKey(keyName)
            key.algorithm == CryptoKeyVersionAlgorithm.EC_SIGN_ED25519 && publicKeyFromSpkiPem(key.pem).contentEquals(pubkey)
        } catch (e: Exception) {
            false
        }

    override fun toString(): String = "GcpKmsSigner(address=$address)"

    override fun close() = client.close()
}

private fun defaultClient(http: RemoteHttp): KeyManagementServiceClient =
    try {
        val credentials = GoogleCredentials.getApplicationDefault().createScoped(KeyManagementServiceSettings.getDefaultServiceScopes())
        kmsClient(KmsHttpTransport(http), FixedCredentialsProvider.create(credentials))
    } catch (e: IOException) {
        throw SignerError(SignerErrorCode.REMOTE_API_ERROR, "failed to create KMS client").apply { initCause(e) }
    }

internal fun kmsClient(
    transport: HttpTransport,
    credentials: CredentialsProvider,
    endpoint: String? = null,
): KeyManagementServiceClient {
    val channel = KeyManagementServiceSettings.defaultHttpJsonTransportProviderBuilder().setHttpTransport(transport).build()
    val settings =
        KeyManagementServiceSettings
            .newHttpJsonBuilder()
            .setTransportChannelProvider(channel)
            .setCredentialsProvider(credentials)
    if (endpoint != null) settings.setEndpoint(endpoint)
    return KeyManagementServiceClient.create(settings.build())
}
