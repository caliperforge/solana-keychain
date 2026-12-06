package com.solana.keychain.awskms

import com.solana.keychain.Base58
import com.solana.keychain.RemoteHttp
import com.solana.keychain.SignedTransaction
import com.solana.keychain.SignerError
import com.solana.keychain.SignerErrorCode
import com.solana.keychain.TransactionSigner
import com.solana.keychain.publicKeyFromRawEd25519
import com.solana.keychain.publicKeyFromSpkiDer
import com.solana.keychain.signWireTransaction
import com.solana.keychain.signatureFromBytes
import com.solana.keychain.verifySignature
import software.amazon.awssdk.core.SdkBytes
import software.amazon.awssdk.core.exception.SdkClientException
import software.amazon.awssdk.core.exception.SdkException
import software.amazon.awssdk.regions.Region
import software.amazon.awssdk.services.kms.KmsClient
import software.amazon.awssdk.services.kms.model.DescribeKeyRequest
import software.amazon.awssdk.services.kms.model.GetPublicKeyRequest
import software.amazon.awssdk.services.kms.model.SignRequest

class AwsKmsSigner(
    private val keyId: String,
    publicKey: String,
    region: String? = null,
    http: RemoteHttp = RemoteHttp(),
    client: KmsClient? = null,
) : TransactionSigner,
    AutoCloseable {
    private val pubkey =
        Base58.decode(publicKey)?.let(::publicKeyFromRawEd25519)
            ?: throw SignerError(SignerErrorCode.INVALID_PUBLIC_KEY, "invalid public key")
    override val address: String = Base58.encode(pubkey)
    private val client = client ?: defaultClient(http, region)

    override fun signMessage(message: ByteArray): ByteArray {
        val request =
            SignRequest
                .builder()
                .keyId(keyId)
                .message(SdkBytes.fromByteArray(message))
                .messageType("RAW")
                .signingAlgorithm("ED25519_SHA_512")
                .build()
        val response =
            try {
                client.sign(request)
            } catch (e: SdkException) {
                throw generateSequence<Throwable>(e) { it.cause }.filterIsInstance<SignerError>().firstOrNull()
                    ?: SignerError(SignerErrorCode.REMOTE_API_ERROR, "aws kms sign operation failed").apply { initCause(e) }
            }
        val raw = response.signature()?.asByteArray()
        if (raw == null || raw.isEmpty()) {
            throw SignerError(SignerErrorCode.SIGNING_FAILED, "no signature in aws kms response")
        }
        return signatureFromBytes(raw, "aws kms").also { verifySignature(pubkey, message, it) }
    }

    override fun signTransaction(transaction: ByteArray): SignedTransaction = signWireTransaction(transaction, pubkey, ::signMessage)

    override fun isAvailable(): Boolean =
        try {
            val metadata = client.describeKey(DescribeKeyRequest.builder().keyId(keyId).build()).keyMetadata()
            metadata != null &&
                metadata.keySpecAsString() == "ECC_NIST_EDWARDS25519" &&
                metadata.enabled() == true &&
                metadata.keyUsageAsString() == "SIGN_VERIFY" &&
                client
                    .getPublicKey(GetPublicKeyRequest.builder().keyId(keyId).build())
                    .publicKey()
                    ?.asByteArray()
                    ?.let(::publicKeyFromSpkiDer)
                    .contentEquals(pubkey)
        } catch (e: Exception) {
            false
        }

    override fun toString(): String = "AwsKmsSigner(address=$address)"

    override fun close() = client.close()
}

private fun defaultClient(
    http: RemoteHttp,
    region: String?,
): KmsClient =
    try {
        val builder = KmsClient.builder().httpClient(KmsHttpClient(http))
        if (!region.isNullOrEmpty()) builder.region(Region.of(region))
        builder.build()
    } catch (e: SdkClientException) {
        throw SignerError(SignerErrorCode.CONFIG_ERROR, "failed to load aws configuration").apply { initCause(e) }
    }
