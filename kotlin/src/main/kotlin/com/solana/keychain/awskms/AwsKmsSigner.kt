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
import software.amazon.awssdk.regions.Region
import software.amazon.awssdk.services.kms.KmsClient
import software.amazon.awssdk.services.kms.model.KeySpec
import software.amazon.awssdk.services.kms.model.KeyUsageType
import software.amazon.awssdk.services.kms.model.MessageType
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec
import java.time.Duration

class AwsKmsSigner(
    val keyId: String,
    publicKey: String,
    region: String? = null,
    connectTimeout: Duration = Duration.ZERO,
    requestTimeout: Duration = Duration.ZERO,
    client: KmsClient? = null,
) : TransactionSigner,
    AutoCloseable {
    private val pubkey =
        Base58.decode(publicKey)?.let(::publicKeyFromRawEd25519)
            ?: throw SignerError(SignerErrorCode.INVALID_PUBLIC_KEY, "invalid public key")
    override val address: String = Base58.encode(pubkey)
    private val owned = client == null
    private val client = client ?: defaultClient(region, connectTimeout, requestTimeout)

    override fun signMessage(message: ByteArray): ByteArray {
        val response =
            try {
                client.sign {
                    it
                        .keyId(keyId)
                        .message(SdkBytes.fromByteArray(message))
                        .messageType(MessageType.RAW)
                        .signingAlgorithm(SigningAlgorithmSpec.ED25519_SHA_512)
                }
            } catch (e: Exception) {
                throw generateSequence<Throwable>(e) { it.cause }.filterIsInstance<SignerError>().firstOrNull()
                    ?: SignerError(SignerErrorCode.REMOTE_API_ERROR, "aws kms sign operation failed", e)
            }
        val raw = response.signature()?.asByteArray()
        if (raw == null || raw.isEmpty()) throw SignerError(SignerErrorCode.SIGNING_FAILED, "no signature in aws kms response")
        return signatureFromBytes(raw, "aws kms").also { verifySignature(pubkey, message, it) }
    }

    override fun signTransaction(transaction: ByteArray): SignedTransaction = signWireTransaction(transaction, pubkey, ::signMessage)

    override fun isAvailable(): Boolean =
        try {
            val metadata = client.describeKey { it.keyId(keyId) }.keyMetadata()
            metadata != null &&
                metadata.keySpec() == KeySpec.ECC_NIST_EDWARDS25519 &&
                metadata.enabled() == true &&
                metadata.keyUsage() == KeyUsageType.SIGN_VERIFY &&
                client
                    .getPublicKey { it.keyId(keyId) }
                    .publicKey()
                    ?.let { publicKeyFromSpkiDer(it.asByteArray()) }
                    ?.contentEquals(pubkey) == true
        } catch (e: Exception) {
            false
        }

    override fun close() {
        if (owned) client.close()
    }

    override fun toString(): String = "AwsKmsSigner(address=$address)"
}

private fun defaultClient(
    region: String?,
    connectTimeout: Duration,
    requestTimeout: Duration,
): KmsClient =
    try {
        val builder = KmsClient.builder().httpClient(KmsHttpClient(RemoteHttp(connectTimeout, requestTimeout)))
        if (!region.isNullOrEmpty()) builder.region(Region.of(region))
        builder.build()
    } catch (e: RuntimeException) {
        throw SignerError(SignerErrorCode.CONFIG_ERROR, "failed to load aws configuration", e)
    }
