package com.solana.keychain.awskms

import com.solana.keychain.Base58
import com.solana.keychain.verifyEd25519
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

private fun integrationSigner() =
    AwsKmsSigner(System.getenv("AWS_KMS_KEY_ID"), System.getenv("AWS_KMS_SIGNER_PUBKEY"), System.getenv("AWS_KMS_REGION"))

private fun AwsKmsSigner.pubkey() = assertNotNull(Base58.decode(address))

private fun AwsKmsSigner.message() = byteArrayOf(1, 0, 0, 1) + pubkey() + ByteArray(32) + byteArrayOf(0)

@Tag("integration")
@EnabledIfEnvironmentVariable(named = "AWS_KMS_KEY_ID", matches = ".+")
@EnabledIfEnvironmentVariable(named = "AWS_KMS_SIGNER_PUBKEY", matches = ".+")
class AwsKmsSignerIntegrationTest {
    @Test
    fun `sign message`() {
        integrationSigner().use { signer ->
            val message = signer.message()
            assertTrue(verifyEd25519(signer.pubkey(), message, signer.signMessage(message)))
        }
    }

    @Test
    fun `sign transaction`() {
        integrationSigner().use { signer ->
            val message = signer.message()
            val signed = signer.signTransaction(byteArrayOf(1) + ByteArray(64) + message)
            assertTrue(verifyEd25519(signer.pubkey(), message, signed.signature))
            assertTrue(signed.isComplete)
            assertContentEquals(byteArrayOf(1) + signed.signature + message, Base64.getDecoder().decode(signed.encodedTransaction))
        }
    }

    @Test
    fun `is available`() {
        integrationSigner().use { assertTrue(it.isAvailable()) }
    }
}
