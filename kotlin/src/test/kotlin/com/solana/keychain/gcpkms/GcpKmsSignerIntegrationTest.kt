package com.solana.keychain.gcpkms

import com.solana.keychain.Base58
import com.solana.keychain.verifyEd25519
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertTrue
import kotlin.test.fail

private fun requireEnv(key: String): String =
    System.getenv(key)?.trim()?.takeIf { it.isNotEmpty() } ?: fail("$key must be set for integration tests")

private fun integrationSigner() = GcpKmsSigner(requireEnv("GCP_KMS_KEY_NAME"), requireEnv("GCP_KMS_SIGNER_PUBKEY"))

private fun testMessage(pubkey: ByteArray) = byteArrayOf(1, 0, 0, 1) + pubkey + ByteArray(32) + byteArrayOf(0)

@EnabledIfEnvironmentVariable(named = "GCP_KMS_KEY_NAME", matches = ".+")
class GcpKmsSignerIntegrationTest {
    @Test
    fun `sign message`() {
        integrationSigner().use { signer ->
            val pubkey = Base58.decode(signer.address) ?: fail("address is not base58")
            val message = testMessage(pubkey)
            assertTrue(verifyEd25519(pubkey, message, signer.signMessage(message)))
        }
    }

    @Test
    fun `sign transaction`() {
        integrationSigner().use { signer ->
            val pubkey = Base58.decode(signer.address) ?: fail("address is not base58")
            val message = testMessage(pubkey)
            val signed = signer.signTransaction(byteArrayOf(0) + message)
            assertTrue(verifyEd25519(pubkey, message, signed.signature))
            assertContentEquals(byteArrayOf(1) + signed.signature + message, Base64.getDecoder().decode(signed.encodedTransaction))
        }
    }

    @Test
    fun `is available`() {
        integrationSigner().use { assertTrue(it.isAvailable()) }
    }
}
