package com.solana.keychain.gcpkms

import com.solana.keychain.Base58
import com.solana.keychain.verifyEd25519
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

private fun integrationSigner() = GcpKmsSigner(System.getenv("GCP_KMS_KEY_NAME"), System.getenv("GCP_KMS_SIGNER_PUBKEY"))

private fun GcpKmsSigner.pubkey() = assertNotNull(Base58.decode(address))

private fun GcpKmsSigner.message() = byteArrayOf(1, 0, 0, 1) + pubkey() + ByteArray(32) + byteArrayOf(0)

@Tag("integration")
@EnabledIfEnvironmentVariable(named = "GCP_KMS_KEY_NAME", matches = ".+")
@EnabledIfEnvironmentVariable(named = "GCP_KMS_SIGNER_PUBKEY", matches = ".+")
class GcpKmsSignerIntegrationTest {
    @Test
    fun `sign message`() {
        val signer = integrationSigner()
        val message = signer.message()
        assertTrue(verifyEd25519(signer.pubkey(), message, signer.signMessage(message)))
    }

    @Test
    fun `sign transaction`() {
        val signer = integrationSigner()
        val message = signer.message()
        val signed = signer.signTransaction(byteArrayOf(1) + ByteArray(64) + message)
        assertTrue(verifyEd25519(signer.pubkey(), message, signed.signature))
        assertTrue(signed.isComplete)
        assertContentEquals(byteArrayOf(1) + signed.signature + message, Base64.getDecoder().decode(signed.encodedTransaction))
    }

    @Test
    fun `is available`() {
        assertTrue(integrationSigner().isAvailable())
    }
}
