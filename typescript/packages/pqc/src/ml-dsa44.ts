import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { SignerErrorCode, throwSignerError } from '@solana/keychain-core';

import { MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN, type PqcSignature } from './types.js';

export function assertMlDsa44PublicKey(bytes: unknown): Uint8Array {
    if (!(bytes instanceof Uint8Array) || bytes.length !== MLDSA44_PUBLIC_KEY_LEN) {
        throwSignerError(SignerErrorCode.INVALID_PUBLIC_KEY, {
            message: `ML-DSA-44 public key must be ${MLDSA44_PUBLIC_KEY_LEN} bytes`,
        });
    }
    return new Uint8Array(bytes);
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

function verifies(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
    try {
        return ml_dsa44.verify(signature, message, publicKey);
    } catch {
        return false;
    }
}

export function mlDsa44Signature(
    provider: string,
    bytes: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
): PqcSignature<'MlDsa44'> {
    if (bytes.length !== MLDSA44_SIGNATURE_LEN) {
        throwSignerError(SignerErrorCode.SIGNING_FAILED, {
            message: `Invalid signature length: expected ${MLDSA44_SIGNATURE_LEN} bytes, got ${bytes.length}`,
        });
    }
    if (!verifies(bytes, message, publicKey)) {
        throwSignerError(SignerErrorCode.SIGNING_FAILED, { message: `${provider} ML-DSA-44 signature did not verify` });
    }
    return { bytes, scheme: 'MlDsa44' };
}
