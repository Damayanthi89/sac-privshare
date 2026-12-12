"""AES-256-GCM authenticated encryption and SHA-256 key derivation."""

import hashlib
import os
from charm.core.engine.util import objectToBytes
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class DecryptionVerificationError(Exception):
    """Raised when AES-256-GCM authentication tag verification or decryption fails."""


def derive_aes_key(abe_secret, group) -> bytes:
    """Derive a 256-bit AES key from a BN254 GT element using SHA-256."""
    if abe_secret is None or abe_secret is False:
        raise DecryptionVerificationError("Invalid ABE secret material.")
    serialized_secret = objectToBytes(abe_secret, group)
    return hashlib.sha256(serialized_secret).digest()


def encrypt_file_bytes(
    plaintext: bytes,
    aes_key: bytes,
    associated_data: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Encrypt bytes using AES-256-GCM with a cryptographically random 96-bit nonce."""
    if len(aes_key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, associated_data)
    return nonce, ciphertext


def decrypt_file_bytes(
    nonce: bytes,
    ciphertext: bytes,
    aes_key: bytes,
    associated_data: bytes | None = None,
) -> bytes:
    """Verify AES-256-GCM tag and decrypt bytes."""
    if len(aes_key) != 32:
        raise DecryptionVerificationError("Invalid AES key length.")
    try:
        return AESGCM(aes_key).decrypt(nonce, ciphertext, associated_data)
    except (InvalidTag, ValueError, TypeError) as exc:
        raise DecryptionVerificationError(
            "AES-256-GCM authentication tag verification failed."
        ) from exc
