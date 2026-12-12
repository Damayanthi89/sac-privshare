"""Hybrid encryption orchestrator combining BSW07 CP-ABE and AES-256-GCM."""

import base64
from dataclasses import dataclass
from encryption.aes_gcm_service import (
    DecryptionVerificationError,
    decrypt_file_bytes,
    derive_aes_key,
    encrypt_file_bytes,
)
from encryption.cpabe_service import CPABEService, get_cpabe_service


@dataclass
class EncryptedBundle:
    """Serialized encrypted package and metadata for database storage."""

    package_bytes: bytes
    abe_ciphertext_b64: str
    policy: str
    scheme: str = "BSW07-BN254"
    kdf: str = "SHA-256"


class HybridEncryptionService:
    """Encrypts and decrypts documents using BSW07 CP-ABE + AES-256-GCM."""

    def __init__(self, cpabe_service: CPABEService) -> None:
        self.cpabe = cpabe_service

    def encrypt_document(self, file_bytes: bytes, policy: str) -> EncryptedBundle:
        """Encrypt file_bytes with a fresh random GT key protected by BSW07 CP-ABE."""
        abe_secret = self.cpabe.random_gt_secret()
        abe_ciphertext = self.cpabe.encrypt_gt(abe_secret, policy)
        aes_key = derive_aes_key(abe_secret, self.cpabe.group)

        nonce, ciphertext = encrypt_file_bytes(file_bytes, aes_key)

        encrypted_package = {
            "abe": abe_ciphertext,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }
        package_bytes = self.cpabe.serialize(encrypted_package)
        abe_ct_b64 = base64.b64encode(self.cpabe.serialize(abe_ciphertext)).decode("ascii")

        return EncryptedBundle(
            package_bytes=package_bytes,
            abe_ciphertext_b64=abe_ct_b64,
            policy=policy,
        )

    def decrypt_document(
        self,
        package_bytes: bytes,
        user_attributes: list[str],
        user_id: int | None = None,
    ) -> bytes:
        """Decrypt an encrypted document bundle for a user's CP-ABE attributes."""
        try:
            encrypted_package = self.cpabe.deserialize(package_bytes)
        except Exception as exc:
            raise DecryptionVerificationError(
                "Encrypted package is corrupted or unreadable."
            ) from exc

        if not isinstance(encrypted_package, dict) or not {
            "abe",
            "nonce",
            "ciphertext",
        }.issubset(encrypted_package.keys()):
            raise DecryptionVerificationError("Malformed encrypted package structure.")

        user_sk = self.cpabe.get_or_create_user_key(user_id, user_attributes)
        abe_secret = self.cpabe.decrypt_gt(user_sk, encrypted_package["abe"])
        aes_key = derive_aes_key(abe_secret, self.cpabe.group)

        try:
            nonce = base64.b64decode(encrypted_package["nonce"])
            ciphertext = base64.b64decode(encrypted_package["ciphertext"])
        except Exception as exc:
            raise DecryptionVerificationError("Invalid base64 payload encoding.") from exc

        return decrypt_file_bytes(nonce, ciphertext, aes_key)


def get_hybrid_service(
    key_folder: str = "keys",
    pairing_group: str = "BN254",
) -> HybridEncryptionService:
    """Create a HybridEncryptionService backed by the cached CPABEService."""
    return HybridEncryptionService(
        get_cpabe_service(key_folder=key_folder, pairing_group=pairing_group)
    )
