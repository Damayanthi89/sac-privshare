"""Cryptographic tests for BSW07 CP-ABE + AES-256-GCM hybrid encryption."""

import base64
import os

from encryption.aes_gcm_service import (
    DecryptionVerificationError,
    decrypt_file_bytes,
    derive_aes_key,
    encrypt_file_bytes,
)
from encryption.cpabe_service import CPABEService, PolicyMismatchError, _service_cache
from encryption.hybrid_service import HybridEncryptionService


def test_01_bsw07_setup_succeeds(tmp_path):
    key_dir = str(tmp_path / "keys")
    cpabe = CPABEService(key_folder=key_dir, pairing_group="BN254")
    assert cpabe.pk is not None
    assert cpabe.mk is not None
    assert os.path.isfile(os.path.join(key_dir, "abe_parameters.bin"))


def test_02_user_key_generation_succeeds(tmp_path):
    cpabe = CPABEService(key_folder=str(tmp_path / "keys"), pairing_group="BN254")
    sk = cpabe.regenerate_user_key(42, ["ORGANIZATION_A", "DEPARTMENT_CSE", "ROLE_FACULTY"])
    assert sk is not None
    assert set(sk["S"]) == {"ORGANIZATION_A", "DEPARTMENT_CSE", "ROLE_FACULTY"}
    assert os.path.isfile(str(tmp_path / "keys" / "users" / "user_42.sk"))


def test_03_aes_256_gcm_encryption_succeeds(tmp_path):
    cpabe = CPABEService(key_folder=str(tmp_path / "keys"), pairing_group="BN254")
    gt_secret = cpabe.random_gt_secret()
    aes_key = derive_aes_key(gt_secret, cpabe.group)
    assert len(aes_key) == 32

    plaintext = b"PrivShare confidential academic dataset"
    nonce, ciphertext = encrypt_file_bytes(plaintext, aes_key)
    assert len(nonce) == 12
    assert ciphertext != plaintext
    assert decrypt_file_bytes(nonce, ciphertext, aes_key) == plaintext


def test_04_cpabe_key_protection_succeeds(tmp_path):
    cpabe = CPABEService(key_folder=str(tmp_path / "keys"), pairing_group="BN254")
    gt_secret = cpabe.random_gt_secret()
    ct = cpabe.encrypt_gt(gt_secret, "organization_a and department_cse and role_faculty")
    sk = cpabe.keygen(["ORGANIZATION_A", "DEPARTMENT_CSE", "ROLE_FACULTY"])
    recovered = cpabe.decrypt_gt(sk, ct)
    assert recovered == gt_secret


def test_05_authorized_user_decrypts_successfully(tmp_path):
    cpabe = CPABEService(key_folder=str(tmp_path / "keys"), pairing_group="BN254")
    hybrid = HybridEncryptionService(cpabe)

    data = b"Confidential exam paper PDF payload"
    policy = "(organization_a and department_cse) and (role_faculty or designation_hod)"
    bundle = hybrid.encrypt_document(data, policy)

    decrypted = hybrid.decrypt_document(
        bundle.package_bytes,
        user_attributes=["ORGANIZATION_A", "DEPARTMENT_CSE", "DESIGNATION_HOD"],
        user_id=7,
    )
    assert decrypted == data


def test_06_unauthorized_user_cannot_decrypt(tmp_path):
    cpabe = CPABEService(key_folder=str(tmp_path / "keys"), pairing_group="BN254")
    hybrid = HybridEncryptionService(cpabe)

    bundle = hybrid.encrypt_document(
        b"Faculty-only syllabus",
        "organization_a and department_cse and role_faculty",
    )

    try:
        hybrid.decrypt_document(
            bundle.package_bytes,
            user_attributes=["ORGANIZATION_A", "DEPARTMENT_CSE", "ROLE_STUDENT"],
            user_id=8,
        )
        assert False, "Expected PolicyMismatchError for unauthorized student attributes"
    except PolicyMismatchError:
        pass


def test_07_modified_ciphertext_fails_authentication(tmp_path):
    cpabe = CPABEService(key_folder=str(tmp_path / "keys"), pairing_group="BN254")
    hybrid = HybridEncryptionService(cpabe)

    bundle = hybrid.encrypt_document(
        b"Tamper sensitive grades",
        "organization_a and department_cse and role_faculty",
    )
    pkg = cpabe.deserialize(bundle.package_bytes)
    raw_ct = bytearray(base64.b64decode(pkg["ciphertext"]))
    raw_ct[0] ^= 0xFF
    pkg["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    tampered_bytes = cpabe.serialize(pkg)

    try:
        hybrid.decrypt_document(
            tampered_bytes,
            user_attributes=["ORGANIZATION_A", "DEPARTMENT_CSE", "ROLE_FACULTY"],
            user_id=9,
        )
        assert False, "Expected DecryptionVerificationError on tampered ciphertext"
    except DecryptionVerificationError:
        pass


def test_08_wrong_aes_key_fails_decryption():
    key1 = os.urandom(32)
    key2 = os.urandom(32)
    nonce, ct = encrypt_file_bytes(b"Secret payload", key1)
    try:
        decrypt_file_bytes(nonce, ct, key2)
        assert False, "Expected DecryptionVerificationError for wrong AES key"
    except DecryptionVerificationError:
        pass


def test_09_serialization_and_deserialization_work(tmp_path):
    cpabe = CPABEService(key_folder=str(tmp_path / "keys"), pairing_group="BN254")
    gt_secret = cpabe.random_gt_secret()
    ct = cpabe.encrypt_gt(gt_secret, "organization_a and role_faculty")
    serialized = cpabe.serialize(ct)
    deserialized = cpabe.deserialize(serialized)

    sk = cpabe.keygen(["ORGANIZATION_A", "ROLE_FACULTY"])
    assert cpabe.decrypt_gt(sk, deserialized) == gt_secret


def test_10_decryption_works_after_application_restart(tmp_path):
    key_dir = str(tmp_path / "keys")
    cpabe1 = CPABEService(key_folder=key_dir, pairing_group="BN254")
    hybrid1 = HybridEncryptionService(cpabe1)

    secret_data = b"Persistent across server restarts"
    bundle = hybrid1.encrypt_document(
        secret_data,
        "organization_a and department_cse and role_faculty",
    )
    cpabe1.regenerate_user_key(101, ["ORGANIZATION_A", "DEPARTMENT_CSE", "ROLE_FACULTY"])

    _service_cache.clear()
    cpabe2 = CPABEService(key_folder=key_dir, pairing_group="BN254")
    hybrid2 = HybridEncryptionService(cpabe2)

    recovered = hybrid2.decrypt_document(
        bundle.package_bytes,
        user_attributes=["ORGANIZATION_A", "DEPARTMENT_CSE", "ROLE_FACULTY"],
        user_id=101,
    )
    assert recovered == secret_data


def test_11_encrypt_gt_guards_against_none_ciphertext(tmp_path, monkeypatch):
    cpabe = CPABEService(key_folder=str(tmp_path / "keys"), pairing_group="BN254")
    gt_secret = cpabe.random_gt_secret()
    monkeypatch.setattr(cpabe.cpabe, "encrypt", lambda *_args, **_kwargs: None)
    try:
        cpabe.encrypt_gt(gt_secret, "organization_a and role_faculty")
        assert False, "Expected RuntimeError when CPabe_BSW07.encrypt returns None"
    except RuntimeError as exc:
        assert "CP-ABE encryption failed" in str(exc)
