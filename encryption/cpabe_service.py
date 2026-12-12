"""Genuine BSW07 Ciphertext-Policy Attribute-Based Encryption service."""

import os
import threading
from charm.adapters.abenc_adapt_hybrid import HybridABEnc
from charm.core.engine.util import bytesToObject, objectToBytes
from charm.schemes.abenc.abenc_bsw07 import CPabe_BSW07
from charm.toolbox.pairinggroup import GT, PairingGroup


class PolicyMismatchError(Exception):
    """Raised when a user's CP-ABE attributes do not satisfy the access policy."""


class CPABEService:
    """Manages BN254 pairing group, BSW07 master parameters, user keys, and ABE operations."""

    def __init__(self, key_folder: str = "keys", pairing_group: str = "BN254") -> None:
        self.key_folder = os.path.abspath(key_folder)
        self.user_keys_folder = os.path.join(self.key_folder, "users")
        self.param_file = os.path.join(self.key_folder, "abe_parameters.bin")
        self.pairing_group_name = pairing_group
        self._lock = threading.RLock()

        os.makedirs(self.key_folder, mode=0o700, exist_ok=True)
        os.makedirs(self.user_keys_folder, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.key_folder, 0o700)
            os.chmod(self.user_keys_folder, 0o700)
        except OSError:
            pass

        self.group = PairingGroup(pairing_group)
        self.cpabe = CPabe_BSW07(self.group)
        self.hybrid = HybridABEnc(self.cpabe, self.group)
        self.pk, self.mk = self._load_or_init_parameters()

    def _load_or_init_parameters(self):
        with self._lock:
            if os.path.exists(self.param_file):
                with open(self.param_file, "rb") as f:
                    parameters = bytesToObject(f.read(), self.group)
                return parameters["pk"], parameters["mk"]

            pk, mk = self.hybrid.setup()
            serialized = objectToBytes({"pk": pk, "mk": mk}, self.group)
            with open(self.param_file, "wb") as f:
                f.write(serialized)
            try:
                os.chmod(self.param_file, 0o600)
            except OSError:
                pass
            return pk, mk

    def random_gt_secret(self):
        """Generate a random element in pairing target group GT."""
        with self._lock:
            return self.group.random(GT)

    def normalize_attributes(self, attributes: list[str]) -> list[str]:
        """Deduplicate and uppercase attribute tokens as expected by BSW07."""
        seen = set()
        normalized = []
        for attr in attributes:
            token = str(attr).strip().upper()
            if token and token not in seen:
                seen.add(token)
                normalized.append(token)
        return normalized

    def keygen(self, attributes: list[str]):
        """Generate a BSW07 CP-ABE secret key for an attribute set."""
        norm_attrs = self.normalize_attributes(attributes)
        if not norm_attrs:
            raise ValueError("Cannot generate CP-ABE key for an empty attribute set.")
        with self._lock:
            return self.cpabe.keygen(self.pk, self.mk, norm_attrs)

    def _user_key_path(self, user_id: int) -> str:
        return os.path.join(self.user_keys_folder, f"user_{int(user_id)}.sk")

    def save_user_key(self, user_id: int, secret_key) -> str:
        """Persist serialized user CP-ABE secret key with restricted permissions."""
        path = self._user_key_path(user_id)
        with self._lock:
            data = objectToBytes(secret_key, self.group)
        with open(path, "wb") as f:
            f.write(data)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return path

    def regenerate_user_key(self, user_id: int, attributes: list[str]):
        """Generate and persist a fresh CP-ABE secret key for a user."""
        sk = self.keygen(attributes)
        self.save_user_key(user_id, sk)
        return sk

    def get_or_create_user_key(self, user_id: int | None, attributes: list[str]):
        """Load persisted user secret key if its attributes match, else regenerate it."""
        if user_id is None:
            return self.keygen(attributes)

        path = self._user_key_path(user_id)
        norm_attrs = set(self.normalize_attributes(attributes))
        if os.path.isfile(path):
            try:
                with open(path, "rb") as f:
                    sk = bytesToObject(f.read(), self.group)
                stored_attrs = set(sk.get("S", [])) if isinstance(sk, dict) else set()
                if stored_attrs == norm_attrs:
                    return sk
            except Exception:
                pass
        return self.regenerate_user_key(user_id, list(norm_attrs))

    def encrypt_gt(self, abe_secret, policy: str):
        """Encrypt a GT element under a boolean CP-ABE policy."""
        with self._lock:
            ciphertext = self.cpabe.encrypt(self.pk, abe_secret, policy)
        if not isinstance(ciphertext, dict) or "C_tilde" not in ciphertext:
            raise RuntimeError(
                f"CP-ABE encryption failed for policy '{policy}'. "
                "Verify Charm-Crypto policy parser compatibility."
            )
        return ciphertext

    def decrypt_gt(self, secret_key, abe_ciphertext):
        """Recover a GT element; raises PolicyMismatchError if unsatisfied."""
        with self._lock:
            result = self.cpabe.decrypt(self.pk, secret_key, abe_ciphertext)
        if result is False or result is None:
            raise PolicyMismatchError(
                "User attributes do not satisfy the document access policy."
            )
        return result

    def serialize(self, obj) -> bytes:
        with self._lock:
            return objectToBytes(obj, self.group)

    def deserialize(self, data: bytes):
        with self._lock:
            return bytesToObject(data, self.group)


_service_cache: dict[tuple[str, str], CPABEService] = {}
_cache_lock = threading.Lock()


def get_cpabe_service(key_folder: str = "keys", pairing_group: str = "BN254") -> CPABEService:
    """Return cached CPABEService per (key_folder, pairing_group)."""
    resolved = os.path.abspath(key_folder)
    cache_key = (resolved, pairing_group)
    with _cache_lock:
        if cache_key not in _service_cache:
            _service_cache[cache_key] = CPABEService(
                key_folder=resolved,
                pairing_group=pairing_group,
            )
        return _service_cache[cache_key]
