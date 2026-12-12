"""
VaultTransfer - Cryptographic Envelope Encryption & Key Management Module
Implements AES-256-GCM Envelope Encryption (DEK + KEK key wrapping) and key rotation.
"""
import os
import json
import base64
import hashlib
from datetime import datetime, timezone
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class KeyManagementService:
    """Simulated KMS managing Key Encryption Keys (KEKs) with rotation support."""

    def __init__(self, key_store_path: str = "keys/kms_keys.json"):
        self.key_store_path = key_store_path
        os.makedirs(os.path.dirname(key_store_path), exist_ok=True)
        self.keys = {}
        self.active_kek_id = None
        self._load_or_init()

    def _load_or_init(self):
        if os.path.exists(self.key_store_path):
            with open(self.key_store_path, "r") as f:
                data = json.load(f)
            self.active_kek_id = data["active_kek_id"]
            self.keys = {k: base64.b64decode(v) for k, v in data["keys"].items()}
        else:
            self.rotate_kek("kek_v1")

    def _save(self):
        data = {
            "active_kek_id": self.active_kek_id,
            "keys": {k: base64.b64encode(v).decode("ascii") for k, v in self.keys.items()},
        }
        with open(self.key_store_path, "w") as f:
            json.dump(data, f, indent=2)

    def rotate_kek(self, new_kek_id: str) -> str:
        """Generates a fresh 256-bit KEK using OS CSPRNG and marks it active."""
        self.keys[new_kek_id] = os.urandom(32)  # 256-bit AES key
        self.active_kek_id = new_kek_id
        self._save()
        return new_kek_id

    def wrap_dek(self, dek: bytes, aad: bytes) -> dict:
        """Wraps a per-file Data Encryption Key (DEK) using the active KEK (AES-256-GCM)."""
        kek = self.keys[self.active_kek_id]
        nonce = os.urandom(12)
        wrapped_dek = AESGCM(kek).encrypt(nonce, dek, aad)
        return {
            "kek_id": self.active_kek_id,
            "wrap_nonce": base64.b64encode(nonce).decode("ascii"),
            "wrapped_dek": base64.b64encode(wrapped_dek).decode("ascii"),
        }

    def unwrap_dek(self, wrap_meta: dict, aad: bytes) -> bytes:
        """Unwraps a per-file DEK using the KEK referenced in metadata."""
        kek_id = wrap_meta["kek_id"]
        if kek_id not in self.keys:
            raise ValueError(f"Unknown KEK ID: {kek_id}")
        kek = self.keys[kek_id]
        nonce = base64.b64decode(wrap_meta["wrap_nonce"])
        wrapped_dek = base64.b64decode(wrap_meta["wrapped_dek"])
        return AESGCM(kek).decrypt(nonce, wrapped_dek, aad)


class EnvelopeVault:
    """Encrypts and decrypts transferred files using AES-256-GCM envelope encryption."""

    def __init__(self, kms: KeyManagementService, storage_dir: str = "storage"):
        self.kms = kms
        self.storage_dir = storage_dir
        os.makedirs(storage_dir, exist_ok=True)

    def encrypt_and_store(self, file_id: str, filename: str, owner: str, plaintext: bytes) -> dict:
        """
        Generates a unique 256-bit DEK per file, encrypts the file with AES-256-GCM
        binding file_id|filename|owner as Associated Authenticated Data (AAD),
        and wraps the DEK with the active KEK.
        """
        dek = os.urandom(32)
        nonce = os.urandom(12)
        aad = f"{file_id}|{filename}|{owner}".encode("utf-8")

        ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
        wrap_meta = self.kms.wrap_dek(dek, aad)
        sha256_plain = hashlib.sha256(plaintext).hexdigest()

        envelope = {
            "file_id": file_id,
            "filename": filename,
            "owner": owner,
            "algorithm": "AES-256-GCM",
            "plaintext_sha256": sha256_plain,
            "file_nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            "key_wrap": wrap_meta,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

        out_path = os.path.join(self.storage_dir, f"{file_id}.vault.json")
        with open(out_path, "w") as f:
            json.dump(envelope, f, indent=2)
        return envelope

    def load_and_decrypt(self, file_id: str) -> bytes:
        """Loads an encrypted envelope, unwraps its DEK, and verifies GCM tag + SHA-256."""
        path = os.path.join(self.storage_dir, f"{file_id}.vault.json")
        if not os.path.exists(path):
            raise FileNotFoundError(f"Vault object {file_id} not found")

        with open(path, "r") as f:
            envelope = json.load(f)

        aad = f"{envelope['file_id']}|{envelope['filename']}|{envelope['owner']}".encode("utf-8")
        dek = self.kms.unwrap_dek(envelope["key_wrap"], aad)
        nonce = base64.b64decode(envelope["file_nonce"])
        ciphertext = base64.b64decode(envelope["ciphertext"])

        # Raises cryptography.exceptions.InvalidTag if ciphertext or AAD was tampered
        plaintext = AESGCM(dek).decrypt(nonce, ciphertext, aad)

        if hashlib.sha256(plaintext).hexdigest() != envelope["plaintext_sha256"]:
            raise ValueError("Plaintext SHA-256 integrity mismatch")
        return plaintext
