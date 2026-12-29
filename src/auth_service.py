"""
Defense-in-Depth Student Authentication Service (Hybrid RSA + Argon2id).

Pipeline:
1. Client encrypts plaintext password with Server's RSA Public Key (securing transit).
2. Server decrypts RSA ciphertext in volatile memory using its RSA Private Key.
3. Registration: Server hashes password via salted Argon2id and stores ONLY the Argon2id hash.
4. Login: Server verifies decrypted password against stored Argon2id hash (never storing RSA ciphertext).
"""

import base64
import time
from typing import Dict, Tuple

from .crypto_engine import (
    DEFAULT_HASHER,
    export_public_key_pem,
    generate_rsa_keys,
    hash_password,
    rsa_decrypt,
    rsa_encrypt,
    verify_password,
)


class StudentAuthService:
    """In-memory / SQLite-compatible Hybrid Cryptographic Authentication Engine."""

    def __init__(self, rsa_key_size: int = 2048) -> None:
        self._private_key, self.public_key = generate_rsa_keys(key_size=rsa_key_size)
        self._hasher = DEFAULT_HASHER
        # Simulated Student Database: student_id -> argon2id_encoded_hash (includes random 16B salt)
        self.user_store: Dict[str, str] = {}

    def get_public_key_pem(self) -> str:
        return export_public_key_pem(self.public_key)

    def client_encrypt_password(self, plaintext_password: str) -> str:
        """Simulate client-side RSA-OAEP encryption returning a Base64 transport payload."""
        ct = rsa_encrypt(self.public_key, plaintext_password.encode("utf-8"))
        return base64.b64encode(ct).decode("ascii")

    def register_encrypted(self, student_id: str, encrypted_b64: str) -> Tuple[bool, str, float]:
        """Decrypt RSA transport payload and persist salted Argon2id digest."""
        t0 = time.perf_counter()
        if not student_id or not encrypted_b64:
            return False, "Missing student_id or encrypted payload.", 0.0
        if student_id in self.user_store:
            return False, f"Student '{student_id}' is already registered.", 0.0

        ciphertext = base64.b64decode(encrypted_b64)
        password = rsa_decrypt(self._private_key, ciphertext).decode("utf-8")
        argon2_digest = hash_password(password, self._hasher)
        self.user_store[student_id] = argon2_digest
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return True, "Registration successful (stored salted Argon2id digest only).", latency_ms

    def authenticate_encrypted(self, student_id: str, encrypted_b64: str) -> Tuple[bool, str, float]:
        """Decrypt RSA transport payload and verify against stored Argon2id digest."""
        t0 = time.perf_counter()
        stored_hash = self.user_store.get(student_id)
        if stored_hash is None:
            return False, "Invalid student ID or password.", (time.perf_counter() - t0) * 1000.0

        ciphertext = base64.b64decode(encrypted_b64)
        password = rsa_decrypt(self._private_key, ciphertext).decode("utf-8")
        ok = verify_password(stored_hash, password, self._hasher)
        latency_ms = (time.perf_counter() - t0) * 1000.0

        if ok:
            return True, "Authentication verified via Hybrid RSA + Argon2id.", latency_ms
        return False, "Invalid student ID or password.", latency_ms
