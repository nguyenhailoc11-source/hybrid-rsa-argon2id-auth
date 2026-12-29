"""
Production Cryptographic Primitives: RSA-OAEP + Argon2id + AES-256-GCM.

Preserves the exact Argon2id memory-hard configuration from the VNU-HUS research prototype:
    time_cost=3, memory_cost=65536 (64 MiB), parallelism=4, hash_len=32, salt_len=16
"""

import os
from typing import Tuple

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


# Memory-hard Argon2id parameter profile (~50-55 ms per verification on 4-core CPU)
DEFAULT_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB RAM block resistance against GPU/ASIC cracking
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


def hash_password(password: str, hasher: PasswordHasher = DEFAULT_HASHER) -> str:
    """Hash a plaintext password using Argon2id with a fresh 16-byte cryptographic salt."""
    return hasher.hash(password)


def verify_password(hashed_pw: str, password: str, hasher: PasswordHasher = DEFAULT_HASHER) -> bool:
    """Constant-time Argon2id password verification."""
    try:
        return bool(hasher.verify(hashed_pw, password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def generate_rsa_keys(key_size: int = 2048):
    """Generate an RSA private/public keypair (supports 1024-bit lab benchmark & 2048-bit standard)."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )
    return private_key, private_key.public_key()


def export_public_key_pem(public_key) -> str:
    """Serialize RSA public key to PEM format for client distribution."""
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem.decode("utf-8")


def rsa_encrypt(public_key, data: bytes) -> bytes:
    """Encrypt credential bytes in transit using RSA-OAEP (SHA-256 + MGF1)."""
    return public_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_decrypt(private_key, ciphertext: bytes) -> bytes:
    """Decrypt RSA-OAEP credential payload on the authentication server."""
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def aes_encrypt(key: bytes, plaintext: bytes) -> Tuple[bytes, bytes, bytes]:
    """Authenticated symmetric session encryption via AES-256-GCM."""
    iv = os.urandom(12)
    encryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(iv),
        backend=default_backend(),
    ).encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    return iv, ciphertext, encryptor.tag


def aes_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    """Authenticated symmetric session decryption via AES-256-GCM."""
    decryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(iv, tag),
        backend=default_backend(),
    ).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()
