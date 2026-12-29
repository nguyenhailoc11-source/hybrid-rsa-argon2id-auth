"""Hybrid RSA + Argon2id Student Password Authentication System."""

from .modular_math import (
    chinese_remainder_theorem,
    extended_gcd,
    mod_inverse,
    toy_rsa_decrypt,
    toy_rsa_encrypt,
    toy_rsa_keygen,
)
from .crypto_engine import (
    aes_decrypt,
    aes_encrypt,
    generate_rsa_keys,
    hash_password,
    rsa_decrypt,
    rsa_encrypt,
    verify_password,
)
from .auth_service import StudentAuthService

__all__ = [
    "extended_gcd",
    "mod_inverse",
    "chinese_remainder_theorem",
    "toy_rsa_keygen",
    "toy_rsa_encrypt",
    "toy_rsa_decrypt",
    "generate_rsa_keys",
    "rsa_encrypt",
    "rsa_decrypt",
    "aes_encrypt",
    "aes_decrypt",
    "hash_password",
    "verify_password",
    "StudentAuthService",
]
