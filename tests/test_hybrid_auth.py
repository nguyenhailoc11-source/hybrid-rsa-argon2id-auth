"""
Unit & Security Tests for the Hybrid RSA + Argon2id Student Authentication System.
"""

from app import create_app
from src.auth_service import StudentAuthService
from src.crypto_engine import (
    aes_decrypt,
    aes_encrypt,
    generate_rsa_keys,
    hash_password,
    rsa_decrypt,
    rsa_encrypt,
    verify_password,
)
from src.modular_math import (
    chinese_remainder_theorem,
    extended_gcd,
    mod_inverse,
    toy_rsa_decrypt,
    toy_rsa_encrypt,
    toy_rsa_keygen,
)


def test_modular_arithmetic_and_report_section_3_4_example() -> None:
    # Extended GCD & Modular Inverse
    g, x, y = extended_gcd(7, 120)
    assert g == 1 and 7 * x + 120 * y == 1
    assert mod_inverse(7, 120) == 103

    # Chinese Remainder Theorem
    sol = chinese_remainder_theorem([2, 3, 2], [3, 5, 7])
    assert sol == 23

    # Textbook RSA keypair from Section 3.4 (p = 11, q = 13 => n = 143, phi(n) = 120, e = 7 => d = 103)
    # Encrypting ASCII 'H' (72): C = 72^7 mod 143 = 19, decrypting: 19^103 mod 143 = 72
    pub, priv = toy_rsa_keygen(p=11, q=13, e=7)
    assert pub == (7, 143)
    assert priv == (103, 143)
    cipher = toy_rsa_encrypt(72, pub)
    assert cipher == 19
    recovered = toy_rsa_decrypt(cipher, priv)
    assert recovered == 72


def test_rsa_oaep_aes_gcm_and_argon2id_salting() -> None:
    # Rainbow Table mitigation: identical passwords MUST produce distinct salted Argon2id hashes
    h1 = hash_password("sv_khtn_123")
    h2 = hash_password("sv_khtn_123")
    assert h1 != h2
    assert h1.startswith("$argon2id$")
    assert verify_password(h1, "sv_khtn_123") is True
    assert verify_password(h2, "sv_khtn_123") is True
    assert verify_password(h1, "wrong_password") is False

    # RSA-2048 OAEP + AES-256-GCM session transport
    priv, pub = generate_rsa_keys(key_size=2048)
    session_key = b"0123456789abcdef0123456789abcdef"
    enc_key = rsa_encrypt(pub, session_key)
    assert rsa_decrypt(priv, enc_key) == session_key

    iv, ct, tag = aes_encrypt(session_key, b"Dang nhap he thong KHTN")
    assert aes_decrypt(session_key, iv, ct, tag) == b"Dang nhap he thong KHTN"


def test_flask_web_auth_prototype_end_to_end() -> None:
    app = create_app(rsa_key_size=2048)
    client = app.test_client()

    # 1. Fetch server RSA public key
    pk_res = client.get("/api/public-key")
    assert pk_res.status_code == 200
    assert "BEGIN PUBLIC KEY" in pk_res.get_json()["public_key_pem"]

    # 2. Register student account
    reg_res = client.post(
        "/api/register",
        json={"student_id": "23000138", "password": "StrongStudentPassword!2026"},
    )
    assert reg_res.status_code == 201
    reg_data = reg_res.get_json()
    assert reg_data["ok"] is True
    assert reg_data["stored_argon2id_record"].startswith("$argon2id$")
    assert "StrongStudentPassword!2026" not in reg_data["stored_argon2id_record"]

    # 3. Valid login succeeds
    ok_login = client.post(
        "/api/login",
        json={"student_id": "23000138", "password": "StrongStudentPassword!2026"},
    )
    assert ok_login.status_code == 200
    assert ok_login.get_json()["ok"] is True

    # 4. Wrong password rejected with 401
    bad_login = client.post(
        "/api/login",
        json={"student_id": "23000138", "password": "WrongPassword123"},
    )
    assert bad_login.status_code == 401
    assert bad_login.get_json()["ok"] is False
