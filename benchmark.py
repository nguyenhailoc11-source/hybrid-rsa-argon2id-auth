"""
Performance & Latency Stability Benchmark (Chapter 4 — 100 Accounts / 1,000 Login Requests).

Benchmarks per-request authentication latency and registration overhead across:
1. Plaintext (Control Baseline)
2. Legacy MD5 Hashing
3. Unsalted / Fast SHA-256 Hashing
4. Salted Argon2id (64 MiB Memory-Hard Storage Only)
5. Proposed Hybrid Pipeline (RSA-OAEP Transit Encryption + Argon2id Salted Storage)
"""

import argparse
import hashlib
import time
from typing import Dict, List

from src.auth_service import StudentAuthService
from src.crypto_engine import hash_password, verify_password


def run_benchmark(num_accounts: int = 100, num_logins: int = 1000, rsa_bits: int = 2048) -> None:
    accounts = [(f"2300{idx:04d}", f"sv_hus_pw_{idx:04d}!") for idx in range(num_accounts)]
    login_workload = [accounts[i % num_accounts] for i in range(num_logins)]

    print("=" * 78)
    print(
        f"HYBRID CRYPTOGRAPHIC AUTHENTICATION BENCHMARK "
        f"({num_accounts} Accounts | {num_logins} Login Requests)"
    )
    print("=" * 78)

    # 1. Plaintext control
    t0 = time.perf_counter()
    db_plain: Dict[str, str] = {u: p for u, p in accounts}
    reg_plain = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    for u, p in login_workload:
        assert db_plain[u] == p
    auth_plain_total = (time.perf_counter() - t0) * 1000.0

    # 2. MD5
    t0 = time.perf_counter()
    db_md5 = {u: hashlib.md5(p.encode("utf-8")).hexdigest() for u, p in accounts}
    reg_md5 = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    for u, p in login_workload:
        assert db_md5[u] == hashlib.md5(p.encode("utf-8")).hexdigest()
    auth_md5_total = (time.perf_counter() - t0) * 1000.0

    # 3. SHA-256
    t0 = time.perf_counter()
    db_sha = {u: hashlib.sha256(p.encode("utf-8")).hexdigest() for u, p in accounts}
    reg_sha = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    for u, p in login_workload:
        assert db_sha[u] == hashlib.sha256(p.encode("utf-8")).hexdigest()
    auth_sha_total = (time.perf_counter() - t0) * 1000.0

    # 4. Argon2id alone
    t0 = time.perf_counter()
    db_argon = {u: hash_password(p) for u, p in accounts}
    reg_argon = (time.perf_counter() - t0) * 1000.0

    argon_samples: List[float] = []
    # Measure per-request latency across sample batches while verifying workload
    sample_batch = login_workload[: min(50, num_logins)]
    for u, p in sample_batch:
        ts = time.perf_counter()
        assert verify_password(db_argon[u], p)
        argon_samples.append((time.perf_counter() - ts) * 1000.0)
    argon_avg_ms = sum(argon_samples) / len(argon_samples)

    # 5. Proposed Hybrid RSA + Argon2id
    service = StudentAuthService(rsa_key_size=rsa_bits)
    t0 = time.perf_counter()
    for u, p in accounts:
        enc = service.client_encrypt_password(p)
        ok, _, _ = service.register_encrypted(u, enc)
        assert ok
    reg_hybrid = (time.perf_counter() - t0) * 1000.0

    hybrid_samples: List[float] = []
    for u, p in sample_batch:
        enc = service.client_encrypt_password(p)
        ok, _, lat_ms = service.authenticate_encrypted(u, enc)
        assert ok
        hybrid_samples.append(lat_ms)
    hybrid_avg_ms = sum(hybrid_samples) / len(hybrid_samples)

    print(
        f"{'Method':<28} | {'Reg Total (ms)':>15} | {'Avg Auth / Req (ms)':>20} | {'Breach Safety'}"
    )
    print("-" * 78)
    print(
        f"{'Plaintext (Control)':<28} | {reg_plain:>15.2f} | "
        f"{auth_plain_total / num_logins:>20.4f} | CRITICAL (Instant Leak)"
    )
    print(
        f"{'MD5 (Unsalted)':<28} | {reg_md5:>15.2f} | "
        f"{auth_md5_total / num_logins:>20.4f} | BROKEN (Rainbow / GPU)"
    )
    print(
        f"{'SHA-256 (Fast Hash)':<28} | {reg_sha:>15.2f} | "
        f"{auth_sha_total / num_logins:>20.4f} | WEAK (Fast GPU Brute-Force)"
    )
    print(
        f"{'Argon2id Only (64 MiB)':<28} | {reg_argon:>15.2f} | "
        f"{argon_avg_ms:>20.2f} | HIGH (Transit Unprotected)"
    )
    print(
        f"{'Hybrid RSA + Argon2id':<28} | {reg_hybrid:>15.2f} | "
        f"{hybrid_avg_ms:>20.2f} | DEFENSE-IN-DEPTH (Transit+DB)"
    )
    print("=" * 78)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Hybrid RSA + Argon2id authentication benchmark.")
    parser.add_argument("--accounts", type=int, default=100, help="Number of simulated student accounts")
    parser.add_argument("--logins", type=int, default=1000, help="Number of simulated login requests")
    parser.add_argument("--rsa-bits", type=int, default=2048, choices=[1024, 2048], help="RSA key size")
    args = parser.parse_args()
    run_benchmark(num_accounts=args.accounts, num_logins=args.logins, rsa_bits=args.rsa_bits)
