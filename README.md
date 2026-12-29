# Hybrid Cryptographic Student Password Authentication System

[![Security QA](https://github.com/nguyenhailoc11-source/hybrid-rsa-argon2id-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/nguyenhailoc11-source/hybrid-rsa-argon2id-auth/actions/workflows/ci.yml)
[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/nguyenhailoc11-source/hybrid-rsa-argon2id-auth/blob/main/notebooks/Hybrid_RSA_Argon2id_Demo.ipynb)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Cryptography](https://img.shields.io/badge/Security-RSA--OAEP%20%2B%20Argon2id-059669)
![Research](https://img.shields.io/badge/VNU--HUS-Scientific%20Research-0F172A)

A **Defense-in-Depth Web Authentication System** grounded in **modular arithmetic** that combines **RSA-OAEP asymmetric encryption** (securing credentials in transit) with **Argon2id memory-hard salted hashing** (protecting stored credentials against offline GPU/ASIC brute-force and Rainbow Table attacks upon database breaches). Developed as a *Student Scientific Research* project at **VNU University of Science (VNU-HUS)**.

---

## 1. Architectural Motivation & Defense-in-Depth Pipeline

Educational portals frequently suffer from weak student passwords (e.g., `"123456"`, birthdates) and legacy unsalted digests (`MD5`, `SHA-1`, or fast `SHA-256`). Conversely, encrypting stored passwords directly with RSA leaves the entire user database reversible if the private key is ever compromised.

Our **Hybrid Security Architecture** decouples **transit protection** from **at-rest storage**:

![Hybrid Auth Architecture](./assets/hybrid_auth_architecture.svg)

1. **Client-Side Asymmetric Transit Protection (`RSA-2048 OAEP-SHA256`)**: Before submission, the student client encrypts plaintext password $M$ using the server's RSA public key $(e, n)$, mitigating passive eavesdropping and payload exposure.
2. **Volatile Server Decryption & Memory-Hard Hashing (`Argon2id`)**: The server decrypts $C$ in volatile RAM and immediately passes $M$ into **Argon2id** (2015 Password Hashing Competition winner) configured with **`64 MiB` RAM (`memory_cost=65536`)**, **`time_cost=3`**, **`parallelism=4`**, and a **cryptographically random `16-byte` salt**.
3. **Zero-Reversibility Persistence**: Only the encoded `$argon2id$v=19$m=65536,t=3,p=4$<salt>$<digest>` string is persisted—neither plaintext passwords nor RSA ciphertexts ever touch disk.

---

## 2. Number-Theoretic & Modular Arithmetic Foundations

Implemented from first principles in [`src/modular_math.py`](./src/modular_math.py) for pedagogical clarity alongside production `cryptography` & `argon2-cffi` primitives in [`src/crypto_engine.py`](./src/crypto_engine.py):

- **Euler's Totient Theorem & RSA Trapdoor**: For distinct large primes $p, q$ with $n = p \cdot q$ and $\varphi(n) = (p - 1)(q - 1)$, choose $1 < e < \varphi(n)$ with $\gcd(e, \varphi(n)) = 1$, and compute private exponent $d \equiv e^{-1} \pmod{\varphi(n)}$ via the **Extended Euclidean Algorithm**:
  $$C \equiv M^e \pmod{n}, \qquad M \equiv C^d \equiv M^{ed} \equiv M^{1 + k\varphi(n)} \equiv M \pmod{n}$$
- **Chinese Remainder Theorem (CRT)**: Accelerates modular exponentiation and solves pairwise coprime congruence systems $x \equiv a_i \pmod{m_i}$.
- **Textbook Verification Example**: With $p = 11, q = 13 \Rightarrow n = 143, \varphi(n) = 120, e = 7 \Rightarrow d = 103$, character `'H'` ($M = 72$) encrypts to $C = 72^7 \bmod 143 = 19$ and decrypts via $19^{103} \bmod 143 = 72$.

---

## 3. Experimental Benchmark (`100` Accounts / `1,000` Login Requests)

![Latency and Security Benchmark](./assets/latency_stability_benchmark.svg)

| Storage & Auth Scheme | Transit Security | DB Breach Resistance | Rainbow Table Immunity | Empirical Auth Latency |
| :--- | :---: | :---: | :---: | :---: |
| **Plaintext (Control)** | None | Critical (`0%` safe) | No | `~1 ms` |
| **Legacy MD5 / Fast SHA-256** | None | Weak (billions of GPU hashes/s) | No (unsalted) | `~5–6 ms` (batch) |
| **Argon2id Only (`64 MiB`)** | Unprotected | High (Memory-Hard) | Yes (`16B` random salt) | `50–53 ms / req` |
| **Hybrid RSA + Argon2id (Proposed)** | **RSA-OAEP Protected** | **High (Memory-Hard)** | **Yes (`16B` random salt)** | **`55–58 ms / req`** |

> **Engineering Takeaway**: Adding RSA asymmetric transport decryption introduces only **`~5 ms`** of overhead on top of Argon2id's deliberate `~50–53 ms` memory-hard verification cost, yielding a rock-solid **`55–58 ms` per-login response time**—imperceptible to human users while raising offline cracking costs by orders of magnitude.

---

## 4. Repository Structure & Quickstart

```text
hybrid-rsa-argon2id-auth/
├── assets/
│   ├── hybrid_auth_architecture.svg      # Defense-in-Depth pipeline diagram
│   └── latency_stability_benchmark.svg   # 100-account / 1,000-login latency stability chart
├── src/
│   ├── modular_math.py                   # Extended GCD, Modular Inverse, CRT, Textbook RSA
│   ├── crypto_engine.py                  # Production RSA-2048 OAEP, AES-256-GCM & Argon2id (64 MiB)
│   └── auth_service.py                   # Hybrid registration & login verification service
├── tests/
│   └── test_hybrid_auth.py               # Automated pytest suite (Math, Crypto, Flask endpoints)
├── app.py                                # Interactive Flask Web Authentication Prototype
├── benchmark.py                          # CLI benchmark across Plaintext, MD5, SHA-256 & Hybrid
└── requirements.txt
```

### Installation
```bash
pip install -r requirements.txt
```

### 1. Launch Interactive Web Authentication Prototype
```bash
python app.py
# Open http://127.0.0.1:5000 in your browser to test student registration & login
```

### 2. Run 100-Account / 1,000-Login Benchmark
```bash
python benchmark.py --accounts 100 --logins 1000
```

### 3. Run Unit & Security Tests
```bash
pytest -v
```

---

## Authors & Academic Supervision

Student Scientific Research (*Group 9*) — *Faculty of Mathematics, Mechanics and Informatics, VNU University of Science (VNU-HUS)*:
- **Researchers**: Tran Quang Vu, Tran Manh Toan, **Nguyen Hai Loc**
- **Research Advisor**: Dr. Le Huy Hoang
