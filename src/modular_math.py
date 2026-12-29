"""
Number-Theoretic & Modular Arithmetic Foundations (Chapter 2 & Section 3.4).

Implements:
- Extended Euclidean Algorithm: a*x + b*y = gcd(a, b)
- Modular Multiplicative Inverse: a^(-1) mod m
- Chinese Remainder Theorem (CRT) solver for pairwise coprime moduli
- Textbook RSA demonstration (e.g., p=11, q=13, n=143, e=7, d=103, M=72 -> C=19)

Authors (Group 9 — Scientific Research, VNU-HUS):
- Tran Quang Vu
- Tran Manh Toan
- Nguyen Hai Loc
Advisor: Dr. Le Huy Hoang
"""

import math
from typing import Sequence, Tuple


def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """
    Compute (g, x, y) such that a*x + b*y = g = gcd(a, b)
    using the iterative Extended Euclidean Algorithm.
    """
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t

    return old_r, old_s, old_t


def mod_inverse(a: int, modulus: int) -> int:
    """
    Compute the unique modular inverse x in [0, modulus - 1]
    satisfying (a * x) % modulus == 1.
    """
    if modulus <= 1:
        raise ValueError("Modulus must be greater than 1.")
    g, x, _ = extended_gcd(a % modulus, modulus)
    if g != 1:
        raise ValueError(f"{a} and {modulus} are not coprime (gcd = {g}).")
    return x % modulus


def chinese_remainder_theorem(remainders: Sequence[int], moduli: Sequence[int]) -> int:
    """
    Solve the simultaneous congruence system x ≡ a_i (mod m_i)
    for pairwise coprime moduli m_1, ..., m_k. Returns unique x mod M.
    """
    if len(remainders) != len(moduli) or not moduli:
        raise ValueError("Remainders and moduli must be non-empty sequences of equal length.")

    for i in range(len(moduli)):
        for j in range(i + 1, len(moduli)):
            if math.gcd(moduli[i], moduli[j]) != 1:
                raise ValueError(f"Moduli {moduli[i]} and {moduli[j]} are not pairwise coprime.")

    big_m = 1
    for m in moduli:
        big_m *= m

    total = 0
    for a_i, m_i in zip(remainders, moduli):
        m_part = big_m // m_i
        y_i = mod_inverse(m_part, m_i)
        total = (total + a_i * m_part * y_i) % big_m

    return total


def toy_rsa_keygen(p: int, q: int, e: int) -> Tuple[Tuple[int, int], Tuple[int, int]]:
    """
    Educational RSA key generation illustrating Euler's Totient Theorem:
        n = p * q,  phi(n) = (p - 1)(q - 1),  d = e^(-1) mod phi(n).
    """
    n = p * q
    phi_n = (p - 1) * (q - 1)
    if not (1 < e < phi_n) or math.gcd(e, phi_n) != 1:
        raise ValueError(f"Public exponent e={e} must satisfy 1 < e < phi(n) and gcd(e, phi(n)) = 1.")
    d = mod_inverse(e, phi_n)
    return (e, n), (d, n)


def toy_rsa_encrypt(message_int: int, public_key: Tuple[int, int]) -> int:
    """Compute C = M^e mod n via fast modular exponentiation."""
    e, n = public_key
    if not (0 <= message_int < n):
        raise ValueError("Plaintext integer M must satisfy 0 <= M < n.")
    return pow(message_int, e, n)


def toy_rsa_decrypt(cipher_int: int, private_key: Tuple[int, int]) -> int:
    """Recover M = C^d mod n via fast modular exponentiation."""
    d, n = private_key
    return pow(cipher_int, d, n)
