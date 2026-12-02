#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Demerzel Solutions Limited
# SPDX-License-Identifier: MIT
"""Differential test of the patched zisklib secp256r1 verification against a reference in Python.

    test_verify.py <harness> [--cases N] [--seed S]

The harness runs zisklib's sources with strict stand-ins for the precompiles; any precompile precondition it breaks
shows as a panic. Cases: valid and corrupted signatures with random keys, and double-scalar multiplications with
points and scalars that are small multiples of G, which drive the accumulator onto table points.
"""

import argparse
import hashlib
import random
import subprocess
import sys
import unittest

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
A = P - 3
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        m = (3 * a[0] * a[0] + A) * pow(2 * a[1], -1, P)
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P


def mul(k, p):
    r = None
    for bit in bin(k)[2:]:
        r = add(r, r)
        if bit == "1":
            r = add(r, p)
    return r


def neg(p):
    return p[0], (P - p[1]) % P


def h32(v):
    return f"{v:064x}"


def h64(p):
    return h32(p[0]) + h32(p[1])


def sign(d, z, k):
    r = mul(k, G)[0] % N
    s = pow(k, -1, N) * (z + r * d) % N
    return r, s


def verify(pk, z, r, s):
    if not (1 <= r < N and 1 <= s < N):
        return False
    w = pow(s, -1, N)
    q = add(mul(z * w % N, G), mul(r * w % N, pk))
    return q is not None and q[0] % N == r


def cases(count, rng):
    small = list(range(1, 20)) + [N - i for i in range(1, 20)] + [2**128, 2**255, N - 2**128]
    for _ in range(count):
        d = rng.randrange(1, N)
        pk = mul(d, G)
        z = int.from_bytes(hashlib.sha256(rng.randbytes(16)).digest(), "big")
        r, s = sign(d, z, rng.randrange(1, N))
        kind = rng.randrange(4)
        if kind == 1:
            s = (s + 1) % N or 1
        elif kind == 2:
            z ^= 1 << rng.randrange(256)
        elif kind == 3:
            r, s = s, r
        yield f"verify {h64(pk)} {h32(z)} {h32(r)} {h32(s)}", "1" if verify(pk, z, r, s) else "0"
    for _ in range(count):
        p = mul(rng.choice(small + [rng.randrange(1, N)]), G)
        k1 = rng.choice(small + [rng.randrange(N), 0])
        k2 = rng.choice(small + [rng.randrange(N), 0])
        q = add(mul(k1, G) if k1 else None, mul(k2, p) if k2 else None)
        yield f"dsm {h32(k1)} {h32(k2)} {h64(p)}", "inf" if q is None else h64(q)


class ReferenceTest(unittest.TestCase):
    def test_signatures_verify(self):
        d, z, k = 0x1234, 0xABCD, 0x55
        r, s = sign(d, z, k)
        self.assertTrue(verify(mul(d, G), z, r, s))
        self.assertFalse(verify(mul(d, G), z + 1, r, s))

    def test_g_is_on_the_curve(self):
        b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
        self.assertEqual(G[1] ** 2 % P, (G[0] ** 3 + A * G[0] + b) % P)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("harness")
    parser.add_argument("--cases", type=int, default=300)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    rng = random.Random(args.seed)
    batch = list(cases(args.cases, rng))
    out = subprocess.run([args.harness], input="\n".join(c for c, _ in batch) + "\n",
                         capture_output=True, text=True, check=True).stdout.splitlines()
    failures = 0
    for (case, expected), line in zip(batch, out, strict=True):
        f = line.split()
        if f[0] != "ok" or f[1] != expected:
            failures += 1
            print(f"MISMATCH {case}\n  expected {expected}\n  got      {line}")
    print(f"{len(batch) - failures}/{len(batch)} cases match")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
