// SPDX-FileCopyrightText: 2026 Demerzel Solutions Limited
// SPDX-License-Identifier: MIT

//! Host harness for run.sh: compiles zisklib's secp256r1 sources as they are, with strict
//! stand-ins for the ZisK precompiles and free-input calls. A stand-in panics on any input the precompile would not
//! prove (an add with equal x, a point off the curve or at infinity, a non-canonical coordinate).
//!
//! stdin:  verify <pk64 hex> <z32 hex> <r32 hex> <s32 hex>   |   dsm <k1 32 hex> <k2 32 hex> <p64 hex>
//! stdout: ok <result> <dbl> <add> <arith>   |   panic <message>
//!         where <result> is 1 or 0 for verify, and the point (64 hex) or `inf` for dsm.
#![allow(dead_code, unused_imports, unexpected_cfgs)]
extern crate alloc;

use num_bigint::BigUint;
use num_traits::{One, Zero};
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

pub static DBL: AtomicU64 = AtomicU64::new(0);
pub static ADD: AtomicU64 = AtomicU64::new(0);
pub static ARITH: AtomicU64 = AtomicU64::new(0);

pub fn big(v: &[u64]) -> BigUint {
    let mut r = BigUint::zero();
    for &l in v.iter().rev() {
        r = (r << 64) + BigUint::from(l);
    }
    r
}

pub fn limbs(v: &BigUint) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (i, d) in v.to_u64_digits().iter().enumerate() {
        assert!(i < 4, "value exceeds 256 bits");
        out[i] = *d;
    }
    out
}

pub fn field_p() -> BigUint {
    BigUint::parse_bytes(b"FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16).unwrap()
}

pub fn order_n() -> BigUint {
    BigUint::parse_bytes(b"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16).unwrap()
}

pub fn curve_b() -> BigUint {
    BigUint::parse_bytes(b"5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16).unwrap()
}

pub mod syscalls {
    use super::*;

    #[derive(Debug, Copy, Clone)]
    #[repr(C)]
    pub struct SyscallPoint256 {
        pub x: [u64; 4],
        pub y: [u64; 4],
    }

    pub struct SyscallArith256ModParams<'a> {
        pub a: &'a [u64; 4],
        pub b: &'a [u64; 4],
        pub c: &'a [u64; 4],
        pub module: &'a [u64; 4],
        pub d: &'a mut [u64; 4],
    }

    fn check_point(what: &str, p: &SyscallPoint256) -> (BigUint, BigUint) {
        let fp = field_p();
        let (x, y) = (big(&p.x), big(&p.y));
        assert!(x < fp && y < fp, "PRECONDITION {what}: non-canonical point");
        assert!(!(x.is_zero() && y.is_zero()), "PRECONDITION {what}: point at infinity");
        let lhs = &y * &y % &fp;
        // y² = x³ - 3x + b
        let rhs = (&x * &x * &x + &fp * 3u32 - &x * 3u32 % &fp + curve_b()) % &fp;
        assert!(lhs == rhs, "PRECONDITION {what}: point off the curve");
        (x, y)
    }

    fn inv(v: &BigUint, m: &BigUint) -> BigUint {
        v.modpow(&(m - BigUint::from(2u32)), m)
    }

    fn store(p: &mut SyscallPoint256, x: BigUint, y: BigUint) {
        p.x = limbs(&x);
        p.y = limbs(&y);
    }

    pub fn syscall_secp256r1_add(p1: &mut SyscallPoint256, p2: &SyscallPoint256) {
        ADD.fetch_add(1, Relaxed);
        let fp = field_p();
        let (x1, y1) = check_point("add", p1);
        let (x2, y2) = check_point("add", p2);
        assert!(x1 != x2, "PRECONDITION add: equal x");
        let m = ((&y2 + &fp - &y1) % &fp) * inv(&((&x2 + &fp - &x1) % &fp), &fp) % &fp;
        let x3 = (&m * &m + &fp * 2u32 - &x1 - &x2) % &fp;
        let y3 = (&m * ((&x1 + &fp - &x3) % &fp) + &fp - &y1) % &fp;
        store(p1, x3, y3);
    }

    pub fn syscall_secp256r1_dbl(p: &mut SyscallPoint256) {
        DBL.fetch_add(1, Relaxed);
        let fp = field_p();
        let (x1, y1) = check_point("dbl", p);
        // m = (3x² - 3) / 2y
        let m = (BigUint::from(3u32) * &x1 * &x1 + &fp - BigUint::from(3u32)) % &fp * inv(&(&y1 * 2u32 % &fp), &fp) % &fp;
        let x3 = (&m * &m + &fp * 2u32 - &x1 * 2u32) % &fp;
        let y3 = (&m * ((&x1 + &fp - &x3) % &fp) + &fp - &y1) % &fp;
        store(p, x3, y3);
    }

    pub fn syscall_arith256_mod(params: &mut SyscallArith256ModParams) {
        ARITH.fetch_add(1, Relaxed);
        let m = big(params.module);
        assert!(!m.is_zero(), "PRECONDITION arith256_mod: zero module");
        let r = (big(params.a) * big(params.b) + big(params.c)) % m;
        *params.d = limbs(&r);
    }
}

pub mod zisklib {
    use super::*;
    pub use crate::secp::*;

    pub const ZERO_256: [u64; 4] = [0, 0, 0, 0];
    pub const ONE_256: [u64; 4] = [1, 0, 0, 0];
    pub const TWO_256: [u64; 4] = [2, 0, 0, 0];

    pub fn gt(x: &[u64], y: &[u64]) -> bool {
        big(x) > big(y)
    }
    pub fn lt(x: &[u64], y: &[u64]) -> bool {
        big(x) < big(y)
    }
    pub fn eq(x: &[u64], y: &[u64]) -> bool {
        x == y
    }
    pub fn is_zero(x: &[u64]) -> bool {
        x.iter().all(|&w| w == 0)
    }
    pub fn is_one(x: &[u64]) -> bool {
        x[0] == 1 && x[1..].iter().all(|&w| w == 0)
    }
    pub fn is_two(x: &[u64]) -> bool {
        x[0] == 2 && x[1..].iter().all(|&w| w == 0)
    }

    pub fn be_bytes_to_u64_4(bytes: &[u8; 32]) -> [u64; 4] {
        [
            u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
            u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
        ]
    }

    pub fn fcall_msb_pos_256(x: &[u64; 4]) -> (u64, u64) {
        for limb in (0..4).rev() {
            if x[limb] != 0 {
                return (limb as u64, 63 - x[limb].leading_zeros() as u64);
            }
        }
        panic!("msb of zero");
    }

    pub fn fcall_secp256r1_fn_inv(x: &[u64; 4]) -> [u64; 4] {
        let n = order_n();
        limbs(&big(x).modpow(&(&n - BigUint::from(2u32)), &n))
    }
}

pub mod secp {
    mod constants;
    mod curve;
    mod ecdsa;
    mod field;
    mod g_tables;
    mod scalar;
    mod straus;

    pub use curve::*;
    pub use ecdsa::*;
    pub use field::*;
    pub use scalar::*;
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn word(s: &str) -> [u64; 4] {
    zisklib::be_bytes_to_u64_4(&hex(s).try_into().unwrap())
}

fn point(s: &str) -> [u64; 8] {
    let (x, y) = (word(&s[..64]), word(&s[64..]));
    [x[0], x[1], x[2], x[3], y[0], y[1], y[2], y[3]]
}

fn be_hex(limbs: &[u64]) -> String {
    limbs.iter().rev().map(|l| format!("{l:016x}")).collect()
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let f: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        if f.is_empty() {
            continue;
        }
        DBL.store(0, Relaxed);
        ADD.store(0, Relaxed);
        ARITH.store(0, Relaxed);
        let result = std::panic::catch_unwind(|| match f[0].as_str() {
            "verify" => {
                let valid = secp::ecdsa_verify_secp256r1(&point(&f[1]), &word(&f[2]), &word(&f[3]), &word(&f[4]));
                (valid as u8).to_string()
            }
            "dsm" => match secp::double_scalar_mul_with_g_secp256r1(&word(&f[1]), &word(&f[2]), &point(&f[3])) {
                Some(p) => format!("{}{}", be_hex(&p[..4]), be_hex(&p[4..])),
                None => "inf".to_string(),
            },
            other => panic!("unknown command {other}"),
        });
        let counts = format!("{} {} {}", DBL.load(Relaxed), ADD.load(Relaxed), ARITH.load(Relaxed));
        match result {
            Ok(r) => writeln!(out, "ok {r} {counts}").unwrap(),
            Err(e) => {
                let m = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                writeln!(out, "panic {}", m.replace('\n', " ")).unwrap();
            }
        }
    }
}
