//! Windowed Straus-Shamir double-scalar multiplication `k1·G + k2·P` on secp256r1.
//!
//! secp256r1 has no efficient endomorphism, so both scalars stay whole and share one doubling chain of 256
//! doublings. Each scalar is read in signed (Booth) digits: radix 2^8 for `k1` against the constant table of
//! `[d]G`, and radix 2^4 for `k2` against a per-call table of `[d]P`, whose entries cost precompile calls to
//! build. Against the bit-by-bit chain this halves the point additions.

#[cfg(feature = "hints")]
extern crate alloc;
#[cfg(feature = "hints")]
use alloc::vec::Vec;

use crate::syscalls::{syscall_secp256r1_add, syscall_secp256r1_dbl, SyscallPoint256};

use super::{
    constants::P,
    g_tables::{G_TABLE, G_TABLE_MID},
};

/// Booth radix 2^4 digits of a 256-bit scalar, plus the carry out of its top digit.
const P_WINDOW: usize = 4;
const P_DIGITS: usize = 65;
const P_TABLE_MID: usize = 8;
/// Booth radix 2^8 digits of `k1`, at every other radix 2^4 position.
const G_WINDOW: usize = 8;

/// An affine accumulator with an explicit point at infinity.
struct Accumulator {
    point: SyscallPoint256,
    infinity: bool,
}

impl Accumulator {
    #[inline(always)]
    fn double(&mut self, #[cfg(feature = "hints")] hints: &mut Vec<u64>) {
        if !self.infinity {
            syscall_secp256r1_dbl(
                &mut self.point,
                #[cfg(feature = "hints")]
                hints,
            );
        }
    }

    /// Adds the canonical on-curve point `q`.
    ///
    /// The add precompile requires distinct x-coordinates, so `q = ±acc` is handled here.
    #[inline(always)]
    fn add(&mut self, q: &SyscallPoint256, #[cfg(feature = "hints")] hints: &mut Vec<u64>) {
        if self.infinity {
            self.point = *q;
            self.infinity = false;
            return;
        }
        if same_x(&self.point, q) {
            let y = &self.point.y;
            if y[0] == q.y[0] && y[1] == q.y[1] && y[2] == q.y[2] && y[3] == q.y[3] {
                syscall_secp256r1_dbl(
                    &mut self.point,
                    #[cfg(feature = "hints")]
                    hints,
                );
            } else {
                self.infinity = true;
            }
            return;
        }
        syscall_secp256r1_add(
            &mut self.point,
            q,
            #[cfg(feature = "hints")]
            hints,
        );
    }
}

/// Limb-wise, so that the common mismatch exits on the first limb without a memcmp call.
#[inline(always)]
fn same_x(a: &SyscallPoint256, b: &SyscallPoint256) -> bool {
    a.x[0] == b.x[0] && a.x[1] == b.x[1] && a.x[2] == b.x[2] && a.x[3] == b.x[3]
}

/// `k << 1`, so that bit `i - 1` of `k` sits at bit `i`, padded with a zero limb for the windows past the top.
#[inline(always)]
fn shifted(k: &[u64; 4]) -> [u64; 6] {
    [k[0] << 1, (k[1] << 1) | (k[0] >> 63), (k[2] << 1) | (k[1] >> 63), (k[3] << 1) | (k[2] >> 63), k[3] >> 63, 0]
}

/// Booth digit `i` of radix `2^w` of the scalar whose `shifted` is `s`:
/// `b[wi-1] + b[wi] + 2·b[wi+1] + … + 2^(w-2)·b[wi+w-2] - 2^(w-1)·b[wi+w-1]`, in `[-2^(w-1), 2^(w-1)]`.
#[inline(always)]
fn booth_digit(s: &[u64; 6], i: usize, w: usize) -> i64 {
    let position = w * i;
    let limb = position / 64;
    let offset = position % 64;
    let mut window = s[limb] >> offset;
    if offset + w + 1 > 64 {
        window |= s[limb + 1] << (64 - offset);
    }
    let window = window & ((1 << (w + 1)) - 1);
    ((window + 1) >> 1) as i64 - ((window >> w) << w) as i64
}

/// `p - y` for `y ∈ [1, p)`.
#[inline(always)]
fn neg_y(y: &[u64; 4]) -> [u64; 4] {
    let (l0, b0) = P[0].overflowing_sub(y[0]);
    let (l1, b1a) = P[1].overflowing_sub(y[1]);
    let (l1, b1b) = l1.overflowing_sub(b0 as u64);
    let (l2, b2a) = P[2].overflowing_sub(y[2]);
    let (l2, b2b) = l2.overflowing_sub((b1a | b1b) as u64);
    let l3 = P[3].wrapping_sub(y[3]).wrapping_sub((b2a | b2b) as u64);
    [l0, l1, l2, l3]
}

/// Given scalars `k1, k2 ∈ [0, N-1]` and a point `p`, computes `k1·G + k2·p`.
///
/// Returns `None` if the result is the point at infinity.
///
/// # Soundness
/// `p` must be on-curve, non-identity, and have **canonical** coordinates (`x, y < p`).
pub(crate) fn straus_double_scalar_mul_with_g_secp256r1(
    k1: &[u64; 4],
    k2: &[u64; 4],
    p: &[u64; 8],
    #[cfg(feature = "hints")] hints: &mut Vec<u64>,
) -> Option<[u64; 8]> {
    let g_scalar = shifted(k1);
    let p_scalar = shifted(k2);

    // p_table[8 + d] = [d]p for d ∈ [-8, 8], d ≠ 0.
    // p has prime order n, so no two of [1]p..[8]p share an x-coordinate.
    let mut p_table = [SyscallPoint256 { x: [0; 4], y: [0; 4] }; 2 * P_TABLE_MID + 1];
    p_table[P_TABLE_MID + 1] =
        SyscallPoint256 { x: [p[0], p[1], p[2], p[3]], y: [p[4], p[5], p[6], p[7]] };
    for d in 2..=P_TABLE_MID {
        let (lower, upper) = p_table.split_at_mut(P_TABLE_MID + d);
        let entry = &mut upper[0];
        if d % 2 == 0 {
            *entry = lower[P_TABLE_MID + d / 2];
            syscall_secp256r1_dbl(
                entry,
                #[cfg(feature = "hints")]
                hints,
            );
        } else {
            *entry = lower[P_TABLE_MID + d - 1];
            let base = &lower[P_TABLE_MID + 1];
            assert!(!same_x(entry, base), "table points must have distinct x");
            syscall_secp256r1_add(
                entry,
                base,
                #[cfg(feature = "hints")]
                hints,
            );
        }
    }
    for d in 1..=P_TABLE_MID {
        let positive = p_table[P_TABLE_MID + d];
        p_table[P_TABLE_MID - d] = SyscallPoint256 { x: positive.x, y: neg_y(&positive.y) };
    }

    let mut acc = Accumulator { point: SyscallPoint256 { x: [0; 4], y: [0; 4] }, infinity: true };
    for i in (0..P_DIGITS).rev() {
        for _ in 0..P_WINDOW {
            acc.double(
                #[cfg(feature = "hints")]
                hints,
            );
        }

        let d = booth_digit(&p_scalar, i, P_WINDOW);
        if d != 0 {
            acc.add(
                &p_table[(P_TABLE_MID as i64 + d) as usize],
                #[cfg(feature = "hints")]
                hints,
            );
        }

        if i % 2 == 0 {
            let d = booth_digit(&g_scalar, i / 2, G_WINDOW);
            if d != 0 {
                acc.add(
                    &G_TABLE[(G_TABLE_MID as i64 + d) as usize],
                    #[cfg(feature = "hints")]
                    hints,
                );
            }
        }
    }

    if acc.infinity {
        None
    } else {
        let r = acc.point;
        Some([r.x[0], r.x[1], r.x[2], r.x[3], r.y[0], r.y[1], r.y[2], r.y[3]])
    }
}
