// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Go 1.27 `portablemath` and `math` IEEE-754 transcendental functions with Go-exact
//! special-case, NaN, and amd64 parity (`exp` / `pow`).

#![allow(clippy::excessive_precision, clippy::approx_constant)]

use std::f64::consts::{LN_2, LOG2_E, LOG10_E, PI, SQRT_2};

const SHIFT: u32 = 52;
const MASK: u64 = 0x7FF;
const BIAS: i32 = 1023;
const SIGN_MASK: u64 = 1u64 << 63;
const FRAC_MASK: u64 = (1u64 << SHIFT) - 1;
const UVONE: u64 = 0x3FF0_0000_0000_0000;
const UVINF: u64 = 0x7FF0_0000_0000_0000;
const UVNAN: u64 = 0x7FF8_0000_0000_0001;

/// Canonical Go quiet NaN (`0x7ff8000000000001`).
#[inline]
pub fn go_nan() -> f64 {
    f64::from_bits(UVNAN)
}

#[inline]
pub fn is_nan(x: f64) -> bool {
    x.is_nan()
}

#[inline]
pub fn is_inf(x: f64, sign: i32) -> bool {
    (sign >= 0 && x > f64::MAX) || (sign <= 0 && x < -f64::MAX)
}

#[inline]
pub fn signbit(x: f64) -> bool {
    (x.to_bits() & SIGN_MASK) != 0
}

#[inline]
pub fn copysign(f: f64, sign: f64) -> f64 {
    f64::from_bits((f.to_bits() & !SIGN_MASK) | (sign.to_bits() & SIGN_MASK))
}

#[inline]
pub fn abs(x: f64) -> f64 {
    f64::from_bits(x.to_bits() & !SIGN_MASK)
}

#[inline]
fn normalize(x: f64) -> (f64, i32) {
    const SMALLEST_NORMAL: f64 = 2.225_073_858_507_201_4e-308; // 2**-1022
    if abs(x) < SMALLEST_NORMAL {
        (x * ((1u64 << 52) as f64), -52)
    } else {
        (x, 0)
    }
}

/// Go `math.Frexp`.
pub fn frexp(f: f64) -> (f64, i32) {
    if f == 0.0 || is_inf(f, 0) || is_nan(f) {
        return (f, 0);
    }
    let (f, mut exp) = normalize(f);
    let mut x = f.to_bits();
    exp += (((x >> SHIFT) & MASK) as i32) - BIAS + 1;
    x &= !(MASK << SHIFT);
    x |= ((-1 + BIAS) as u64) << SHIFT;
    (f64::from_bits(x), exp)
}

/// Go `math.Ldexp`.
pub fn ldexp(frac: f64, mut exp: i32) -> f64 {
    if frac == 0.0 || is_inf(frac, 0) || is_nan(frac) {
        return frac;
    }
    let (frac, e) = normalize(frac);
    exp = exp.saturating_add(e);
    let mut x = frac.to_bits();
    exp = exp.saturating_add((((x >> SHIFT) & MASK) as i32) - BIAS);
    if exp < -1075 {
        return copysign(0.0, frac);
    }
    if exp > 1023 {
        return if frac < 0.0 {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    let mut m = 1.0f64;
    if exp < -1022 {
        exp += 53;
        m = 1.0 / ((1u64 << 53) as f64);
    }
    x &= !(MASK << SHIFT);
    x |= ((exp + BIAS) as u64) << SHIFT;
    m * f64::from_bits(x)
}

/// Go `math.Trunc`.
pub fn trunc(x: f64) -> f64 {
    if x == 0.0 || is_nan(x) || is_inf(x, 0) {
        return x;
    }
    if abs(x) < 1.0 {
        return copysign(0.0, x);
    }
    let mut b = x.to_bits();
    let e = (((b >> SHIFT) & MASK) as i32) - BIAS;
    if e < (64 - 12) {
        b &= !((1u64 << (64 - 12 - e)) - 1);
    }
    f64::from_bits(b)
}

/// Go `math.Modf`.
pub fn modf(f: f64) -> (f64, f64) {
    if abs(f) < 1.0 {
        return (copysign(0.0, f), f);
    }
    let integer = trunc(f);
    let fractional = if is_inf(f, 0) {
        go_nan()
    } else {
        copysign(f - integer, f)
    };
    (integer, fractional)
}

/// Go `math.Floor`.
pub fn floor(x: f64) -> f64 {
    if x == 0.0 || is_nan(x) || is_inf(x, 0) {
        return x;
    }
    if x < 0.0 {
        let (mut d, fract) = modf(-x);
        if fract != 0.0 {
            d += 1.0;
        }
        return -d;
    }
    let (d, _) = modf(x);
    d
}

/// Go `math.Ceil`.
pub fn ceil(x: f64) -> f64 {
    -floor(-x)
}

/// Go `math.Round` (half away from zero).
pub fn round(x: f64) -> f64 {
    let mut bits = x.to_bits();
    let mut e = ((bits >> SHIFT) & MASK) as i32;
    if e < BIAS {
        bits &= SIGN_MASK;
        if e == BIAS - 1 {
            bits |= UVONE;
        }
    } else if e < BIAS + SHIFT as i32 {
        const HALF: u64 = 1u64 << (SHIFT - 1);
        e -= BIAS;
        bits = bits.wrapping_add(HALF >> e);
        bits &= !(FRAC_MASK >> e);
    }
    f64::from_bits(bits)
}

/// Go `math.RoundToEven` (IEEE round half to even).
pub fn round_to_even(x: f64) -> f64 {
    let mut bits = x.to_bits();
    let mut e = ((bits >> SHIFT) & MASK) as i32;
    if e >= BIAS {
        const HALF_MINUS_ULP: u64 = (1u64 << (SHIFT - 1)) - 1;
        e -= BIAS;
        if e < SHIFT as i32 {
            let bit = (bits >> (SHIFT as i32 - e)) & 1;
            bits = bits.wrapping_add((HALF_MINUS_ULP + bit) >> e);
            bits &= !(FRAC_MASK >> e);
        }
    } else if e == BIAS - 1 && (bits & FRAC_MASK) != 0 {
        bits = (bits & SIGN_MASK) | UVONE;
    } else {
        bits &= SIGN_MASK;
    }
    f64::from_bits(bits)
}

/// Go `math.Sqrt`.
#[inline]
pub fn sqrt(x: f64) -> f64 {
    if x == 0.0 || is_nan(x) || is_inf(x, 1) {
        return x;
    }
    if x < 0.0 {
        return go_nan();
    }
    x.sqrt()
}

/// Go `math.Cbrt`.
pub fn cbrt(mut x: f64) -> f64 {
    const B1: u64 = 715_094_163;
    const B2: u64 = 696_219_795;
    const C: f64 = 5.428_571_428_571_428_e-01;
    const D: f64 = -7.053_061_224_489_796_e-01;
    const E: f64 = 1.414_285_714_285_714_4e+00;
    const F: f64 = 1.607_142_857_142_857_2e+00;
    const G: f64 = 3.571_428_571_428_571_5e-01;
    const SMALLEST_NORMAL: f64 = 2.225_073_858_507_201_4e-308;

    if x == 0.0 || is_nan(x) || is_inf(x, 0) {
        return x;
    }
    let sign = x < 0.0;
    if sign {
        x = -x;
    }
    let mut t = f64::from_bits(x.to_bits() / 3 + (B1 << 32));
    if x < SMALLEST_NORMAL {
        t = ((1u64 << 54) as f64) * x;
        t = f64::from_bits(t.to_bits() / 3 + (B2 << 32));
    }
    let mut r = t * t / x;
    let mut s = C + r * t;
    t *= G + F / (s + E + D / s);
    t = f64::from_bits((t.to_bits() & (0x000F_FFFF_FFFC_u64 << 28)).wrapping_add(1u64 << 30));
    s = t * t;
    r = x / s;
    let w = t + t;
    r = (r - t) / (w + r);
    t += t * r;
    if sign { -t } else { t }
}

/// Go `math.Hypot`.
pub fn hypot(p: f64, q: f64) -> f64 {
    let (mut p, mut q) = (abs(p), abs(q));
    if is_inf(p, 1) || is_inf(q, 1) {
        return f64::INFINITY;
    }
    if is_nan(p) || is_nan(q) {
        return go_nan();
    }
    if p < q {
        std::mem::swap(&mut p, &mut q);
    }
    if p == 0.0 {
        return 0.0;
    }
    q /= p;
    p * sqrt(1.0 + q * q)
}

/// Go `math.Mod`.
pub fn mod_f64(x: f64, mut y: f64) -> f64 {
    if y == 0.0 || is_inf(x, 0) || is_nan(x) || is_nan(y) {
        return go_nan();
    }
    y = abs(y);
    let (yfr, yexp) = frexp(y);
    let mut r = if x < 0.0 { -x } else { x };
    while r >= y {
        let (rfr, mut rexp) = frexp(r);
        if rfr < yfr {
            rexp -= 1;
        }
        r -= ldexp(y, rexp - yexp);
    }
    if x < 0.0 { -r } else { r }
}

/// Go `math.Pow10`.
pub fn pow10(n: i32) -> f64 {
    const POW10TAB: [f64; 32] = [
        1e00, 1e01, 1e02, 1e03, 1e04, 1e05, 1e06, 1e07, 1e08, 1e09, 1e10, 1e11, 1e12, 1e13, 1e14,
        1e15, 1e16, 1e17, 1e18, 1e19, 1e20, 1e21, 1e22, 1e23, 1e24, 1e25, 1e26, 1e27, 1e28, 1e29,
        1e30, 1e31,
    ];
    const POW10POSTAB32: [f64; 10] = [
        1e00, 1e32, 1e64, 1e96, 1e128, 1e160, 1e192, 1e224, 1e256, 1e288,
    ];
    const POW10NEGTAB32: [f64; 11] = [
        1e-00, 1e-32, 1e-64, 1e-96, 1e-128, 1e-160, 1e-192, 1e-224, 1e-256, 1e-288, 1e-320,
    ];
    if (0..=308).contains(&n) {
        let u = n as usize;
        return POW10POSTAB32[u / 32] * POW10TAB[u % 32];
    }
    if (-323..0).contains(&n) {
        let u = (-n) as usize;
        return POW10NEGTAB32[u / 32] / POW10TAB[u % 32];
    }
    if n > 0 { f64::INFINITY } else { 0.0 }
}

/// Go `math.Min` (NaN propagates, `-0 < +0`).
pub fn min_f64(x: f64, y: f64) -> f64 {
    if is_inf(x, -1) || is_inf(y, -1) {
        return f64::NEG_INFINITY;
    }
    if is_nan(x) || is_nan(y) {
        return go_nan();
    }
    if x == 0.0 && x == y {
        if signbit(x) {
            return x;
        }
        return y;
    }
    if x < y { x } else { y }
}

/// Go `math.Max` (NaN propagates, `+0 > -0`).
pub fn max_f64(x: f64, y: f64) -> f64 {
    if is_inf(x, 1) || is_inf(y, 1) {
        return f64::INFINITY;
    }
    if is_nan(x) || is_nan(y) {
        return go_nan();
    }
    if x == 0.0 && x == y {
        if signbit(x) {
            return y;
        }
        return x;
    }
    if x > y { x } else { y }
}

// ---------------------------------------------------------------------------
// Log / Log2 / Log10 / Log1p (Go 1.27 portablemath/log.go & math/log1p.go)
// ---------------------------------------------------------------------------

/// Go 1.27 `portablemath.Log` (matches Go amd64 `math.Log` bit-for-bit).
pub fn log(x: f64) -> f64 {
    const LN2_HI: f64 = 6.931_471_803_691_238_e-01;
    const LN2_LO: f64 = 1.908_214_929_270_587_7e-10;
    const L1: f64 = 6.666_666_666_666_735_e-01;
    const L2: f64 = 3.999_999_999_940_942_e-01;
    const L3: f64 = 2.857_142_874_366_239_e-01;
    const L4: f64 = 2.222_219_843_214_978_4e-01;
    const L5: f64 = 1.818_357_216_161_805_e-01;
    const L6: f64 = 1.531_383_769_920_937_3e-01;
    const L7: f64 = 1.479_819_860_511_658_6e-01;

    if is_nan(x) || is_inf(x, 1) {
        return x;
    }
    if x < 0.0 {
        return go_nan();
    }
    if x == 0.0 {
        return f64::NEG_INFINITY;
    }

    let (mut f1, mut ki) = frexp(x);
    if f1 < SQRT_2 / 2.0 {
        f1 *= 2.0;
        ki -= 1;
    }
    let f = f1 - 1.0;
    let k = ki as f64;

    let s = f / (2.0 + f);
    let s2 = s * s;
    let s4 = s2 * s2;
    let t1 = s2 * (L1 + s4 * (L3 + s4 * (L5 + s4 * L7)));
    let t2 = s4 * (L2 + s4 * (L4 + s4 * L6));
    let r = t1 + t2;
    let hfsq = (0.5 * f) * f;
    (k * LN2_HI) - ((hfsq - ((s * (hfsq + r)) + (k * LN2_LO))) - f)
}

/// Go 1.27 `portablemath.Log10`.
pub fn log10(x: f64) -> f64 {
    log(x) * LOG10_E
}

/// Go 1.27 `portablemath.Log2`.
pub fn log2(x: f64) -> f64 {
    let (frac, exp) = frexp(x);
    if frac == 0.5 {
        return (exp - 1) as f64;
    }
    log(frac) * LOG2_E + (exp as f64)
}

/// Go 1.27 `math.Log1p`.
pub fn log1p(x: f64) -> f64 {
    const SQRT2_M1: f64 = 4.142_135_623_730_950_5e-01;
    const SQRT2_HALF_M1: f64 = -2.928_932_188_134_525_e-01;
    const SMALL: f64 = 1.0 / ((1u64 << 29) as f64);
    const TINY: f64 = 1.0 / ((1u64 << 54) as f64);
    const TWO53: f64 = (1u64 << 53) as f64;
    const LN2_HI: f64 = 6.931_471_803_691_238_e-01;
    const LN2_LO: f64 = 1.908_214_929_270_587_7e-10;
    const LP1: f64 = 6.666_666_666_666_735_e-01;
    const LP2: f64 = 3.999_999_999_940_942_e-01;
    const LP3: f64 = 2.857_142_874_366_239_e-01;
    const LP4: f64 = 2.222_219_843_214_978_4e-01;
    const LP5: f64 = 1.818_357_216_161_805_e-01;
    const LP6: f64 = 1.531_383_769_920_937_3e-01;
    const LP7: f64 = 1.479_819_860_511_658_6e-01;

    if x < -1.0 || is_nan(x) {
        return go_nan();
    }
    if x == -1.0 {
        return f64::NEG_INFINITY;
    }
    if is_inf(x, 1) {
        return f64::INFINITY;
    }

    let absx = abs(x);
    let mut f = 0.0f64;
    let mut iu = 0u64;
    let mut k = 1i32;
    if absx < SQRT2_M1 {
        if absx < SMALL {
            if absx < TINY {
                return x;
            }
            return x - x * x * 0.5;
        }
        if x > SQRT2_HALF_M1 {
            k = 0;
            f = x;
            iu = 1;
        }
    }
    let mut c = 0.0f64;
    if k != 0 {
        let mut u: f64;
        if absx < TWO53 {
            u = 1.0 + x;
            iu = u.to_bits();
            k = ((iu >> 52) as i32) - 1023;
            if k > 0 {
                c = 1.0 - (u - x);
            } else {
                c = x - (u - 1.0);
            }
            c /= u;
        } else {
            u = x;
            iu = u.to_bits();
            k = ((iu >> 52) as i32) - 1023;
            c = 0.0;
        }
        iu &= 0x000f_ffff_ffff_ffff;
        if iu < 0x0006_a09e_667f_3bcd {
            u = f64::from_bits(iu | 0x3ff0_0000_0000_0000);
        } else {
            k += 1;
            u = f64::from_bits(iu | 0x3fe0_0000_0000_0000);
            iu = (0x0010_0000_0000_0000 - iu) >> 2;
        }
        f = u - 1.0;
    }
    let hfsq = 0.5 * f * f;
    if iu == 0 {
        if f == 0.0 {
            if k == 0 {
                return 0.0;
            }
            c += (k as f64) * LN2_LO;
            return (k as f64) * LN2_HI + c;
        }
        let r = hfsq * (1.0 - 0.666_666_666_666_666_6 * f);
        if k == 0 {
            return f - r;
        }
        return (k as f64) * LN2_HI - ((r - ((k as f64) * LN2_LO + c)) - f);
    }
    let s = f / (2.0 + f);
    let z = s * s;
    let r = z * (LP1 + z * (LP2 + z * (LP3 + z * (LP4 + z * (LP5 + z * (LP6 + z * LP7))))));
    if k == 0 {
        return f - (hfsq - s * (hfsq + r));
    }
    (k as f64) * LN2_HI - ((hfsq - (s * (hfsq + r) + ((k as f64) * LN2_LO + c))) - f)
}

// ---------------------------------------------------------------------------
// Exp / Exp2 / Expm1 / Pow (Go 1.27 amd64 parity)
// ---------------------------------------------------------------------------

fn expmulti(hi: f64, lo: f64, k: i32) -> f64 {
    const P1: f64 = 1.666_666_666_666_666_6e-01;
    const P2: f64 = -2.777_777_777_701_559_3e-03;
    const P3: f64 = 6.613_756_321_437_934_e-05;
    const P4: f64 = -1.653_390_220_546_525_1e-06;
    const P5: f64 = 4.138_136_797_057_238_4e-08;

    let r = hi - lo;
    let t = r * r;
    let c = r - (t * (P1 + (t * (P2 + (t * (P3 + (t * (P4 + (t * P5)))))))));
    let y = 1.0 - ((lo - ((r * c) / (2.0 - c))) - hi);
    ldexp(y, k)
}

/// Go 1.27 `math.Exp` matching `exp_amd64.s` (`avxfma` path) bit-for-bit.
pub fn exp(x: f64) -> f64 {
    const LOG2E: f64 = 1.442_695_040_888_963_4;
    const LN2U: f64 = 0.693_147_180_559_662_956_511_601_805_686_950_683_593_75;
    const LN2L: f64 = 0.282_352_905_630_315_771_225_884_481_750_134_360_255_254_120_68e-12;
    const OVERFLOW: f64 = 7.097_827_128_933_84e+02;

    const C0: f64 = 0.5;
    const C1: f64 = 1.0;
    const C2: f64 = 2.0;
    const C3: f64 = 1.666_666_666_666_666_6e-1;
    const C4: f64 = 4.166_666_666_666_666_6e-2;
    const C5: f64 = 8.333_333_333_333_333_e-3;
    const C6: f64 = 1.388_888_888_888_888_9e-3;
    const C7: f64 = 1.984_126_984_126_984_e-4;
    const C8: f64 = 2.480_158_730_158_73e-5;

    let bx = x.to_bits();
    let dx = bx & !SIGN_MASK;
    if dx >= UVINF {
        if bx == (SIGN_MASK | UVINF) {
            return 0.0;
        }
        return x;
    }
    if x > OVERFLOW {
        return f64::INFINITY;
    }
    // CVTSD2SL rounds to nearest even (IEEE round-to-even).
    let k_f = round_to_even(x * LOG2E);
    // Guard against huge negative x where CVTSD2SL yields 0x80000000 (-2147483648 -> underflow).
    if k_f < -1075.0 {
        return 0.0;
    }
    let mut k = k_f as i32;
    let kf = k as f64;
    // VFNMADD231SD: x0 = -(kf * LN2U) + x0
    let mut r = (-kf).mul_add(LN2U, x);
    r = (-kf).mul_add(LN2L, r);
    r *= 0.0625;

    let mut p = C8;
    p = p.mul_add(r, C7);
    p = p.mul_add(r, C6);
    p = p.mul_add(r, C5);
    p = p.mul_add(r, C4);
    p = p.mul_add(r, C3);
    p = p.mul_add(r, C0);
    p = p.mul_add(r, C1);
    let mut x0 = r * p;
    x0 = (x0 + C2) * x0;
    x0 = (x0 + C2) * x0;
    x0 = (x0 + C2) * x0;
    let x1 = x0 + C2;
    x0 = x0.mul_add(x1, C1);

    k += 0x3FF;
    if k <= 0 {
        if k < -52 {
            return 0.0;
        }
        let scale = f64::from_bits(((k + 0x3FE) as u64) << 52);
        x0 *= scale;
        k = 1;
    } else if k >= 0x7FF {
        return f64::INFINITY;
    }
    let scale = f64::from_bits((k as u64) << 52);
    x0 * scale
}

/// Go 1.27 `portablemath.Exp2`.
pub fn exp2(x: f64) -> f64 {
    const LN2_HI: f64 = 6.931_471_803_691_238_e-01;
    const LN2_LO: f64 = 1.908_214_929_270_587_7e-10;
    const OVERFLOW: f64 = 1.023_999_999_999_999_9e+03;
    const UNDERFLOW: f64 = -1.074_0e+03;

    if is_nan(x) {
        return x;
    }
    if x > OVERFLOW {
        return f64::INFINITY;
    }
    if x < UNDERFLOW {
        return 0.0;
    }
    let k = if x > 0.0 {
        (x + 0.5) as i32
    } else if x < 0.0 {
        (x - 0.5) as i32
    } else {
        0
    };
    let t = x - (k as f64);
    let hi = t * LN2_HI;
    let lo = -t * LN2_LO;
    expmulti(hi, lo, k)
}

/// Go 1.27 `math.Expm1`.
pub fn expm1(mut x: f64) -> f64 {
    const OTHRESHOLD: f64 = 7.097_827_128_933_84e+02;
    const LN2_X56: f64 = 3.881_624_211_135_694_e+01;
    const LN2_HALF_X3: f64 = 1.039_720_770_839_918_e+00;
    const LN2_HALF: f64 = 3.465_735_902_799_726_5e-01;
    const LN2_HI: f64 = 6.931_471_803_691_238_e-01;
    const LN2_LO: f64 = 1.908_214_929_270_587_7e-10;
    const INV_LN2: f64 = 1.442_695_040_888_963_4e+00;
    const TINY: f64 = 1.0 / ((1u64 << 54) as f64);
    const Q1: f64 = -3.333_333_333_333_313_e-02;
    const Q2: f64 = 1.587_301_587_254_814_6e-03;
    const Q3: f64 = -7.936_507_578_674_879_e-05;
    const Q4: f64 = 4.008_217_827_329_362_4e-06;
    const Q5: f64 = -2.010_992_181_836_243_7e-07;

    if is_inf(x, 1) || is_nan(x) {
        return x;
    }
    if is_inf(x, -1) {
        return -1.0;
    }
    let sign = x < 0.0;
    let absx = if sign { -x } else { x };
    if absx >= LN2_X56 {
        if sign {
            return -1.0;
        }
        if absx >= OTHRESHOLD {
            return f64::INFINITY;
        }
    }
    let mut c = 0.0f64;
    let k: i32;
    if absx > LN2_HALF {
        let (hi, lo);
        if absx < LN2_HALF_X3 {
            if !sign {
                hi = x - LN2_HI;
                lo = LN2_LO;
                k = 1;
            } else {
                hi = x + LN2_HI;
                lo = -LN2_LO;
                k = -1;
            }
        } else {
            k = if !sign {
                (INV_LN2 * x + 0.5) as i32
            } else {
                (INV_LN2 * x - 0.5) as i32
            };
            let t = k as f64;
            hi = x - t * LN2_HI;
            lo = t * LN2_LO;
        }
        x = hi - lo;
        c = (hi - x) - lo;
    } else if absx < TINY {
        return x;
    } else {
        k = 0;
    }
    let hfx = 0.5 * x;
    let hxs = x * hfx;
    let r1 = 1.0 + hxs * (Q1 + hxs * (Q2 + hxs * (Q3 + hxs * (Q4 + hxs * Q5))));
    let t = 3.0 - r1 * hfx;
    let mut e = hxs * ((r1 - t) / (6.0 - x * t));
    if k == 0 {
        return x - (x * e - hxs);
    }
    e = x * (e - c) - c;
    e -= hxs;
    if k == -1 {
        return 0.5 * (x - e) - 0.5;
    }
    if k == 1 {
        if x < -0.25 {
            return -2.0 * (e - (x + 0.5));
        }
        return 1.0 + 2.0 * (x - e);
    }
    if k <= -2 || k > 56 {
        let mut y = 1.0 - (e - x);
        y = f64::from_bits(y.to_bits().wrapping_add((k as i64 as u64) << 52));
        return y - 1.0;
    }
    if k < 20 {
        let t = f64::from_bits(0x3ff0_0000_0000_0000u64 - (0x0020_0000_0000_0000u64 >> (k as u32)));
        let mut y = t - (e - x);
        y = f64::from_bits(y.to_bits().wrapping_add((k as i64 as u64) << 52));
        return y;
    }
    let t = f64::from_bits(((0x3ff - k) as u64) << 52);
    let mut y = x - (e + t);
    y += 1.0;
    y = f64::from_bits(y.to_bits().wrapping_add((k as i64 as u64) << 52));
    y
}

fn is_odd_int(x: f64) -> bool {
    if abs(x) >= ((1u64 << 53) as f64) {
        return false;
    }
    let (xi, xf) = modf(x);
    xf == 0.0 && ((xi as i64) & 1) == 1
}

/// Go 1.27 `math.Pow` matching Go amd64 `math.Pow` bit-for-bit.
pub fn pow(x: f64, y: f64) -> f64 {
    if y == 0.0 || x == 1.0 {
        return 1.0;
    }
    if y == 1.0 {
        return x;
    }
    if is_nan(x) || is_nan(y) {
        return go_nan();
    }
    if x == 0.0 {
        if y < 0.0 {
            if signbit(x) && is_odd_int(y) {
                return f64::NEG_INFINITY;
            }
            return f64::INFINITY;
        }
        if signbit(x) && is_odd_int(y) {
            return x;
        }
        return 0.0;
    }
    if is_inf(y, 0) {
        if x == -1.0 {
            return 1.0;
        }
        if (abs(x) < 1.0) == is_inf(y, 1) {
            return 0.0;
        }
        return f64::INFINITY;
    }
    if is_inf(x, 0) {
        if is_inf(x, -1) {
            return pow(1.0 / x, -y);
        }
        return if y < 0.0 { 0.0 } else { f64::INFINITY };
    }
    if y == 0.5 {
        return sqrt(x);
    }
    if y == -0.5 {
        return 1.0 / sqrt(x);
    }

    let (mut yi, mut yf) = modf(abs(y));
    if yf != 0.0 && x < 0.0 {
        return go_nan();
    }
    if yi >= ((1u64 << 63) as f64) {
        if x == -1.0 {
            return 1.0;
        }
        if (abs(x) < 1.0) == (y > 0.0) {
            return 0.0;
        }
        return f64::INFINITY;
    }

    let mut a1 = 1.0f64;
    let mut ae = 0i32;

    if yf != 0.0 {
        if yf > 0.5 {
            yf -= 1.0;
            yi += 1.0;
        }
        a1 = exp(yf * log(x));
    }

    let (mut x1, mut xe) = frexp(x);
    let mut i = yi as i64;
    while i != 0 {
        if !(-(1 << 12)..=(1 << 12)).contains(&xe) {
            ae += xe;
            break;
        }
        if (i & 1) == 1 {
            a1 *= x1;
            ae += xe;
        }
        x1 *= x1;
        xe <<= 1;
        if x1 < 0.5 {
            x1 += x1;
            xe -= 1;
        }
        i >>= 1;
    }

    if y < 0.0 {
        a1 = 1.0 / a1;
        ae = -ae;
    }
    ldexp(a1, ae)
}

// ---------------------------------------------------------------------------
// Trigonometric functions (Go 1.27 trig_reduce.go, sin.go, tan.go, asin.go, atan.go, atan2.go)
// ---------------------------------------------------------------------------

const REDUCE_THRESHOLD: f64 = (1u64 << 29) as f64;

const M_PI4: [u64; 20] = [
    0x0000_0000_0000_0001,
    0x45f3_06dc_9c88_2a53,
    0xf84e_afa3_ea69_bb81,
    0xb6c5_2b32_7887_2083,
    0xfca2_c757_bd77_8ac3,
    0x6e48_dc74_849b_a5c0,
    0x0c92_5dd4_13a3_2439,
    0xfc3b_d639_6253_4e7d,
    0xd104_6bea_5d76_8909,
    0xd338_e04d_68be_fc82,
    0x7323_ac73_06a6_73e9,
    0x3908_bf17_7bf2_5076,
    0x3ff1_2fff_bc0b_301f,
    0xde5e_2316_b414_da3e,
    0xda6c_fd9e_4f96_136e,
    0x9e8c_7ecd_3cbf_d45a,
    0xea4f_758f_d7cb_e2f6,
    0x7a0e_73ef_14a5_25d4,
    0xd7f6_bf62_3f1a_ba10,
    0xac06_608d_f8f6_d757,
];

fn trig_reduce(x: f64) -> (u64, f64) {
    const PI4: f64 = PI / 4.0;
    if x < PI4 {
        return (0, x);
    }
    let mut ix = x.to_bits();
    let exp = (((ix >> SHIFT) & MASK) as i32) - BIAS - SHIFT as i32;
    ix &= !(MASK << SHIFT);
    ix |= 1u64 << SHIFT;
    let digit = ((exp + 61) as usize) / 64;
    let bitshift = ((exp + 61) as u32) % 64;

    let shl_or = |a: u64, b: u64, s: u32| -> u64 {
        if s == 0 {
            a
        } else {
            (a << s) | (b >> (64 - s))
        }
    };
    let z0 = shl_or(M_PI4[digit], M_PI4[digit + 1], bitshift);
    let z1 = shl_or(M_PI4[digit + 1], M_PI4[digit + 2], bitshift);
    let z2 = shl_or(M_PI4[digit + 2], M_PI4[digit + 3], bitshift);

    let z2hi = (((z2 as u128) * (ix as u128)) >> 64) as u64;
    let z1p = (z1 as u128) * (ix as u128);
    let z1hi = (z1p >> 64) as u64;
    let z1lo = z1p as u64;
    let z0lo = z0.wrapping_mul(ix);

    let (lo, carry) = z1lo.overflowing_add(z2hi);
    let hi = z0lo.wrapping_add(z1hi).wrapping_add(u64::from(carry));

    let mut j = hi >> 61;
    let mut hi = (hi << 3) | (lo >> 61);
    let lz = hi.leading_zeros();
    let e = (BIAS as u64).wrapping_sub((lz + 1) as u64);
    let sh = lz + 1;
    hi = if sh > 64 {
        0
    } else if sh == 64 {
        lo
    } else {
        (hi << sh) | (lo >> (64 - sh))
    };
    hi >>= 64 - SHIFT;
    hi |= e << SHIFT;
    let mut z = f64::from_bits(hi);
    if (j & 1) == 1 {
        j = (j + 1) & 7;
        z -= 1.0;
    }
    (j, z * PI4)
}

const SIN_COEFFS: [f64; 6] = [
    1.589_623_015_765_465_680_60e-10,
    -2.505_074_776_285_780_728_66e-8,
    2.755_731_362_138_572_452_13e-6,
    -1.984_126_982_958_953_859_96e-4,
    8.333_333_333_322_118_588_78e-3,
    -1.666_666_666_666_663_072_95e-1,
];

const COS_COEFFS: [f64; 6] = [
    -1.135_853_652_138_768_173_00e-11,
    2.087_570_084_197_473_167_78e-9,
    -2.755_731_417_929_673_881_12e-7,
    2.480_158_728_885_170_453_48e-5,
    -1.388_888_888_887_305_641_16e-3,
    4.166_666_666_666_659_292_18e-2,
];

const PI4A: f64 = 7.853_981_256_484_985_e-1;
const PI4B: f64 = 3.774_894_707_930_798_e-8;
const PI4C: f64 = 2.695_151_429_079_059_5e-15;

/// Go 1.27 `math.Sin`.
pub fn sin(mut x: f64) -> f64 {
    if x == 0.0 || is_nan(x) {
        return x;
    }
    if is_inf(x, 0) {
        return go_nan();
    }
    let mut sign = false;
    if x < 0.0 {
        x = -x;
        sign = true;
    }
    let (mut j, z) = if x >= REDUCE_THRESHOLD {
        trig_reduce(x)
    } else {
        let mut j = (x * (4.0 / PI)) as u64;
        let mut y = j as f64;
        if (j & 1) == 1 {
            j += 1;
            y += 1.0;
        }
        j &= 7;
        (j, ((x - y * PI4A) - y * PI4B) - y * PI4C)
    };
    if j > 3 {
        sign = !sign;
        j -= 4;
    }
    let zz = z * z;
    let y = if j == 1 || j == 2 {
        1.0 - 0.5 * zz
            + zz * zz
                * (((((COS_COEFFS[0] * zz + COS_COEFFS[1]) * zz + COS_COEFFS[2]) * zz
                    + COS_COEFFS[3])
                    * zz
                    + COS_COEFFS[4])
                    * zz
                    + COS_COEFFS[5])
    } else {
        z + z
            * zz
            * (((((SIN_COEFFS[0] * zz + SIN_COEFFS[1]) * zz + SIN_COEFFS[2]) * zz + SIN_COEFFS[3])
                * zz
                + SIN_COEFFS[4])
                * zz
                + SIN_COEFFS[5])
    };
    if sign { -y } else { y }
}

/// Go 1.27 `math.Cos`.
pub fn cos(x: f64) -> f64 {
    if is_nan(x) || is_inf(x, 0) {
        return go_nan();
    }
    let mut sign = false;
    let x = abs(x);
    let (mut j, z) = if x >= REDUCE_THRESHOLD {
        trig_reduce(x)
    } else {
        let mut j = (x * (4.0 / PI)) as u64;
        let mut y = j as f64;
        if (j & 1) == 1 {
            j += 1;
            y += 1.0;
        }
        j &= 7;
        (j, ((x - y * PI4A) - y * PI4B) - y * PI4C)
    };
    if j > 3 {
        j -= 4;
        sign = !sign;
    }
    if j > 1 {
        sign = !sign;
    }
    let zz = z * z;
    let y = if j == 1 || j == 2 {
        z + z
            * zz
            * (((((SIN_COEFFS[0] * zz + SIN_COEFFS[1]) * zz + SIN_COEFFS[2]) * zz + SIN_COEFFS[3])
                * zz
                + SIN_COEFFS[4])
                * zz
                + SIN_COEFFS[5])
    } else {
        1.0 - 0.5 * zz
            + zz * zz
                * (((((COS_COEFFS[0] * zz + COS_COEFFS[1]) * zz + COS_COEFFS[2]) * zz
                    + COS_COEFFS[3])
                    * zz
                    + COS_COEFFS[4])
                    * zz
                    + COS_COEFFS[5])
    };
    if sign { -y } else { y }
}

/// Go 1.27 `math.Tan`.
pub fn tan(mut x: f64) -> f64 {
    const TAN_P: [f64; 3] = [
        -1.30936939181383777646e4,
        1.15351664838587416140e6,
        -1.79565251976484877988e7,
    ];
    const TAN_Q: [f64; 5] = [
        1.00000000000000000000e0,
        1.36812963470692954678e4,
        -1.32089234440210967447e6,
        2.50083801823357915839e7,
        -5.38695755929454629881e7,
    ];

    if x == 0.0 || is_nan(x) {
        return x;
    }
    if is_inf(x, 0) {
        return go_nan();
    }
    let mut sign = false;
    if x < 0.0 {
        x = -x;
        sign = true;
    }
    let (j, z) = if x >= REDUCE_THRESHOLD {
        trig_reduce(x)
    } else {
        let mut j = (x * (4.0 / PI)) as u64;
        let mut y = j as f64;
        if (j & 1) == 1 {
            j += 1;
            y += 1.0;
        }
        (j, ((x - y * PI4A) - y * PI4B) - y * PI4C)
    };
    let zz = z * z;
    let mut y = if zz > 1e-14 {
        z + z
            * (zz * ((TAN_P[0] * zz + TAN_P[1]) * zz + TAN_P[2])
                / ((((zz + TAN_Q[1]) * zz + TAN_Q[2]) * zz + TAN_Q[3]) * zz + TAN_Q[4]))
    } else {
        z
    };
    if (j & 2) == 2 {
        y = -1.0 / y;
    }
    if sign { -y } else { y }
}

fn xatan(x: f64) -> f64 {
    const P0: f64 = -8.750_608_600_031_904_e-01;
    const P1: f64 = -1.615_753_718_733_365_e+01;
    const P2: f64 = -7.500_855_792_314_705_e+01;
    const P3: f64 = -1.228_866_684_490_136_2e+02;
    const P4: f64 = -6.485_021_904_942_025_e+01;
    const Q0: f64 = 2.485_846_490_142_306_3e+01;
    const Q1: f64 = 1.650_270_098_316_988_5e+02;
    const Q2: f64 = 4.328_810_604_912_902_7e+02;
    const Q3: f64 = 4.853_903_996_359_137_e+02;
    const Q4: f64 = 1.945_506_571_482_614_e+02;

    let mut z = x * x;
    z = z * ((((P0 * z + P1) * z + P2) * z + P3) * z + P4)
        / (((((z + Q0) * z + Q1) * z + Q2) * z + Q3) * z + Q4);
    x * z + x
}

fn satan(x: f64) -> f64 {
    const MOREBITS: f64 = 6.123_233_995_736_766_e-17;
    const TAN3PIO8: f64 = 2.414_213_562_373_095;
    if x <= 0.66 {
        return xatan(x);
    }
    if x > TAN3PIO8 {
        return PI / 2.0 - xatan(1.0 / x) + MOREBITS;
    }
    PI / 4.0 + xatan((x - 1.0) / (x + 1.0)) + 0.5 * MOREBITS
}

/// Go 1.27 `math.Atan`.
pub fn atan(x: f64) -> f64 {
    if x == 0.0 || is_nan(x) {
        return x;
    }
    if x > 0.0 { satan(x) } else { -satan(-x) }
}

/// Go 1.27 `math.Atan2`.
pub fn atan2(y: f64, x: f64) -> f64 {
    if is_nan(y) || is_nan(x) {
        return go_nan();
    }
    if y == 0.0 {
        if x >= 0.0 && !signbit(x) {
            return copysign(0.0, y);
        }
        return copysign(PI, y);
    }
    if x == 0.0 {
        return copysign(PI / 2.0, y);
    }
    if is_inf(x, 0) {
        if is_inf(x, 1) {
            if is_inf(y, 0) {
                return copysign(PI / 4.0, y);
            }
            return copysign(0.0, y);
        }
        if is_inf(y, 0) {
            return copysign(3.0 * PI / 4.0, y);
        }
        return copysign(PI, y);
    }
    if is_inf(y, 0) {
        return copysign(PI / 2.0, y);
    }
    let q = atan(y / x);
    if x < 0.0 {
        if q <= 0.0 {
            return q + PI;
        }
        return q - PI;
    }
    q
}

/// Go 1.27 `math.Asin`.
pub fn asin(mut x: f64) -> f64 {
    if x == 0.0 || is_nan(x) {
        return x;
    }
    let mut sign = false;
    if x < 0.0 {
        x = -x;
        sign = true;
    }
    if x > 1.0 {
        return go_nan();
    }
    let temp = sqrt(1.0 - x * x);
    let res = if x > 0.7 {
        PI / 2.0 - satan(temp / x)
    } else {
        satan(x / temp)
    };
    if sign { -res } else { res }
}

/// Go 1.27 `math.Acos`.
pub fn acos(x: f64) -> f64 {
    PI / 2.0 - asin(x)
}

// ---------------------------------------------------------------------------
// Hyperbolic functions (Go 1.27 sinh.go, tanh.go, asinh.go, acosh.go, atanh.go)
// ---------------------------------------------------------------------------

/// Go 1.27 `math.Sinh`.
pub fn sinh(mut x: f64) -> f64 {
    const P0: f64 = -0.6307673640497716991184787251e+6;
    const P1: f64 = -0.8991272022039509355398013511e+5;
    const P2: f64 = -0.2894211355989563807284660366e+4;
    const P3: f64 = -0.2630563213397497062819489e+2;
    const Q0: f64 = -0.6307673640497716991212077277e+6;
    const Q1: f64 = 0.1521517378790019070696485176e+5;
    const Q2: f64 = -0.173678953558233699533450911e+3;

    if is_nan(x) {
        return x;
    }
    let mut sign = false;
    if x < 0.0 {
        x = -x;
        sign = true;
    }
    let temp = if x > 21.0 {
        exp(x) * 0.5
    } else if x > 0.5 {
        let ex = exp(x);
        (ex - 1.0 / ex) * 0.5
    } else {
        let sq = x * x;
        let num = (((P3 * sq + P2) * sq + P1) * sq + P0) * x;
        num / (((sq + Q2) * sq + Q1) * sq + Q0)
    };
    if sign { -temp } else { temp }
}

/// Go 1.27 `math.Cosh`.
pub fn cosh(x: f64) -> f64 {
    if is_nan(x) {
        return x;
    }
    let x = abs(x);
    if x > 21.0 {
        return exp(x) * 0.5;
    }
    let ex = exp(x);
    (ex + 1.0 / ex) * 0.5
}

/// Go 1.27 `math.Tanh`.
pub fn tanh(x: f64) -> f64 {
    const MAXLOG: f64 = 8.802_969_193_111_305_e+01;
    const TANH_P: [f64; 3] = [
        -9.643_991_794_250_522_e-1,
        -9.928_772_310_019_186_e1,
        -1.614_687_684_417_084_5e3,
    ];
    const TANH_Q: [f64; 3] = [
        1.128_116_784_916_329_3e2,
        2.235_488_390_601_004_5e3,
        4.844_063_053_251_255_e3,
    ];

    if is_nan(x) {
        return x;
    }
    let mut z = abs(x);
    if z > 0.5 * MAXLOG {
        return if x < 0.0 { -1.0 } else { 1.0 };
    }
    if z >= 0.625 {
        let s = exp(2.0 * z);
        z = 1.0 - 2.0 / (s + 1.0);
        if x < 0.0 {
            z = -z;
        }
        return z;
    }
    if x == 0.0 {
        return x;
    }
    let s = x * x;
    x + x * s * ((TANH_P[0] * s + TANH_P[1]) * s + TANH_P[2])
        / (((s + TANH_Q[0]) * s + TANH_Q[1]) * s + TANH_Q[2])
}

/// Go 1.27 `math.Asinh`.
pub fn asinh(mut x: f64) -> f64 {
    const NEAR_ZERO: f64 = 1.0 / ((1u64 << 28) as f64);
    const LARGE: f64 = (1u64 << 28) as f64;
    if is_nan(x) || is_inf(x, 0) {
        return x;
    }
    let mut sign = false;
    if x < 0.0 {
        x = -x;
        sign = true;
    }
    let temp = if x > LARGE {
        log(x) + LN_2
    } else if x > 2.0 {
        log(2.0 * x + 1.0 / (sqrt(x * x + 1.0) + x))
    } else if x < NEAR_ZERO {
        x
    } else {
        log1p(x + x * x / (1.0 + sqrt(1.0 + x * x)))
    };
    if sign { -temp } else { temp }
}

/// Go 1.27 `math.Acosh`.
pub fn acosh(x: f64) -> f64 {
    const LARGE: f64 = (1u64 << 28) as f64;
    if x < 1.0 || is_nan(x) {
        return go_nan();
    }
    if x == 1.0 {
        return 0.0;
    }
    if x >= LARGE {
        return log(x) + LN_2;
    }
    if x > 2.0 {
        return log(2.0 * x - 1.0 / (x + sqrt(x * x - 1.0)));
    }
    let t = x - 1.0;
    log1p(t + sqrt(2.0 * t + t * t))
}

/// Go 1.27 `math.Atanh`.
pub fn atanh(mut x: f64) -> f64 {
    const NEAR_ZERO: f64 = 1.0 / ((1u64 << 28) as f64);
    if !(-1.0..=1.0).contains(&x) || is_nan(x) {
        return go_nan();
    }
    if x == 1.0 {
        return f64::INFINITY;
    }
    if x == -1.0 {
        return f64::NEG_INFINITY;
    }
    let mut sign = false;
    if x < 0.0 {
        x = -x;
        sign = true;
    }
    let temp = if x < NEAR_ZERO {
        x
    } else if x < 0.5 {
        let t = x + x;
        0.5 * log1p(t + t * x / (1.0 - x))
    } else {
        0.5 * log1p((x + x) / (1.0 - x))
    };
    if sign { -temp } else { temp }
}
