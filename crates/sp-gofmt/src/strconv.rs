// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Go 1.24 `strconv` compatible float/integer parsing, formatting, and string quoting.

use std::fmt;

#[derive(Clone, Copy)]
struct FloatInfo {
    mantbits: u32,
    expbits: u32,
    bias: i32,
}

const FLOAT32_INFO: FloatInfo = FloatInfo {
    mantbits: 23,
    expbits: 8,
    bias: -127,
};
const FLOAT64_INFO: FloatInfo = FloatInfo {
    mantbits: 52,
    expbits: 11,
    bias: -1023,
};

const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";
const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";

/// Error kind returned by [`parse_float`], [`parse_int`], and [`parse_uint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumErrorKind {
    Syntax,
    Range,
    InvalidBase(i32),
    InvalidBitSize(i32),
}

/// Error returned by Go-compatible numeric parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NumError {
    pub func: &'static str,
    pub num: String,
    pub kind: NumErrorKind,
}

impl fmt::Display for NumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "strconv.{}: parsing {}: ", self.func, quote(&self.num))?;
        match self.kind {
            NumErrorKind::Syntax => f.write_str("invalid syntax"),
            NumErrorKind::Range => f.write_str("value out of range"),
            NumErrorKind::InvalidBase(b) => write!(f, "invalid base {b}"),
            NumErrorKind::InvalidBitSize(b) => write!(f, "invalid bit size {b}"),
        }
    }
}

impl std::error::Error for NumError {}

#[inline]
fn lower_ascii(c: u8) -> u8 {
    c | (b'x' - b'X')
}

// ---------------------------------------------------------------------------
// Multiprecision decimal (matches Go 1.24 strconv/decimal.go)
// ---------------------------------------------------------------------------

struct Decimal {
    d: [u8; 800],
    nd: usize,
    dp: i32,
    neg: bool,
    trunc: bool,
}

const MAX_SHIFT: u32 = 60;

struct LeftCheat {
    delta: i32,
    cutoff: &'static [u8],
}

const LEFT_CHEATS: [LeftCheat; 61] = [
    LeftCheat {
        delta: 0,
        cutoff: b"",
    },
    LeftCheat {
        delta: 1,
        cutoff: b"5",
    },
    LeftCheat {
        delta: 1,
        cutoff: b"25",
    },
    LeftCheat {
        delta: 1,
        cutoff: b"125",
    },
    LeftCheat {
        delta: 2,
        cutoff: b"625",
    },
    LeftCheat {
        delta: 2,
        cutoff: b"3125",
    },
    LeftCheat {
        delta: 2,
        cutoff: b"15625",
    },
    LeftCheat {
        delta: 3,
        cutoff: b"78125",
    },
    LeftCheat {
        delta: 3,
        cutoff: b"390625",
    },
    LeftCheat {
        delta: 3,
        cutoff: b"1953125",
    },
    LeftCheat {
        delta: 4,
        cutoff: b"9765625",
    },
    LeftCheat {
        delta: 4,
        cutoff: b"48828125",
    },
    LeftCheat {
        delta: 4,
        cutoff: b"244140625",
    },
    LeftCheat {
        delta: 4,
        cutoff: b"1220703125",
    },
    LeftCheat {
        delta: 5,
        cutoff: b"6103515625",
    },
    LeftCheat {
        delta: 5,
        cutoff: b"30517578125",
    },
    LeftCheat {
        delta: 5,
        cutoff: b"152587890625",
    },
    LeftCheat {
        delta: 6,
        cutoff: b"762939453125",
    },
    LeftCheat {
        delta: 6,
        cutoff: b"3814697265625",
    },
    LeftCheat {
        delta: 6,
        cutoff: b"19073486328125",
    },
    LeftCheat {
        delta: 7,
        cutoff: b"95367431640625",
    },
    LeftCheat {
        delta: 7,
        cutoff: b"476837158203125",
    },
    LeftCheat {
        delta: 7,
        cutoff: b"2384185791015625",
    },
    LeftCheat {
        delta: 7,
        cutoff: b"11920928955078125",
    },
    LeftCheat {
        delta: 8,
        cutoff: b"59604644775390625",
    },
    LeftCheat {
        delta: 8,
        cutoff: b"298023223876953125",
    },
    LeftCheat {
        delta: 8,
        cutoff: b"1490116119384765625",
    },
    LeftCheat {
        delta: 9,
        cutoff: b"7450580596923828125",
    },
    LeftCheat {
        delta: 9,
        cutoff: b"37252902984619140625",
    },
    LeftCheat {
        delta: 9,
        cutoff: b"186264514923095703125",
    },
    LeftCheat {
        delta: 10,
        cutoff: b"931322574615478515625",
    },
    LeftCheat {
        delta: 10,
        cutoff: b"4656612873077392578125",
    },
    LeftCheat {
        delta: 10,
        cutoff: b"23283064365386962890625",
    },
    LeftCheat {
        delta: 10,
        cutoff: b"116415321826934814453125",
    },
    LeftCheat {
        delta: 11,
        cutoff: b"582076609134674072265625",
    },
    LeftCheat {
        delta: 11,
        cutoff: b"2910383045673370361328125",
    },
    LeftCheat {
        delta: 11,
        cutoff: b"14551915228366851806640625",
    },
    LeftCheat {
        delta: 12,
        cutoff: b"72759576141834259033203125",
    },
    LeftCheat {
        delta: 12,
        cutoff: b"363797880709171295166015625",
    },
    LeftCheat {
        delta: 12,
        cutoff: b"1818989403545856475830078125",
    },
    LeftCheat {
        delta: 13,
        cutoff: b"9094947017729282379150390625",
    },
    LeftCheat {
        delta: 13,
        cutoff: b"45474735088646411895751953125",
    },
    LeftCheat {
        delta: 13,
        cutoff: b"227373675443232059478759765625",
    },
    LeftCheat {
        delta: 13,
        cutoff: b"1136868377216160297393798828125",
    },
    LeftCheat {
        delta: 14,
        cutoff: b"5684341886080801486968994140625",
    },
    LeftCheat {
        delta: 14,
        cutoff: b"28421709430404007434844970703125",
    },
    LeftCheat {
        delta: 14,
        cutoff: b"142108547152020037174224853515625",
    },
    LeftCheat {
        delta: 15,
        cutoff: b"710542735760100185871124267578125",
    },
    LeftCheat {
        delta: 15,
        cutoff: b"3552713678800500929355621337890625",
    },
    LeftCheat {
        delta: 15,
        cutoff: b"17763568394002504646778106689453125",
    },
    LeftCheat {
        delta: 16,
        cutoff: b"88817841970012523233890533447265625",
    },
    LeftCheat {
        delta: 16,
        cutoff: b"444089209850062616169452667236328125",
    },
    LeftCheat {
        delta: 16,
        cutoff: b"2220446049250313080847263336181640625",
    },
    LeftCheat {
        delta: 16,
        cutoff: b"11102230246251565404236316680908203125",
    },
    LeftCheat {
        delta: 17,
        cutoff: b"55511151231257827021181583404541015625",
    },
    LeftCheat {
        delta: 17,
        cutoff: b"277555756156289135105907917022705078125",
    },
    LeftCheat {
        delta: 17,
        cutoff: b"1387778780781445675529539585113525390625",
    },
    LeftCheat {
        delta: 18,
        cutoff: b"6938893903907228377647697925567626953125",
    },
    LeftCheat {
        delta: 18,
        cutoff: b"34694469519536141888238489627838134765625",
    },
    LeftCheat {
        delta: 18,
        cutoff: b"173472347597680709441192448139190673828125",
    },
    LeftCheat {
        delta: 19,
        cutoff: b"867361737988403547205962240695953369140625",
    },
];

impl Decimal {
    fn new() -> Self {
        Self {
            d: [0; 800],
            nd: 0,
            dp: 0,
            neg: false,
            trunc: false,
        }
    }

    fn trim(&mut self) {
        while self.nd > 0 && self.d[self.nd - 1] == b'0' {
            self.nd -= 1;
        }
        if self.nd == 0 {
            self.dp = 0;
        }
    }

    fn assign(&mut self, mut v: u64) {
        let mut buf = [0u8; 24];
        let mut n = 0usize;
        while v > 0 {
            let v1 = v / 10;
            let rem = v - 10 * v1;
            buf[n] = (rem as u8) + b'0';
            n += 1;
            v = v1;
        }
        self.nd = 0;
        while n > 0 {
            n -= 1;
            self.d[self.nd] = buf[n];
            self.nd += 1;
        }
        self.dp = self.nd as i32;
        self.trunc = false;
        self.trim();
    }

    fn right_shift(&mut self, k: u32) {
        let mut r = 0usize;
        let mut w = 0usize;
        let mut n: u64 = 0;
        while (n >> k) == 0 {
            if r >= self.nd {
                if n == 0 {
                    self.nd = 0;
                    return;
                }
                while (n >> k) == 0 {
                    n *= 10;
                    r += 1;
                }
                break;
            }
            let c = self.d[r] as u64;
            n = n * 10 + c - b'0' as u64;
            r += 1;
        }
        self.dp -= (r as i32) - 1;

        let mask: u64 = (1u64 << k) - 1;
        while r < self.nd {
            let c = self.d[r] as u64;
            let dig = n >> k;
            n &= mask;
            self.d[w] = (dig as u8) + b'0';
            w += 1;
            n = n * 10 + c - b'0' as u64;
            r += 1;
        }
        while n > 0 {
            let dig = n >> k;
            n &= mask;
            if w < self.d.len() {
                self.d[w] = (dig as u8) + b'0';
                w += 1;
            } else if dig > 0 {
                self.trunc = true;
            }
            n *= 10;
        }
        self.nd = w;
        self.trim();
    }

    fn prefix_is_less_than(b: &[u8], s: &[u8]) -> bool {
        for (i, &sc) in s.iter().enumerate() {
            if i >= b.len() {
                return true;
            }
            if b[i] != sc {
                return b[i] < sc;
            }
        }
        false
    }

    fn left_shift(&mut self, k: u32) {
        let mut delta = LEFT_CHEATS[k as usize].delta;
        if Self::prefix_is_less_than(&self.d[..self.nd], LEFT_CHEATS[k as usize].cutoff) {
            delta -= 1;
        }
        let mut r = self.nd;
        let mut w = (self.nd as i32 + delta) as usize;
        let mut n: u64 = 0;
        while r > 0 {
            r -= 1;
            n += ((self.d[r] - b'0') as u64) << k;
            let quo = n / 10;
            let rem = n - 10 * quo;
            w -= 1;
            if w < self.d.len() {
                self.d[w] = (rem as u8) + b'0';
            } else if rem != 0 {
                self.trunc = true;
            }
            n = quo;
        }
        while n > 0 {
            let quo = n / 10;
            let rem = n - 10 * quo;
            w -= 1;
            if w < self.d.len() {
                self.d[w] = (rem as u8) + b'0';
            } else if rem != 0 {
                self.trunc = true;
            }
            n = quo;
        }
        self.nd = ((self.nd as i32) + delta) as usize;
        if self.nd >= self.d.len() {
            self.nd = self.d.len();
        }
        self.dp += delta;
        self.trim();
    }

    fn shift(&mut self, mut k: i32) {
        if self.nd == 0 {
            return;
        }
        if k > 0 {
            while k > MAX_SHIFT as i32 {
                self.left_shift(MAX_SHIFT);
                k -= MAX_SHIFT as i32;
            }
            self.left_shift(k as u32);
        } else if k < 0 {
            while k < -(MAX_SHIFT as i32) {
                self.right_shift(MAX_SHIFT);
                k += MAX_SHIFT as i32;
            }
            self.right_shift((-k) as u32);
        }
    }

    fn should_round_up(&self, nd: i32) -> bool {
        if nd < 0 || (nd as usize) >= self.nd {
            return false;
        }
        let ndu = nd as usize;
        if self.d[ndu] == b'5' && ndu + 1 == self.nd {
            if self.trunc {
                return true;
            }
            return ndu > 0 && !(self.d[ndu - 1] - b'0').is_multiple_of(2);
        }
        self.d[ndu] >= b'5'
    }

    fn round(&mut self, nd: i32) {
        if nd < 0 || (nd as usize) >= self.nd {
            return;
        }
        if self.should_round_up(nd) {
            self.round_up(nd);
        } else {
            self.round_down(nd);
        }
    }

    fn round_down(&mut self, nd: i32) {
        if nd < 0 || (nd as usize) >= self.nd {
            return;
        }
        self.nd = nd as usize;
        self.trim();
    }

    fn round_up(&mut self, nd: i32) {
        if nd < 0 || (nd as usize) >= self.nd {
            return;
        }
        let mut i = nd as usize;
        while i > 0 {
            i -= 1;
            if self.d[i] < b'9' {
                self.d[i] += 1;
                self.nd = i + 1;
                return;
            }
        }
        self.d[0] = b'1';
        self.nd = 1;
        self.dp += 1;
    }

    fn rounded_integer(&self) -> u64 {
        if self.dp > 20 {
            return 0xFFFF_FFFF_FFFF_FFFF;
        }
        let mut i = 0i32;
        let mut n = 0u64;
        while i < self.dp && (i as usize) < self.nd {
            n = n * 10 + (self.d[i as usize] - b'0') as u64;
            i += 1;
        }
        while i < self.dp {
            n *= 10;
            i += 1;
        }
        if self.should_round_up(self.dp) {
            n += 1;
        }
        n
    }

    fn set(&mut self, s: &str) -> bool {
        let bytes = s.as_bytes();
        let mut i = 0usize;
        self.neg = false;
        self.trunc = false;
        self.nd = 0;
        self.dp = 0;

        if i >= bytes.len() {
            return false;
        }
        if bytes[i] == b'+' {
            i += 1;
        } else if bytes[i] == b'-' {
            self.neg = true;
            i += 1;
        }

        let mut sawdot = false;
        let mut sawdigits = false;
        while i < bytes.len() {
            match bytes[i] {
                b'_' => {}
                b'.' => {
                    if sawdot {
                        return false;
                    }
                    sawdot = true;
                    self.dp = self.nd as i32;
                }
                b'0'..=b'9' => {
                    sawdigits = true;
                    if bytes[i] == b'0' && self.nd == 0 {
                        self.dp -= 1;
                    } else if self.nd < self.d.len() {
                        self.d[self.nd] = bytes[i];
                        self.nd += 1;
                    } else if bytes[i] != b'0' {
                        self.trunc = true;
                    }
                }
                _ => break,
            }
            i += 1;
        }
        if !sawdigits {
            return false;
        }
        if !sawdot {
            self.dp = self.nd as i32;
        }

        if i < bytes.len() && lower_ascii(bytes[i]) == b'e' {
            i += 1;
            if i >= bytes.len() {
                return false;
            }
            let mut esign = 1i32;
            if bytes[i] == b'+' {
                i += 1;
            } else if bytes[i] == b'-' {
                i += 1;
                esign = -1;
            }
            if i >= bytes.len() || !bytes[i].is_ascii_digit() {
                return false;
            }
            let mut e = 0i32;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                if bytes[i] != b'_' && e < 10000 {
                    e = e * 10 + (bytes[i] - b'0') as i32;
                }
                i += 1;
            }
            self.dp += e * esign;
        }

        i == bytes.len()
    }

    fn float_bits(&mut self, flt: &FloatInfo) -> (u64, bool) {
        const POWTAB: [i32; 9] = [1, 3, 6, 9, 13, 16, 19, 23, 26];
        let mut overflow = false;
        let mant: u64;
        let mut exp: i32;

        if self.nd == 0 {
            mant = 0;
            exp = flt.bias;
        } else if self.dp > 310 {
            mant = 0;
            exp = (1i32 << flt.expbits) - 1 + flt.bias;
            overflow = true;
        } else if self.dp < -330 {
            mant = 0;
            exp = flt.bias;
        } else {
            exp = 0;
            while self.dp > 0 {
                let n = if (self.dp as usize) >= POWTAB.len() {
                    27
                } else {
                    POWTAB[self.dp as usize]
                };
                self.shift(-n);
                exp += n;
            }
            while self.dp < 0 || (self.dp == 0 && self.d[0] < b'5') {
                let n = if ((-self.dp) as usize) >= POWTAB.len() {
                    27
                } else {
                    POWTAB[(-self.dp) as usize]
                };
                self.shift(n);
                exp -= n;
            }
            exp -= 1;
            if exp < flt.bias + 1 {
                let n = flt.bias + 1 - exp;
                self.shift(-n);
                exp += n;
            }
            if exp - flt.bias >= (1i32 << flt.expbits) - 1 {
                mant = 0;
                exp = (1i32 << flt.expbits) - 1 + flt.bias;
                overflow = true;
            } else {
                self.shift(1 + flt.mantbits as i32);
                let mut m = self.rounded_integer();
                if m == (2u64 << flt.mantbits) {
                    m >>= 1;
                    exp += 1;
                    if exp - flt.bias >= (1i32 << flt.expbits) - 1 {
                        mant = 0;
                        exp = (1i32 << flt.expbits) - 1 + flt.bias;
                        overflow = true;
                        let mut bits = mant & ((1u64 << flt.mantbits) - 1);
                        bits |=
                            (((exp - flt.bias) & ((1 << flt.expbits) - 1)) as u64) << flt.mantbits;
                        if self.neg {
                            bits |= 1u64 << (flt.mantbits + flt.expbits);
                        }
                        return (bits, overflow);
                    }
                }
                if (m & (1u64 << flt.mantbits)) == 0 {
                    exp = flt.bias;
                }
                mant = m;
            }
        }

        let mut bits = mant & ((1u64 << flt.mantbits) - 1);
        bits |= (((exp - flt.bias) & ((1 << flt.expbits) - 1)) as u64) << flt.mantbits;
        if self.neg {
            bits |= 1u64 << (flt.mantbits + flt.expbits);
        }
        (bits, overflow)
    }
}

// ---------------------------------------------------------------------------
// FormatFloat (Go 1.24 strconv.FormatFloat exact semantics)
// ---------------------------------------------------------------------------

/// Formats `val` according to Go 1.24 `strconv.FormatFloat(val, fmt_char, prec, bit_size)`.
///
/// Supported format bytes: `'g'`, `'G'`, `'f'`, `'e'`, `'E'`, `'b'`, `'x'`, `'X'`.
/// `prec < 0` selects shortest exact decimal representation matching Go's Ryu/shortest algorithm.
/// `bit_size` must be `32` or `64` (any other value defaults to `64`).
pub fn format_float(val: f64, fmt_char: u8, prec: i32, bit_size: i32) -> String {
    let mut dst = Vec::with_capacity(prec.max(0) as usize + 24);
    append_float(&mut dst, val, fmt_char, prec, bit_size);
    String::from_utf8(dst).expect("format_float always emits ASCII")
}

/// Appends the formatted float bytes to `dst`.
pub fn append_float(dst: &mut Vec<u8>, val: f64, fmt_char: u8, mut prec: i32, bit_size: i32) {
    let (bits, flt) = if bit_size == 32 {
        ((val as f32).to_bits() as u64, &FLOAT32_INFO)
    } else {
        (val.to_bits(), &FLOAT64_INFO)
    };

    let neg = (bits >> (flt.expbits + flt.mantbits)) != 0;
    let exp_mask = (1u64 << flt.expbits) - 1;
    let mut exp = ((bits >> flt.mantbits) & exp_mask) as i32;
    let mut mant = bits & ((1u64 << flt.mantbits) - 1);

    if exp == exp_mask as i32 {
        if mant != 0 {
            dst.extend_from_slice(b"NaN");
        } else if neg {
            dst.extend_from_slice(b"-Inf");
        } else {
            dst.extend_from_slice(b"+Inf");
        }
        return;
    } else if exp == 0 {
        exp += 1;
    } else {
        mant |= 1u64 << flt.mantbits;
    }
    exp += flt.bias;

    if fmt_char == b'b' {
        fmt_b(dst, neg, mant, exp, flt);
        return;
    }
    if fmt_char == b'x' || fmt_char == b'X' {
        fmt_x(dst, prec, fmt_char, neg, mant, exp, flt);
        return;
    }

    let mut d = Decimal::new();
    d.assign(mant);
    d.shift(exp - flt.mantbits as i32);
    let shortest = prec < 0;
    if shortest {
        round_shortest(&mut d, mant, exp, flt);
        match fmt_char {
            b'e' | b'E' => prec = (d.nd as i32 - 1).max(0),
            b'f' => prec = (d.nd as i32 - d.dp).max(0),
            b'g' | b'G' => prec = d.nd as i32,
            _ => {}
        }
    } else {
        match fmt_char {
            b'e' | b'E' => d.round(prec + 1),
            b'f' => d.round(d.dp + prec),
            b'g' | b'G' => {
                if prec == 0 {
                    prec = 1;
                }
                d.round(prec);
            }
            _ => {}
        }
    }

    format_digits(dst, shortest, neg, &d, prec, fmt_char);
}

fn round_shortest(d: &mut Decimal, mant: u64, exp: i32, flt: &FloatInfo) {
    if mant == 0 {
        d.nd = 0;
        return;
    }
    let minexp = flt.bias + 1;
    if exp > minexp && 332 * (d.dp - d.nd as i32) >= 100 * (exp - flt.mantbits as i32) {
        return;
    }

    let mut upper = Decimal::new();
    upper.assign(mant * 2 + 1);
    upper.shift(exp - flt.mantbits as i32 - 1);

    let (mantlo, explo) = if mant > (1u64 << flt.mantbits) || exp == minexp {
        (mant - 1, exp)
    } else {
        (mant * 2 - 1, exp - 1)
    };
    let mut lower = Decimal::new();
    lower.assign(mantlo * 2 + 1);
    lower.shift(explo - flt.mantbits as i32 - 1);

    let inclusive = mant.is_multiple_of(2);
    let mut upperdelta: u8 = 0;

    for ui in 0i32.. {
        let mi = ui - upper.dp + d.dp;
        if mi >= d.nd as i32 {
            break;
        }
        let li = ui - upper.dp + lower.dp;
        let l = if li >= 0 && (li as usize) < lower.nd {
            lower.d[li as usize]
        } else {
            b'0'
        };
        let m = if mi >= 0 { d.d[mi as usize] } else { b'0' };
        let u = if (ui as usize) < upper.nd {
            upper.d[ui as usize]
        } else {
            b'0'
        };

        let okdown = l != m || (inclusive && li + 1 == lower.nd as i32);

        if upperdelta == 0 && m + 1 < u {
            upperdelta = 2;
        } else if upperdelta == 0 && m != u {
            upperdelta = 1;
        } else if upperdelta == 1 && (m != b'9' || u != b'0') {
            upperdelta = 2;
        }

        let okup = upperdelta > 0 && (inclusive || upperdelta > 1 || ui + 1 < upper.nd as i32);

        if okdown && okup {
            d.round(mi + 1);
            return;
        } else if okdown {
            d.round_down(mi + 1);
            return;
        } else if okup {
            d.round_up(mi + 1);
            return;
        }
    }
}

fn format_digits(
    dst: &mut Vec<u8>,
    shortest: bool,
    neg: bool,
    d: &Decimal,
    mut prec: i32,
    fmt_char: u8,
) {
    match fmt_char {
        b'e' | b'E' => fmt_e(dst, neg, d, prec, fmt_char),
        b'f' => fmt_f(dst, neg, d, prec),
        b'g' | b'G' => {
            let mut eprec = prec;
            if eprec > d.nd as i32 && (d.nd as i32) >= d.dp {
                eprec = d.nd as i32;
            }
            if shortest {
                eprec = 6;
            }
            let exp = d.dp - 1;
            if exp < -4 || exp >= eprec {
                if prec > d.nd as i32 {
                    prec = d.nd as i32;
                }
                fmt_e(dst, neg, d, (prec - 1).max(0), fmt_char + b'e' - b'g');
            } else {
                if prec > d.dp {
                    prec = d.nd as i32;
                }
                fmt_f(dst, neg, d, (prec - d.dp).max(0));
            }
        }
        _ => {
            dst.push(b'%');
            dst.push(fmt_char);
        }
    }
}

fn fmt_e(dst: &mut Vec<u8>, neg: bool, d: &Decimal, prec: i32, fmt_char: u8) {
    if neg {
        dst.push(b'-');
    }
    let ch = if d.nd != 0 { d.d[0] } else { b'0' };
    dst.push(ch);

    if prec > 0 {
        dst.push(b'.');
        let m = d.nd.min((prec + 1) as usize);
        let mut i = 1usize;
        if i < m {
            dst.extend_from_slice(&d.d[i..m]);
            i = m;
        }
        while i <= prec as usize {
            dst.push(b'0');
            i += 1;
        }
    }

    dst.push(fmt_char);
    let mut exp = if d.nd == 0 { 0 } else { d.dp - 1 };
    if exp < 0 {
        dst.push(b'-');
        exp = -exp;
    } else {
        dst.push(b'+');
    }
    if exp < 10 {
        dst.push(b'0');
        dst.push((exp as u8) + b'0');
    } else if exp < 100 {
        dst.push(((exp / 10) as u8) + b'0');
        dst.push(((exp % 10) as u8) + b'0');
    } else {
        dst.push(((exp / 100) as u8) + b'0');
        dst.push((((exp / 10) % 10) as u8) + b'0');
        dst.push(((exp % 10) as u8) + b'0');
    }
}

fn fmt_f(dst: &mut Vec<u8>, neg: bool, d: &Decimal, prec: i32) {
    if neg {
        dst.push(b'-');
    }
    if d.dp > 0 {
        let dp = d.dp as usize;
        let m = d.nd.min(dp);
        dst.extend_from_slice(&d.d[..m]);
        for _ in m..dp {
            dst.push(b'0');
        }
    } else {
        dst.push(b'0');
    }

    if prec > 0 {
        dst.push(b'.');
        for i in 0..prec {
            let j = d.dp + i;
            let ch = if j >= 0 && (j as usize) < d.nd {
                d.d[j as usize]
            } else {
                b'0'
            };
            dst.push(ch);
        }
    }
}

fn fmt_b(dst: &mut Vec<u8>, neg: bool, mant: u64, mut exp: i32, flt: &FloatInfo) {
    if neg {
        dst.push(b'-');
    }
    dst.extend_from_slice(mant.to_string().as_bytes());
    dst.push(b'p');
    exp -= flt.mantbits as i32;
    if exp >= 0 {
        dst.push(b'+');
    }
    dst.extend_from_slice(exp.to_string().as_bytes());
}

fn fmt_x(
    dst: &mut Vec<u8>,
    prec: i32,
    fmt_char: u8,
    neg: bool,
    mut mant: u64,
    mut exp: i32,
    flt: &FloatInfo,
) {
    if mant == 0 {
        exp = 0;
    }
    mant <<= 60 - flt.mantbits;
    while mant != 0 && (mant & (1u64 << 60)) == 0 {
        mant <<= 1;
        exp -= 1;
    }

    if (0..15).contains(&prec) {
        let shift = (prec as u32) * 4;
        let extra = (mant << shift) & ((1u64 << 60) - 1);
        mant >>= 60 - shift;
        if (extra | (mant & 1)) > (1u64 << 59) {
            mant += 1;
        }
        mant <<= 60 - shift;
        if (mant & (1u64 << 61)) != 0 {
            mant >>= 1;
            exp += 1;
        }
    }

    let hex = if fmt_char == b'X' {
        UPPER_HEX
    } else {
        LOWER_HEX
    };
    if neg {
        dst.push(b'-');
    }
    dst.push(b'0');
    dst.push(fmt_char);
    dst.push(b'0' + ((mant >> 60) & 1) as u8);

    mant <<= 4;
    if prec < 0 && mant != 0 {
        dst.push(b'.');
        while mant != 0 {
            dst.push(hex[((mant >> 60) & 15) as usize]);
            mant <<= 4;
        }
    } else if prec > 0 {
        dst.push(b'.');
        for _ in 0..prec {
            dst.push(hex[((mant >> 60) & 15) as usize]);
            mant <<= 4;
        }
    }

    let p_ch = if fmt_char == lower_ascii(fmt_char) {
        b'p'
    } else {
        b'P'
    };
    dst.push(p_ch);
    if exp < 0 {
        dst.push(b'-');
        exp = -exp;
    } else {
        dst.push(b'+');
    }
    if exp < 100 {
        dst.push(((exp / 10) as u8) + b'0');
        dst.push(((exp % 10) as u8) + b'0');
    } else if exp < 1000 {
        dst.push(((exp / 100) as u8) + b'0');
        dst.push((((exp / 10) % 10) as u8) + b'0');
        dst.push(((exp % 10) as u8) + b'0');
    } else {
        dst.push(((exp / 1000) as u8) + b'0');
        dst.push((((exp / 100) % 10) as u8) + b'0');
        dst.push((((exp / 10) % 10) as u8) + b'0');
        dst.push(((exp % 10) as u8) + b'0');
    }
}

// ---------------------------------------------------------------------------
// ParseFloat (Go 1.24 strconv.ParseFloat exact semantics)
// ---------------------------------------------------------------------------

fn common_prefix_len_ignore_case(s: &[u8], prefix: &[u8]) -> usize {
    let n = s.len().min(prefix.len());
    for i in 0..n {
        let mut c = s[i];
        if c.is_ascii_uppercase() {
            c += b'a' - b'A';
        }
        if c != prefix[i] {
            return i;
        }
    }
    n
}

fn parse_special_float(s: &str) -> Option<(f64, usize)> {
    let mut b = s.as_bytes();
    if b.is_empty() {
        return None;
    }
    let mut sign = 1.0f64;
    match b[0] {
        b'+' | b'-' => {
            if b[0] == b'-' {
                sign = -1.0;
            }
            b = &b[1..];
            let mut n = common_prefix_len_ignore_case(b, b"infinity");
            if n > 3 && n < 8 {
                n = 3;
            }
            if n == 3 || n == 8 {
                return Some((sign * f64::INFINITY, 1 + n));
            }
        }
        b'i' | b'I' => {
            let mut n = common_prefix_len_ignore_case(b, b"infinity");
            if n > 3 && n < 8 {
                n = 3;
            }
            if n == 3 || n == 8 {
                return Some((f64::INFINITY, n));
            }
        }
        b'n' | b'N' if common_prefix_len_ignore_case(b, b"nan") == 3 => {
            return Some((f64::NAN, 3));
        }
        _ => {}
    }
    None
}

fn underscore_ok(mut s: &[u8]) -> bool {
    let mut saw = b'^';
    let mut i = 0usize;
    if !s.is_empty() && (s[0] == b'-' || s[0] == b'+') {
        s = &s[1..];
    }
    let mut hex = false;
    if s.len() >= 2 && s[0] == b'0' && matches!(lower_ascii(s[1]), b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = lower_ascii(s[1]) == b'x';
    }
    while i < s.len() {
        let c = s[i];
        if c.is_ascii_digit() || (hex && (b'a'..=b'f').contains(&lower_ascii(c))) {
            saw = b'0';
            i += 1;
            continue;
        }
        if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
            i += 1;
            continue;
        }
        if saw == b'_' {
            return false;
        }
        saw = b'!';
        i += 1;
    }
    saw != b'_'
}

struct ReadFloatResult {
    mantissa: u64,
    exp: i32,
    neg: bool,
    trunc: bool,
    hex: bool,
    consumed: usize,
}

fn read_float(s: &str) -> Option<ReadFloatResult> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut underscores = false;
    let mut neg = false;

    if i >= bytes.len() {
        return None;
    }
    if bytes[i] == b'+' {
        i += 1;
    } else if bytes[i] == b'-' {
        neg = true;
        i += 1;
    }

    let mut base: u64 = 10;
    let mut max_mant_digits: usize = 19;
    let mut exp_char = b'e';
    let mut hex = false;
    if i + 2 < bytes.len() && bytes[i] == b'0' && lower_ascii(bytes[i + 1]) == b'x' {
        base = 16;
        max_mant_digits = 16;
        i += 2;
        exp_char = b'p';
        hex = true;
    }

    let mut mantissa: u64 = 0;
    let mut trunc = false;
    let mut sawdot = false;
    let mut sawdigits = false;
    let mut nd: i32 = 0;
    let mut nd_mant: i32 = 0;
    let mut dp: i32 = 0;

    while i < bytes.len() {
        let c = bytes[i];
        if c == b'_' {
            underscores = true;
            i += 1;
            continue;
        }
        if c == b'.' {
            if sawdot {
                break;
            }
            sawdot = true;
            dp = nd;
            i += 1;
            continue;
        }
        if c.is_ascii_digit() {
            sawdigits = true;
            if c == b'0' && nd == 0 {
                dp -= 1;
                i += 1;
                continue;
            }
            nd += 1;
            if (nd_mant as usize) < max_mant_digits {
                mantissa = mantissa * base + (c - b'0') as u64;
                nd_mant += 1;
            } else if c != b'0' {
                trunc = true;
            }
            i += 1;
            continue;
        }
        if base == 16 && (b'a'..=b'f').contains(&lower_ascii(c)) {
            sawdigits = true;
            nd += 1;
            if (nd_mant as usize) < max_mant_digits {
                mantissa = mantissa * 16 + (lower_ascii(c) - b'a' + 10) as u64;
                nd_mant += 1;
            } else {
                trunc = true;
            }
            i += 1;
            continue;
        }
        break;
    }

    if !sawdigits {
        return None;
    }
    if !sawdot {
        dp = nd;
    }
    if base == 16 {
        dp *= 4;
        nd_mant *= 4;
    }

    if i < bytes.len() && lower_ascii(bytes[i]) == exp_char {
        i += 1;
        if i >= bytes.len() {
            return None;
        }
        let mut esign = 1i32;
        if bytes[i] == b'+' {
            i += 1;
        } else if bytes[i] == b'-' {
            i += 1;
            esign = -1;
        }
        if i >= bytes.len() || !bytes[i].is_ascii_digit() {
            return None;
        }
        let mut e = 0i32;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            if bytes[i] == b'_' {
                underscores = true;
            } else if e < 10000 {
                e = e * 10 + (bytes[i] - b'0') as i32;
            }
            i += 1;
        }
        dp += e * esign;
    } else if base == 16 {
        return None;
    }

    let exp = if mantissa != 0 { dp - nd_mant } else { 0 };
    if underscores && !underscore_ok(&bytes[..i]) {
        return None;
    }

    Some(ReadFloatResult {
        mantissa,
        exp,
        neg,
        trunc,
        hex,
        consumed: i,
    })
}

fn atof_hex(
    s: &str,
    flt: &FloatInfo,
    mut mantissa: u64,
    mut exp: i32,
    neg: bool,
    trunc: bool,
) -> (f64, Option<NumError>) {
    let max_exp = (1i32 << flt.expbits) + flt.bias - 2;
    let min_exp = flt.bias + 1;
    exp += flt.mantbits as i32;

    while mantissa != 0 && (mantissa >> (flt.mantbits + 2)) == 0 {
        mantissa <<= 1;
        exp -= 1;
    }
    if trunc {
        mantissa |= 1;
    }
    while (mantissa >> (1 + flt.mantbits + 2)) != 0 {
        mantissa = (mantissa >> 1) | (mantissa & 1);
        exp += 1;
    }
    while mantissa > 1 && exp < min_exp - 2 {
        mantissa = (mantissa >> 1) | (mantissa & 1);
        exp += 1;
    }

    let mut round = mantissa & 3;
    mantissa >>= 2;
    round |= mantissa & 1;
    exp += 2;
    if round == 3 {
        mantissa += 1;
        if mantissa == (1u64 << (1 + flt.mantbits)) {
            mantissa >>= 1;
            exp += 1;
        }
    }

    if (mantissa >> flt.mantbits) == 0 {
        exp = flt.bias;
    }
    let mut err = None;
    if exp > max_exp {
        mantissa = 1u64 << flt.mantbits;
        exp = max_exp + 1;
        err = Some(NumError {
            func: "ParseFloat",
            num: s.to_string(),
            kind: NumErrorKind::Range,
        });
    }

    let mut bits = mantissa & ((1u64 << flt.mantbits) - 1);
    bits |= (((exp - flt.bias) & ((1 << flt.expbits) - 1)) as u64) << flt.mantbits;
    if neg {
        bits |= 1u64 << (flt.mantbits + flt.expbits);
    }
    let val = if flt.mantbits == 23 {
        f32::from_bits(bits as u32) as f64
    } else {
        f64::from_bits(bits)
    };
    (val, err)
}

/// Parses `s` into an `f64` matching Go 1.24 `strconv.ParseFloat(s, 64)`.
///
/// On overflow (`NumErrorKind::Range`), returns `Err(err)` (use [`parse_float_with_bits`] if you
/// also need the saturated `±Inf` value Go returns alongside `ErrRange`).
pub fn parse_float(s: &str) -> Result<f64, NumError> {
    let (v, err) = parse_float_go(s, 64);
    match err {
        None => Ok(v),
        Some(e) => Err(e),
    }
}

/// Exact Go `strconv.ParseFloat(s, bit_size)` signature returning `(value, Option<NumError>)`.
/// On range overflow, `value` is `±Inf` and `err` is `Some(NumError { kind: Range, .. })`.
pub fn parse_float_go(s: &str, bit_size: i32) -> (f64, Option<NumError>) {
    let flt = if bit_size == 32 {
        &FLOAT32_INFO
    } else {
        &FLOAT64_INFO
    };

    if let Some((val, n)) = parse_special_float(s) {
        if n != s.len() {
            return (
                0.0,
                Some(NumError {
                    func: "ParseFloat",
                    num: s.to_string(),
                    kind: NumErrorKind::Syntax,
                }),
            );
        }
        let v = if bit_size == 32 {
            (val as f32) as f64
        } else {
            val
        };
        return (v, None);
    }

    let Some(rf) = read_float(s) else {
        return (
            0.0,
            Some(NumError {
                func: "ParseFloat",
                num: s.to_string(),
                kind: NumErrorKind::Syntax,
            }),
        );
    };

    if rf.consumed != s.len() {
        return (
            0.0,
            Some(NumError {
                func: "ParseFloat",
                num: s.to_string(),
                kind: NumErrorKind::Syntax,
            }),
        );
    }

    if rf.hex {
        return atof_hex(s, flt, rf.mantissa, rf.exp, rf.neg, rf.trunc);
    }

    let mut d = Decimal::new();
    if !d.set(s) {
        return (
            0.0,
            Some(NumError {
                func: "ParseFloat",
                num: s.to_string(),
                kind: NumErrorKind::Syntax,
            }),
        );
    }
    let (bits, ovf) = d.float_bits(flt);
    let val = if bit_size == 32 {
        f32::from_bits(bits as u32) as f64
    } else {
        f64::from_bits(bits)
    };
    if ovf {
        (
            val,
            Some(NumError {
                func: "ParseFloat",
                num: s.to_string(),
                kind: NumErrorKind::Range,
            }),
        )
    } else {
        (val, None)
    }
}

// ---------------------------------------------------------------------------
// ParseInt / ParseUint / FormatInt / FormatUint (Go 1.24 strconv)
// ---------------------------------------------------------------------------

/// Parses an unsigned integer matching Go 1.24 `strconv.ParseUint(s, base, bit_size)`.
pub fn parse_uint(s: &str, mut base: i32, mut bit_size: i32) -> Result<u64, NumError> {
    const FN: &str = "ParseUint";
    if s.is_empty() {
        return Err(NumError {
            func: FN,
            num: s.to_string(),
            kind: NumErrorKind::Syntax,
        });
    }
    let base0 = base == 0;
    let s0 = s;
    let mut b = s.as_bytes();
    if (2..=36).contains(&base) {
        // ok
    } else if base == 0 {
        base = 10;
        if b[0] == b'0' {
            if b.len() >= 3 && lower_ascii(b[1]) == b'b' {
                base = 2;
                b = &b[2..];
            } else if b.len() >= 3 && lower_ascii(b[1]) == b'o' {
                base = 8;
                b = &b[2..];
            } else if b.len() >= 3 && lower_ascii(b[1]) == b'x' {
                base = 16;
                b = &b[2..];
            } else {
                base = 8;
                b = &b[1..];
            }
        }
    } else {
        return Err(NumError {
            func: FN,
            num: s0.to_string(),
            kind: NumErrorKind::InvalidBase(base),
        });
    }

    if bit_size == 0 {
        bit_size = 64;
    } else if !(0..=64).contains(&bit_size) {
        return Err(NumError {
            func: FN,
            num: s0.to_string(),
            kind: NumErrorKind::InvalidBitSize(bit_size),
        });
    }

    let base_u = base as u64;
    let cutoff = u64::MAX / base_u + 1;
    let max_val = if bit_size == 64 {
        u64::MAX
    } else {
        (1u64 << bit_size) - 1
    };

    let mut underscores = false;
    let mut n: u64 = 0;
    for &c in b {
        let d = match c {
            b'_' if base0 => {
                underscores = true;
                continue;
            }
            b'0'..=b'9' => (c - b'0') as u64,
            b'a'..=b'z' => (c - b'a' + 10) as u64,
            b'A'..=b'Z' => (c - b'A' + 10) as u64,
            _ => {
                return Err(NumError {
                    func: FN,
                    num: s0.to_string(),
                    kind: NumErrorKind::Syntax,
                });
            }
        };
        if d >= base_u {
            return Err(NumError {
                func: FN,
                num: s0.to_string(),
                kind: NumErrorKind::Syntax,
            });
        }
        if n >= cutoff {
            return Err(NumError {
                func: FN,
                num: s0.to_string(),
                kind: NumErrorKind::Range,
            });
        }
        n *= base_u;
        let n1 = n.wrapping_add(d);
        if n1 < n || n1 > max_val {
            return Err(NumError {
                func: FN,
                num: s0.to_string(),
                kind: NumErrorKind::Range,
            });
        }
        n = n1;
    }

    if underscores && !underscore_ok(s0.as_bytes()) {
        return Err(NumError {
            func: FN,
            num: s0.to_string(),
            kind: NumErrorKind::Syntax,
        });
    }
    Ok(n)
}

/// Parses a signed integer matching Go 1.24 `strconv.ParseInt(s, base, bit_size)`.
pub fn parse_int(s: &str, base: i32, mut bit_size: i32) -> Result<i64, NumError> {
    const FN: &str = "ParseInt";
    if s.is_empty() {
        return Err(NumError {
            func: FN,
            num: s.to_string(),
            kind: NumErrorKind::Syntax,
        });
    }
    let s0 = s;
    let (neg, rest) = if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else {
        (false, s)
    };

    let un = match parse_uint(rest, base, bit_size) {
        Ok(u) => u,
        Err(mut e) => {
            e.func = FN;
            e.num = s0.to_string();
            return Err(e);
        }
    };

    if bit_size == 0 {
        bit_size = 64;
    }
    let cutoff: u64 = 1u64 << (bit_size - 1);
    if !neg && un >= cutoff {
        return Err(NumError {
            func: FN,
            num: s0.to_string(),
            kind: NumErrorKind::Range,
        });
    }
    if neg && un > cutoff {
        return Err(NumError {
            func: FN,
            num: s0.to_string(),
            kind: NumErrorKind::Range,
        });
    }
    let n = un as i64;
    if neg { Ok(n.wrapping_neg()) } else { Ok(n) }
}

/// Formats `i` in the given `base` (`2..=36`) matching Go `strconv.FormatInt`.
pub fn format_int(i: i64, base: u32) -> String {
    if i < 0 {
        let mut s = String::from("-");
        s.push_str(&format_uint(i.unsigned_abs(), base));
        s
    } else {
        format_uint(i as u64, base)
    }
}

/// Formats `u` in the given `base` (`2..=36`) matching Go `strconv.FormatUint`.
pub fn format_uint(mut u: u64, base: u32) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let b = base.clamp(2, 36) as u64;
    if u == 0 {
        return "0".to_string();
    }
    let mut buf = [0u8; 64];
    let mut idx = buf.len();
    while u > 0 {
        idx -= 1;
        buf[idx] = DIGITS[(u % b) as usize];
        u /= b;
    }
    String::from_utf8(buf[idx..].to_vec()).expect("ASCII digits")
}

// ---------------------------------------------------------------------------
// Go string/rune quoting (matches Go 1.24 strconv.Quote / QuoteRune)
// ---------------------------------------------------------------------------

/// Reports whether `r` is printable in Go (`strconv.IsPrint`, Unicode 15.0).
pub fn is_print(r: char) -> bool {
    let cp = r as u32;
    if cp <= 0xFF {
        if (0x20..=0x7E).contains(&cp) {
            return true;
        }
        if (0xA1..=0xFF).contains(&cp) {
            return cp != 0xAD;
        }
        return false;
    }
    crate::is_print_table::IS_PRINT_NON_ASCII
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Reports whether `s` can be represented unchanged as a single-line backquoted string.
pub fn can_backquote(s: &str) -> bool {
    for c in s.chars() {
        let cp = c as u32;
        if (cp < 0x20 && c != '\t') || c == '`' || cp == 0x7F || c == '\u{FEFF}' {
            return false;
        }
    }
    true
}

/// Returns a double-quoted Go string literal representing `s`.
pub fn quote(s: &str) -> String {
    quote_with(s, '"', false)
}

/// Returns a double-quoted Go string literal with all non-ASCII characters escaped.
pub fn quote_to_ascii(s: &str) -> String {
    quote_with(s, '"', true)
}

/// Returns a single-quoted Go character literal representing `r`.
pub fn quote_rune(r: char) -> String {
    let mut buf = [0u8; 4];
    quote_with(r.encode_utf8(&mut buf), '\'', false)
}

/// Returns a single-quoted Go character literal with non-ASCII characters escaped.
pub fn quote_rune_to_ascii(r: char) -> String {
    let mut buf = [0u8; 4];
    quote_with(r.encode_utf8(&mut buf), '\'', true)
}

fn quote_with(s: &str, quote_ch: char, ascii_only: bool) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote_ch);
    for ch in s.chars() {
        append_escaped_rune(&mut out, ch, quote_ch, ascii_only);
    }
    out.push(quote_ch);
    out
}

/// Decodes one UTF-8 rune from `bytes` identically to Go `utf8.DecodeRune`:
/// returns `(Some(ch), width)` on valid UTF-8 and `(None, 1)` on an invalid byte.
pub(crate) fn decode_utf8_rune_go(bytes: &[u8]) -> (Option<char>, usize) {
    let b0 = bytes[0];
    if b0 < 0x80 {
        return (Some(b0 as char), 1);
    }
    if (0xC2..=0xDF).contains(&b0) {
        if bytes.len() >= 2 && (bytes[1] & 0xC0) == 0x80 {
            let cp = (((b0 & 0x1F) as u32) << 6) | ((bytes[1] & 0x3F) as u32);
            return (char::from_u32(cp), 2);
        }
        return (None, 1);
    }
    if (0xE0..=0xEF).contains(&b0) {
        if bytes.len() >= 3 && (bytes[1] & 0xC0) == 0x80 && (bytes[2] & 0xC0) == 0x80 {
            let b1 = bytes[1];
            let valid = match b0 {
                0xE0 => b1 >= 0xA0,
                0xED => b1 <= 0x9F,
                _ => true,
            };
            if valid {
                let cp = (((b0 & 0x0F) as u32) << 12)
                    | (((b1 & 0x3F) as u32) << 6)
                    | ((bytes[2] & 0x3F) as u32);
                return (char::from_u32(cp), 3);
            }
        }
        return (None, 1);
    }
    if (0xF0..=0xF4).contains(&b0) {
        if bytes.len() >= 4
            && (bytes[1] & 0xC0) == 0x80
            && (bytes[2] & 0xC0) == 0x80
            && (bytes[3] & 0xC0) == 0x80
        {
            let b1 = bytes[1];
            let valid = match b0 {
                0xF0 => b1 >= 0x90,
                0xF4 => b1 <= 0x8F,
                _ => true,
            };
            if valid {
                let cp = (((b0 & 0x07) as u32) << 18)
                    | (((b1 & 0x3F) as u32) << 12)
                    | (((bytes[2] & 0x3F) as u32) << 6)
                    | ((bytes[3] & 0x3F) as u32);
                return (char::from_u32(cp), 4);
            }
        }
        return (None, 1);
    }
    (None, 1)
}

/// Truncates `bytes` to at most `max_runes` Go UTF-8 runes (counting each invalid byte as 1 rune).
pub(crate) fn truncate_bytes_runes(bytes: &[u8], max_runes: usize) -> &[u8] {
    let mut pos = 0usize;
    let mut remaining = max_runes;
    while pos < bytes.len() {
        if remaining == 0 {
            return &bytes[..pos];
        }
        let (_, w) = decode_utf8_rune_go(&bytes[pos..]);
        pos += w;
        remaining -= 1;
    }
    bytes
}

/// Quotes arbitrary bytes like Go `strconv.Quote` / `strconv.QuoteToASCII`, emitting `\xHH`
/// for each invalid UTF-8 byte rather than substituting `U+FFFD`.
pub(crate) fn quote_bytes(bytes: &[u8], ascii_only: bool) -> String {
    let mut out = String::with_capacity(bytes.len() + 2);
    out.push('"');
    let mut pos = 0usize;
    while pos < bytes.len() {
        match decode_utf8_rune_go(&bytes[pos..]) {
            (Some(ch), w) => {
                append_escaped_rune(&mut out, ch, '"', ascii_only);
                pos += w;
            }
            (None, _) => {
                let b = bytes[pos];
                out.push_str("\\x");
                out.push(LOWER_HEX[(b >> 4) as usize] as char);
                out.push(LOWER_HEX[(b & 0xF) as usize] as char);
                pos += 1;
            }
        }
    }
    out.push('"');
    out
}

/// Decodes arbitrary bytes into a Rust `String` using Go's 1-byte-per-invalid-byte `U+FFFD` rule.
pub(crate) fn bytes_to_string_go(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    let mut out = String::with_capacity(bytes.len());
    let mut pos = 0usize;
    while pos < bytes.len() {
        match decode_utf8_rune_go(&bytes[pos..]) {
            (Some(ch), w) => {
                out.push(ch);
                pos += w;
            }
            (None, _) => {
                out.push('\u{FFFD}');
                pos += 1;
            }
        }
    }
    out
}

fn append_escaped_rune(out: &mut String, r: char, quote_ch: char, ascii_only: bool) {
    if r == quote_ch || r == '\\' {
        out.push('\\');
        out.push(r);
        return;
    }
    if ascii_only {
        if r.is_ascii() && is_print(r) {
            out.push(r);
            return;
        }
    } else if is_print(r) {
        out.push(r);
        return;
    }
    match r {
        '\u{0007}' => out.push_str("\\a"),
        '\u{0008}' => out.push_str("\\b"),
        '\u{000C}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{000B}' => out.push_str("\\v"),
        _ => {
            let cp = r as u32;
            if cp < 0x20 || cp == 0x7F {
                out.push_str("\\x");
                out.push(LOWER_HEX[((cp >> 4) & 0xF) as usize] as char);
                out.push(LOWER_HEX[(cp & 0xF) as usize] as char);
            } else if cp < 0x10000 {
                out.push_str("\\u");
                for shift in (0..4).rev() {
                    out.push(LOWER_HEX[((cp >> (shift * 4)) & 0xF) as usize] as char);
                }
            } else {
                out.push_str("\\U");
                for shift in (0..8).rev() {
                    out.push(LOWER_HEX[((cp >> (shift * 4)) & 0xF) as usize] as char);
                }
            }
        }
    }
}
