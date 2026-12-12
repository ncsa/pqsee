//! Shortest-ish double formatting as Zeek's JSON log writer prints it.
//!
//! Zeek writes JSON through rapidjson, whose `Writer::Double` uses the Grisu2
//! algorithm and its own layout rules (`1700000000.0`, `5e-7`, `1.25e21`).
//! Grisu2 is not always the shortest round-trip form, so `{}` formatting would
//! occasionally differ. This is a direct port of rapidjson's internal/dtoa.h
//! and internal/diyfp.h.

#[derive(Clone, Copy)]
struct DiyFp {
    f: u64,
    e: i32,
}

const SIGNIFICAND_SIZE: i32 = 52;
const EXPONENT_BIAS: i32 = 0x3FF + SIGNIFICAND_SIZE;
const MIN_EXPONENT: i32 = -EXPONENT_BIAS;
const HIDDEN_BIT: u64 = 1 << 52;
const SIGNIFICAND_MASK: u64 = HIDDEN_BIT - 1;

impl DiyFp {
    fn from_f64(value: f64) -> Self {
        let bits = value.to_bits();
        let biased = ((bits >> 52) & 0x7FF) as i32;
        let significand = bits & SIGNIFICAND_MASK;
        if biased != 0 {
            DiyFp { f: significand + HIDDEN_BIT, e: biased - EXPONENT_BIAS }
        } else {
            DiyFp { f: significand, e: MIN_EXPONENT + 1 }
        }
    }

    fn sub(self, rhs: DiyFp) -> DiyFp {
        DiyFp { f: self.f.wrapping_sub(rhs.f), e: self.e }
    }

    fn mul(self, rhs: DiyFp) -> DiyFp {
        let product = u128::from(self.f) * u128::from(rhs.f);
        let mut high = (product >> 64) as u64;
        if (product as u64) & (1 << 63) != 0 {
            high += 1;
        }
        DiyFp { f: high, e: self.e + rhs.e + 64 }
    }

    fn normalize(self) -> DiyFp {
        let shift = self.f.leading_zeros() as i32;
        DiyFp { f: self.f << shift, e: self.e - shift }
    }

    fn normalize_boundary(self) -> DiyFp {
        let mut res = self;
        while res.f & (HIDDEN_BIT << 1) == 0 {
            res.f <<= 1;
            res.e -= 1;
        }
        let shift = 64 - SIGNIFICAND_SIZE - 2;
        DiyFp { f: res.f << shift, e: res.e - shift }
    }

    fn normalized_boundaries(self) -> (DiyFp, DiyFp) {
        let plus = DiyFp { f: (self.f << 1) + 1, e: self.e - 1 }.normalize_boundary();
        let mut minus = if self.f == HIDDEN_BIT {
            DiyFp { f: (self.f << 2) - 1, e: self.e - 2 }
        } else {
            DiyFp { f: (self.f << 1) - 1, e: self.e - 1 }
        };
        minus.f <<= minus.e - plus.e;
        minus.e = plus.e;
        (minus, plus)
    }
}

/// Normalized significands and binary exponents of 10^-348, 10^-340, ..., 10^340.
static CACHED_F: [u64; 87] = [
    0xfa8fd5a0081c0288, 0xbaaee17fa23ebf76, 0x8b16fb203055ac76, 0xcf42894a5dce35ea,
    0x9a6bb0aa55653b2d, 0xe61acf033d1a45df, 0xab70fe17c79ac6ca, 0xff77b1fcbebcdc4f,
    0xbe5691ef416bd60c, 0x8dd01fad907ffc3c, 0xd3515c2831559a83, 0x9d71ac8fada6c9b5,
    0xea9c227723ee8bcb, 0xaecc49914078536d, 0x823c12795db6ce57, 0xc21094364dfb5637,
    0x9096ea6f3848984f, 0xd77485cb25823ac7, 0xa086cfcd97bf97f4, 0xef340a98172aace5,
    0xb23867fb2a35b28e, 0x84c8d4dfd2c63f3b, 0xc5dd44271ad3cdba, 0x936b9fcebb25c996,
    0xdbac6c247d62a584, 0xa3ab66580d5fdaf6, 0xf3e2f893dec3f126, 0xb5b5ada8aaff80b8,
    0x87625f056c7c4a8b, 0xc9bcff6034c13053, 0x964e858c91ba2655, 0xdff9772470297ebd,
    0xa6dfbd9fb8e5b88f, 0xf8a95fcf88747d94, 0xb94470938fa89bcf, 0x8a08f0f8bf0f156b,
    0xcdb02555653131b6, 0x993fe2c6d07b7fac, 0xe45c10c42a2b3b06, 0xaa242499697392d3,
    0xfd87b5f28300ca0e, 0xbce5086492111aeb, 0x8cbccc096f5088cc, 0xd1b71758e219652c,
    0x9c40000000000000, 0xe8d4a51000000000, 0xad78ebc5ac620000, 0x813f3978f8940984,
    0xc097ce7bc90715b3, 0x8f7e32ce7bea5c70, 0xd5d238a4abe98068, 0x9f4f2726179a2245,
    0xed63a231d4c4fb27, 0xb0de65388cc8ada8, 0x83c7088e1aab65db, 0xc45d1df942711d9a,
    0x924d692ca61be758, 0xda01ee641a708dea, 0xa26da3999aef774a, 0xf209787bb47d6b85,
    0xb454e4a179dd1877, 0x865b86925b9bc5c2, 0xc83553c5c8965d3d, 0x952ab45cfa97a0b3,
    0xde469fbd99a05fe3, 0xa59bc234db398c25, 0xf6c69a72a3989f5c, 0xb7dcbf5354e9bece,
    0x88fcf317f22241e2, 0xcc20ce9bd35c78a5, 0x98165af37b2153df, 0xe2a0b5dc971f303a,
    0xa8d9d1535ce3b396, 0xfb9b7cd9a4a7443c, 0xbb764c4ca7a44410, 0x8bab8eefb6409c1a,
    0xd01fef10a657842c, 0x9b10a4e5e9913129, 0xe7109bfba19c0c9d, 0xac2820d9623bf429,
    0x80444b5e7aa7cf85, 0xbf21e44003acdd2d, 0x8e679c2f5e44ff8f, 0xd433179d9c8cb841,
    0x9e19db92b4e31ba9, 0xeb96bf6ebadf77d9, 0xaf87023b9bf0ee6b
];

static CACHED_E: [i16; 87] = [
    -1220, -1193, -1166, -1140, -1113, -1087, -1060, -1034, -1007, -980,
    -954, -927, -901, -874, -847, -821, -794, -768, -741, -715,
    -688, -661, -635, -608, -582, -555, -529, -502, -475, -449,
    -422, -396, -369, -343, -316, -289, -263, -236, -210, -183,
    -157, -130, -103, -77, -50, -24, 3, 30, 56, 83,
    109, 136, 162, 189, 216, 242, 269, 295, 322, 348,
    375, 402, 428, 455, 481, 508, 534, 561, 588, 614,
    641, 667, 694, 720, 747, 774, 800, 827, 853, 880,
    907, 933, 960, 986, 1013, 1039, 1066
];

fn cached_power(e: i32) -> (DiyFp, i32) {
    let dk = f64::from(-61 - e) * 0.301_029_995_663_981_14 + 347.0;
    let mut k = dk as i32;
    if dk - f64::from(k) > 0.0 {
        k += 1;
    }
    let index = ((k >> 3) + 1) as usize;
    let decimal_exponent = -(-348 + ((index as i32) << 3));
    (DiyFp { f: CACHED_F[index], e: i32::from(CACHED_E[index]) }, decimal_exponent)
}

const POW10: [u64; 20] = [
    1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000, 1_000_000_000,
    10_000_000_000, 100_000_000_000, 1_000_000_000_000, 10_000_000_000_000, 100_000_000_000_000,
    1_000_000_000_000_000, 10_000_000_000_000_000, 100_000_000_000_000_000, 1_000_000_000_000_000_000,
    10_000_000_000_000_000_000,
];

fn grisu_round(buffer: &mut [u8], len: usize, delta: u64, mut rest: u64, ten_kappa: u64, wp_w: u64) {
    while rest < wp_w
        && delta - rest >= ten_kappa
        && (rest.wrapping_add(ten_kappa) < wp_w || wp_w - rest > rest.wrapping_add(ten_kappa) - wp_w)
    {
        buffer[len - 1] -= 1;
        rest += ten_kappa;
    }
}

fn count_decimal_digits(n: u32) -> i32 {
    match n {
        0..=9 => 1,
        10..=99 => 2,
        100..=999 => 3,
        1_000..=9_999 => 4,
        10_000..=99_999 => 5,
        100_000..=999_999 => 6,
        1_000_000..=9_999_999 => 7,
        10_000_000..=99_999_999 => 8,
        _ => 9,
    }
}

fn digit_gen(w: DiyFp, mp: DiyFp, mut delta: u64, buffer: &mut [u8; 32], k: &mut i32) -> usize {
    let one = DiyFp { f: 1u64 << -mp.e, e: mp.e };
    let wp_w = mp.sub(w);
    let mut p1 = (mp.f >> -one.e) as u32;
    let mut p2 = mp.f & (one.f - 1);
    let mut kappa = count_decimal_digits(p1);
    let mut len = 0usize;
    while kappa > 0 {
        let divisor = POW10[(kappa - 1) as usize] as u32;
        let d = p1 / divisor;
        p1 %= divisor;
        if d != 0 || len != 0 {
            buffer[len] = b'0' + d as u8;
            len += 1;
        }
        kappa -= 1;
        let tmp = (u64::from(p1) << -one.e) + p2;
        if tmp <= delta {
            *k += kappa;
            grisu_round(buffer, len, delta, tmp, POW10[kappa as usize] << -one.e, wp_w.f);
            return len;
        }
    }
    loop {
        p2 = p2.wrapping_mul(10);
        delta = delta.wrapping_mul(10);
        let d = (p2 >> -one.e) as u8;
        if d != 0 || len != 0 {
            buffer[len] = b'0' + d;
            len += 1;
        }
        p2 &= one.f - 1;
        kappa -= 1;
        if p2 < delta {
            *k += kappa;
            let index = (-kappa) as usize;
            let scale = if index < 20 { POW10[index] } else { 0 };
            grisu_round(buffer, len, delta, p2, one.f, wp_w.f.wrapping_mul(scale));
            return len;
        }
    }
}

fn grisu2(value: f64, buffer: &mut [u8; 32]) -> (usize, i32) {
    let v = DiyFp::from_f64(value);
    let (w_m, w_p) = v.normalized_boundaries();
    let (c_mk, mut k) = cached_power(w_p.e);
    let w = v.normalize().mul(c_mk);
    let mut wp = w_p.mul(c_mk);
    let mut wm = w_m.mul(c_mk);
    wm.f += 1;
    wp.f -= 1;
    let len = digit_gen(w, wp, wp.f - wm.f, buffer, &mut k);
    (len, k)
}

fn write_exponent(mut k: i32, out: &mut String) {
    if k < 0 {
        out.push('-');
        k = -k;
    }
    out.push_str(&k.to_string());
}

/// Appends `value` as rapidjson's `Writer::Double` (maxDecimalPlaces = 324) prints it.
pub fn write_f64(value: f64, out: &mut String) {
    if value == 0.0 {
        out.push_str(if value.is_sign_negative() { "-0.0" } else { "0.0" });
        return;
    }
    if !value.is_finite() {
        // rapidjson refuses these; Zeek never logs them for times.
        out.push_str("0.0");
        return;
    }
    let value = if value < 0.0 {
        out.push('-');
        -value
    } else {
        value
    };
    let mut buffer = [0u8; 32];
    let (length, k) = grisu2(value, &mut buffer);
    let digits = std::str::from_utf8(&buffer[..length]).unwrap();
    let length = length as i32;
    let kk = length + k;
    if 0 <= k && kk <= 21 {
        out.push_str(digits);
        for _ in length..kk {
            out.push('0');
        }
        out.push_str(".0");
    } else if 0 < kk && kk <= 21 {
        out.push_str(&digits[..kk as usize]);
        out.push('.');
        out.push_str(&digits[kk as usize..]);
    } else if -6 < kk && kk <= 0 {
        out.push_str("0.");
        for _ in 0..-kk {
            out.push('0');
        }
        out.push_str(digits);
    } else if kk < -324 {
        out.push_str("0.0");
    } else if length == 1 {
        out.push_str(digits);
        out.push('e');
        write_exponent(kk - 1, out);
    } else {
        out.push_str(&digits[..1]);
        out.push('.');
        out.push_str(&digits[1..]);
        out.push('e');
        write_exponent(kk - 1, out);
    }
}

#[cfg(test)]
mod tests {
    use super::write_f64;

    fn show(v: f64) -> String {
        let mut s = String::new();
        write_f64(v, &mut s);
        s
    }

    #[test]
    fn matches_zeek_samples() {
        assert_eq!(show(1765497540.001), "1765497540.001");
        assert_eq!(show(1700000000.0), "1700000000.0");
        assert_eq!(show(1765850951.43856), "1765850951.43856");
        assert_eq!(show(1765497663.251251), "1765497663.251251");
        assert_eq!(show(0.0000005), "5e-7");
        assert_eq!(show(12345.1234565), "12345.1234565");
        assert_eq!(show(1.0000005), "1.0000005");
        assert_eq!(show(2.5e-7), "2.5e-7");
        assert_eq!(show(0.001234), "0.001234");
        assert_eq!(show(1e21), "1e21");
        assert_eq!(show(1.5e22), "1.5e22");
        assert_eq!(show(0.0), "0.0");
    }

    #[test]
    fn round_trips() {
        let mut x = 1.0f64;
        for i in 0..20000u64 {
            x = f64::from_bits(x.to_bits().wrapping_mul(6364136223846793005).wrapping_add(i) % 0x7FE0_0000_0000_0000);
            let text = show(x);
            assert_eq!(text.parse::<f64>().unwrap(), x, "{text}");
        }
    }
}
