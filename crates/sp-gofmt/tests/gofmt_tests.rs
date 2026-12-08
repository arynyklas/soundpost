// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use sp_gofmt::{
    FmtValue, ZonedTime, acos, acosh, asin, asinh, atan, atan2, atanh, cbrt, ceil, cos, cosh, exp,
    exp2, expm1, floor, format_duration, format_float, format_time_layout, hypot, log, log1p, log2,
    log10, mod_f64, parse_duration, parse_float, parse_float_go, parse_int, parse_time_layout, pow,
    round, round_to_even, sin, sinh, sprint, sprintf, sprintln, sqrt, tan, tanh, trunc,
    zoned_from_unix,
};

// obligation: D8-2
#[test]
fn strconv_float_format_and_parse_edge_cases() {
    // Shortest precision & -0 preservation
    assert_eq!(format_float(0.0, b'g', -1, 64), "0");
    assert_eq!(format_float(-0.0, b'g', -1, 64), "-0");
    assert_eq!(format_float(-0.0, b'f', 2, 64), "-0.00");
    assert_eq!(format_float(f64::INFINITY, b'g', -1, 64), "+Inf");
    assert_eq!(format_float(f64::NEG_INFINITY, b'g', -1, 64), "-Inf");
    assert_eq!(format_float(f64::NAN, b'g', -1, 64), "NaN");

    assert_eq!(format_float(0.1, b'g', -1, 64), "0.1");
    assert_eq!(
        format_float(0.30000000000000004, b'g', -1, 64),
        "0.30000000000000004"
    );
    assert_eq!(format_float(1e-4, b'g', -1, 64), "0.0001");
    assert_eq!(format_float(1e-5, b'g', -1, 64), "1e-05");
    assert_eq!(format_float(1e5, b'g', -1, 64), "100000");
    assert_eq!(format_float(1e6, b'g', -1, 64), "1e+06");
    assert_eq!(format_float(1.5, b'e', 3, 64), "1.500e+00");
    assert_eq!(format_float(1.5, b'E', 2, 64), "1.50E+00");
    assert_eq!(format_float(1.5, b'x', -1, 64), "0x1.8p+00");
    assert_eq!(format_float(1.5, b'X', 2, 64), "0X1.80P+00");
    assert_eq!(format_float(1.5, b'b', -1, 64), "6755399441055744p-52");

    // ParseFloat including specials, hex floats, underscores, round-to-even
    assert_eq!(parse_float("0.1").unwrap(), 0.1f64);
    assert_eq!(parse_float("-0.0").unwrap().to_bits(), (-0.0f64).to_bits());
    assert!(parse_float("NaN").unwrap().is_nan());
    assert!(parse_float("nan").unwrap().is_nan());
    assert_eq!(parse_float("+Inf").unwrap(), f64::INFINITY);
    assert_eq!(parse_float("-Infinity").unwrap(), f64::NEG_INFINITY);
    assert_eq!(parse_float("0x1.8p+0").unwrap(), 1.5);
    assert_eq!(parse_float("1_000.25").unwrap(), 1000.25);
    assert!(parse_float("1__0").is_err());
    assert!(parse_float("").is_err());
    let (ovf_val, ovf_err) = parse_float_go("1e400", 64);
    assert_eq!(ovf_val, f64::INFINITY);
    assert!(ovf_err.is_some());

    // ParseInt
    assert_eq!(parse_int("0x10", 0, 64).unwrap(), 16);
    assert_eq!(parse_int("-0b1010", 0, 64).unwrap(), -10);
    assert_eq!(parse_int("0o77", 0, 64).unwrap(), 63);
    assert_eq!(parse_int("-9223372036854775808", 10, 64).unwrap(), i64::MIN);
    assert!(parse_int("9223372036854775808", 10, 64).is_err());
}

// obligation: D8-2
#[test]
fn fmt_sprintf_verbs_flags_and_diagnostics() {
    assert_eq!(
        sprintf(
            "%05d %+d %#x %#X %o %#o %b %t",
            &[
                FmtValue::Int(42),
                FmtValue::Int(7),
                FmtValue::Int(255),
                FmtValue::Int(255),
                FmtValue::Int(64),
                FmtValue::Int(64),
                FmtValue::Int(5),
                FmtValue::Bool(true),
            ]
        ),
        "00042 +7 0xff 0XFF 100 0100 101 true"
    );
    assert_eq!(
        sprintf(
            "%-6s|%6.2f|%#g|%q|%#v",
            &[
                FmtValue::Str("hi".into()),
                FmtValue::Float(std::f64::consts::PI),
                FmtValue::Float(1.0),
                FmtValue::Str("a\nb".into()),
                FmtValue::Str("x".into()),
            ]
        ),
        r#"hi    |  3.14|1.00000|"a\nb"|"x""#
    );
    assert_eq!(
        sprintf(
            "%[2]d %[1]s",
            &[FmtValue::Str("a".into()), FmtValue::Int(9)]
        ),
        "9 a"
    );
    assert_eq!(
        sprintf("%d", &[FmtValue::Str("oops".into())]),
        "%!d(string=oops)"
    );
    assert_eq!(sprintf("%d %d", &[FmtValue::Int(1)]), "1 %!d(MISSING)");
    assert_eq!(
        sprintf("%d", &[FmtValue::Int(1), FmtValue::Int(2)]),
        "1%!(EXTRA int=2)"
    );
    assert_eq!(
        sprint(&[
            FmtValue::Int(1),
            FmtValue::Int(2),
            FmtValue::Str("a".into()),
            FmtValue::Int(3)
        ]),
        "1 2a3"
    );
    assert_eq!(
        sprintln(&[FmtValue::Str("a".into()), FmtValue::Int(3)]),
        "a 3\n"
    );

    let mut m = BTreeMap::new();
    m.insert("b".to_string(), "2".to_string());
    m.insert("a".to_string(), "1".to_string());
    assert_eq!(sprintf("%v", &[FmtValue::StringMap(m)]), "map[a:1 b:2]");
}

// obligation: D8-2
#[test]
fn portablemath_special_cases_and_identities() {
    // Pow Go special cases
    assert_eq!(pow(1.0, f64::NAN), 1.0);
    assert_eq!(pow(f64::NAN, 0.0), 1.0);
    assert_eq!(pow(f64::NAN, -0.0), 1.0);
    assert_eq!(pow(-1.0, f64::INFINITY), 1.0);
    assert_eq!(pow(-1.0, f64::NEG_INFINITY), 1.0);
    assert_eq!(pow(-0.0, -3.0), f64::NEG_INFINITY);
    assert_eq!(pow(-0.0, -2.0), f64::INFINITY);
    assert_eq!(pow(-0.0, 3.0).to_bits(), (-0.0f64).to_bits());
    assert_eq!(pow(-0.0, 2.0).to_bits(), 0.0f64.to_bits());
    assert!(pow(-2.0, 0.5).is_nan());
    assert_eq!(pow(2.0, 10.0), 1024.0);

    // Hypot special cases
    assert_eq!(hypot(f64::INFINITY, f64::NAN), f64::INFINITY);
    assert_eq!(hypot(f64::NAN, f64::NEG_INFINITY), f64::INFINITY);
    assert_eq!(hypot(3.0, 4.0), 5.0);

    // Rounding
    assert_eq!(round(0.5), 1.0);
    assert_eq!(round(-0.5), -1.0);
    assert_eq!(round_to_even(0.5), 0.0);
    assert_eq!(round_to_even(1.5), 2.0);
    assert_eq!(round_to_even(2.5), 2.0);
    assert_eq!(floor(-1.2), -2.0);
    assert_eq!(ceil(-1.2), -1.0);
    assert_eq!(trunc(-1.9), -1.0);
    assert_eq!(mod_f64(-5.5, 2.0), -1.5);
    assert!(mod_f64(1.0, 0.0).is_nan());

    // Transcendentals sanity
    assert!((sin(0.5) - 0.479425538604203).abs() < 1e-15);
    assert!((cos(0.5) - 0.8775825618903728).abs() < 1e-15);
    assert!((tan(0.5) - 0.5463024898437905).abs() < 1e-15);
    assert!((asin(0.5) - std::f64::consts::FRAC_PI_6).abs() < 1e-15);
    assert!((acos(0.5) - std::f64::consts::FRAC_PI_3).abs() < 1e-15);
    assert!((atan(1.0) - std::f64::consts::FRAC_PI_4).abs() < 1e-15);
    assert_eq!(atan2(-0.0, -1.0), -std::f64::consts::PI);
    assert!((sinh(1.0) - 1.1752011936438014).abs() < 1e-15);
    assert!((cosh(1.0) - 1.5430806348152437).abs() < 1e-15);
    assert!((tanh(1.0) - 0.7615941559557649).abs() < 1e-15);
    assert!((asinh(1.0) - 0.881373587019543).abs() < 1e-15);
    assert!((acosh(2.0) - 1.3169578969248166).abs() < 1e-15);
    assert!((atanh(0.5) - 0.5493061443340548).abs() < 1e-15);
    assert!((exp(1.0) - std::f64::consts::E).abs() < 1e-15);
    assert_eq!(exp2(10.0), 1024.0);
    assert!((expm1(1e-12) - 1e-12).abs() < 1e-24);
    assert_eq!(log2(1024.0), 10.0);
    assert!((log10(1000.0) - 3.0).abs() < 1e-15);
    assert!((log(std::f64::consts::E) - 1.0).abs() < 1e-15);
    assert!((log1p(1e-12) - 1e-12).abs() < 1e-24);
    assert_eq!(sqrt(9.0), 3.0);
    assert_eq!(cbrt(-27.0), -3.0);
}

// obligation: D8-2
#[test]
fn duration_and_time_layout_roundtrip() {
    assert_eq!(parse_duration("1h30m").unwrap(), 5_400_000_000_000);
    assert_eq!(parse_duration("-250ms").unwrap(), -250_000_000);
    assert_eq!(parse_duration("5µs").unwrap(), 5_000);
    assert_eq!(format_duration(5_400_000_000_000), "1h30m0s");
    assert_eq!(format_duration(5_000), "5µs");
    assert_eq!(format_duration(0), "0s");

    let zt: ZonedTime = zoned_from_unix(1_700_000_000, 123_456_000, 0, "UTC");
    let formatted = format_time_layout(&zt, "2006-01-02T15:04:05.999999999Z07:00");
    assert_eq!(formatted, "2023-11-14T22:13:20.123456Z");
    let parsed = parse_time_layout("2006-01-02T15:04:05.999999999Z07:00", &formatted).unwrap();
    assert_eq!(parsed.year, 2023);
    assert_eq!(parsed.month, 11);
    assert_eq!(parsed.day, 14);
    assert_eq!(parsed.hour, 22);
    assert_eq!(parsed.minute, 13);
    assert_eq!(parsed.second, 20);
    assert_eq!(parsed.nanosecond, 123_456_000);
    assert_eq!(parsed.offset_secs, Some(0));
}

// obligation: D8-2
#[test]
fn go127_amd64_exact_bit_parity_regression() {
    // Exact Go 1.27.3 linux/amd64 IEEE-754 bit patterns verified differentially
    assert_eq!(tan(1e20).to_bits(), 0xbfeb_06fb_be99_5392);
    assert_eq!(
        sinh(f64::from_bits(0x3fdf_f207_7b44_5110)).to_bits(),
        0x3fe0_a4ef_f8bb_25af
    );
    assert_eq!(log10(0.1).to_bits(), 0xbfef_ffff_ffff_ffff);
    assert_eq!(log10(0.2).to_bits(), 0xbfe6_5df6_57b0_4300);
    assert_eq!(exp(1.5).to_bits(), 0x4011_ed3f_e64f_c542);
    assert_eq!(pow(2.5, 3.7).to_bits(), 0x403d_ac93_f32d_18dd);
    // badVerb preserves active precision/width identically to Go 1.24 fmt/print.go
    assert_eq!(
        sprintf(
            "%[2]d %[1]s %*d %.*f %%",
            &[
                FmtValue::Str("a".into()),
                FmtValue::Int(9),
                FmtValue::Int(5),
                FmtValue::Int(7),
                FmtValue::Int(3),
                FmtValue::Float(1.23456),
            ]
        ),
        "9 a         5 %!f(int=0000003) %"
    );
    // Negative precision via `*` emits %!(BADPREC) matching Go fmt.Sprintf
    assert_eq!(
        sprintf("%.*s", &[FmtValue::Int(-2), FmtValue::Str("hello".into())]),
        "%!(BADPREC)hello"
    );
}

// obligation: D8-2
#[test]
fn duration_min_int64_and_time_parse_edge_cases() {
    // Go 1.24+ accepts -9223372036854775808ns (MinInt64) while rejecting +9223372036854775808ns
    assert_eq!(parse_duration("-9223372036854775808ns").unwrap(), i64::MIN);
    assert!(parse_duration("9223372036854775808ns").is_err());

    // Non-ASCII input in month/weekday matching must return Err, never panic on char boundary
    assert!(parse_time_layout("Jan 2 2006", "ééé 2 2006").is_err());

    // Invalid calendar dates rejected
    assert!(parse_time_layout("2006-01-02", "2024-02-30").is_err());
    assert!(parse_time_layout("2006-01-02", "2023-02-29").is_err());
    assert!(parse_time_layout("2006-01-02", "2024-04-31").is_err());

    // Day-of-year (002 / __2) computes month/day and validates leap year & consistency
    let leap = parse_time_layout("2006-002", "2024-060").unwrap();
    assert_eq!((leap.year, leap.month, leap.day), (2024, 2, 29));
    let non_leap = parse_time_layout("2006-002", "2023-060").unwrap();
    assert_eq!((non_leap.year, non_leap.month, non_leap.day), (2023, 3, 1));
    assert!(parse_time_layout("2006-002", "2023-366").is_err());
    assert!(parse_time_layout("2006-01-02 002", "2024-03-01 060").is_err());

    // Optional fractional seconds after 05 (RFC3339) and >width digits for .999
    let rfc = parse_time_layout("2006-01-02T15:04:05Z07:00", "2024-02-29T12:34:56.123Z").unwrap();
    assert_eq!(rfc.nanosecond, 123_000_000);
    let frac = parse_time_layout("15:04:05.999", "12:00:00.123456").unwrap();
    assert_eq!(frac.nanosecond, 123_456_000);

    // Consecutive spaces in layout collapse like Go time.Parse
    let sp = parse_time_layout("2006-01-02  15:04", "2024-01-02 15:04").unwrap();
    assert_eq!(
        (sp.year, sp.month, sp.day, sp.hour, sp.minute),
        (2024, 1, 2, 15, 4)
    );
}

// obligation: D8-2
#[test]
fn differential_1m_fuzz_regressions() {
    use sp_gofmt::{is_print, modf, quote, quote_rune};
    use std::collections::BTreeMap;

    // 1. Dynamic width/precision tooLarge (>1_000_000) must reject with BADWIDTH/BADPREC, never OOM
    assert_eq!(
        sprintf(
            "%*d",
            &[FmtValue::Int(6_279_510_659_981_472_310), FmtValue::Int(1)]
        ),
        "%!(BADWIDTH)1"
    );
    assert_eq!(
        sprintf("%*d", &[FmtValue::Int(-1_000_001), FmtValue::Int(1)]),
        "%!(BADWIDTH)1"
    );
    assert_eq!(
        sprintf("%.*d", &[FmtValue::Int(1_000_001), FmtValue::Int(1)]),
        "%!(BADPREC)1"
    );
    assert_eq!(
        sprintf("%.*d", &[FmtValue::Uint(1_000_001), FmtValue::Int(1)]),
        "%!(BADPREC)1"
    );
    // Unsigned integers <= 1_000_000 are valid dynamic width/precision args
    assert_eq!(
        sprintf("%*d", &[FmtValue::Uint(5), FmtValue::Int(1)]),
        "    1"
    );
    assert_eq!(
        sprintf("%.*d", &[FmtValue::Uint(4), FmtValue::Int(7)]),
        "0007"
    );

    // 2. []uint8 (`FmtValue::Bytes`) slice formatting for non-string verbs & %#v precision
    assert_eq!(sprintf("%+b", &[FmtValue::Bytes(vec![82])]), "[+1010010]");
    assert_eq!(sprintf("% d", &[FmtValue::Bytes(vec![113])]), "[ 113]");
    assert_eq!(sprintf("%O", &[FmtValue::Bytes(vec![82])]), "[0o122]");
    assert_eq!(
        sprintf("%f", &[FmtValue::Bytes(vec![65])]),
        "[%!f(uint8=65)]"
    );
    assert_eq!(
        sprintf("%#03.2v", &[FmtValue::Bytes(vec![1, 15, 255])]),
        "[]byte{0x01, 0x0f, 0xff}"
    );
    assert_eq!(
        sprintf("%#.3v", &[FmtValue::Bytes(vec![120, 107])]),
        "[]byte{0x078, 0x06b}"
    );

    // 3. %T on Nil pads without precision truncation; %#v on StringMap respects precision
    assert_eq!(sprintf("%+.3T", &[FmtValue::Nil]), "<nil>");
    assert_eq!(sprintf("%8.2T", &[FmtValue::Nil]), "   <nil>");
    assert_eq!(sprintf("%5.2T", &[FmtValue::Int(1)]), "   in");
    let mut sm = BTreeMap::new();
    sm.insert("a".to_owned(), "xyz".to_owned());
    assert_eq!(
        sprintf("%-#.v", &[FmtValue::StringMap(sm)]),
        "map[string]string{\"\":\"\"}"
    );

    // 4. strconv::is_print / quote rejects Unicode non-characters & unassigned runes
    assert!(!is_print('\u{ffff}'));
    assert!(!is_print('\u{10ffff}'));
    assert!(!is_print('\u{127dc}'));
    assert_eq!(quote("\u{ffff}\u{10ffff}"), "\"\\uffff\\U0010ffff\"");
    assert_eq!(quote_rune('\u{10ffff}'), "'\\U0010ffff'");

    // 5. portablemath::modf preserves negative zero sign bit on both outputs
    let (ip, fp) = modf(-0.0);
    assert_eq!(ip.to_bits(), (-0.0f64).to_bits());
    assert_eq!(fp.to_bits(), (-0.0f64).to_bits());

    // 6. portablemath::sin/cos/tan exact 0-ULP Go 1.27 bit parity on huge arguments (|x| >= 2^29)
    assert_eq!(
        cos(f64::from_bits(0x4975_6fa8_46e2_3e74)).to_bits(),
        0xbfe8_a9c3_5a7e_639a
    );
    assert_eq!(
        sin(f64::from_bits(0x76b3_e145_145d_7ea0)).to_bits(),
        0x3fa2_2014_c90a_ef95
    );
    assert_eq!(
        sin(f64::from_bits(0xffef_ffff_ffff_ffff)).to_bits(),
        0xbf74_52fc_98b3_4eb0
    );
    assert_eq!(
        sin(f64::from_bits(0x72b3_cf2b_c66c_3bb8)).to_bits(),
        0x3f8e_34c4_ba1d_1f5e
    );
    assert_eq!(
        sin(f64::from_bits(0xe2eb_cb11_35f4_86b5)).to_bits(),
        0xbf50_154f_80a8_c0b5
    );

    // 7. Invalid UTF-8 bytes in %q / %+q / %#q / %.Nq / %Ns must emit \xHH (never U+FFFD or backquotes)
    let raw_bad = vec![0xffu8, 0xfe, 0x80, 0xc3, 0x28, 0x00, 0x7f, b'A'];
    assert_eq!(
        sprintf("%q", &[FmtValue::Bytes(raw_bad.clone())]),
        "\"\\xff\\xfe\\x80\\xc3(\\x00\\x7fA\""
    );
    assert_eq!(
        sprintf("%+q", &[FmtValue::Bytes(raw_bad.clone())]),
        "\"\\xff\\xfe\\x80\\xc3(\\x00\\x7fA\""
    );
    assert_eq!(
        sprintf("%#q", &[FmtValue::Bytes(vec![0xff, b'A'])]),
        "\"\\xffA\""
    );
    assert_eq!(
        sprintf("%.1q", &[FmtValue::Bytes(vec![0xff, b'A'])]),
        "\"\\xff\""
    );
    assert_eq!(
        sprintf("%.2q", &[FmtValue::Bytes(vec![0xf0, 0x90, 0x80, b'a'])]),
        "\"\\xf0\\x90\""
    );
    assert_eq!(
        sprintf("%.2q", &[FmtValue::Bytes("中\u{0000}".as_bytes().to_vec())]),
        "\"中\\x00\""
    );
    assert_eq!(
        sprintf("%10q", &[FmtValue::Bytes(vec![0xff, b'A'])]),
        "   \"\\xffA\""
    );
    assert_eq!(
        sprintf("%#q", &[FmtValue::Bytes(vec![b'\t', b'a'])]),
        "`\ta`"
    );

    // 8. %#v on Slice and Map renders Nil elements as interface {}(nil), while top-level Nil is <nil>
    assert_eq!(sprintf("%#v", &[FmtValue::Nil]), "<nil>");
    assert_eq!(
        sprintf(
            "%#v",
            &[FmtValue::Slice(vec![
                FmtValue::Int(1),
                FmtValue::Str("hi".into()),
                FmtValue::Nil,
            ])]
        ),
        "[]interface {}{1, \"hi\", interface {}(nil)}"
    );
    assert_eq!(
        sprintf("%#10v", &[FmtValue::Slice(vec![FmtValue::Nil])]),
        "[]interface {}{interface {}(nil)}"
    );
    let mut m_nil = BTreeMap::new();
    m_nil.insert("a".to_owned(), FmtValue::Nil);
    m_nil.insert("b".to_owned(), FmtValue::Int(1));
    assert_eq!(
        sprintf("%#v", &[FmtValue::Map(m_nil.clone())]),
        "map[string]interface {}{\"a\":interface {}(nil), \"b\":1}"
    );
    // Non-%#v verbs on Slice/Map render Nil elements as raw <nil> (never %!d(<nil>) or padded)
    assert_eq!(
        sprintf(
            "%10d",
            &[FmtValue::Slice(vec![FmtValue::Int(1), FmtValue::Nil])]
        ),
        "[         1 <nil>]"
    );
    assert_eq!(
        sprintf("%q", &[FmtValue::Map(m_nil)]),
        "map[\"a\":<nil> \"b\":'\\x01']"
    );
}
