//! Identifiers: 128-bit IDs (D4-1) and 64-bit span IDs (C01-8), lowercase hex on the wire, never all zero, random from an
//! injected source.

use sp_model::{Code, Id, SpanId};
use sp_sim::{Rng, Seed, SimRng};

/// A random source that plays back fixed words, then fails the test if asked for more.
struct Script(Vec<u64>, usize);

impl Rng for Script {
    fn next_u64(&mut self) -> u64 {
        let word = *self.0.get(self.1).expect("the script ran out of words");
        self.1 += 1;
        word
    }
}

// obligation: D4-1
#[test]
fn an_id_is_32_lowercase_hex_digits_and_parse_refuses_everything_else() {
    let id: Id = "0123456789abcdef0123456789abcdef".parse().expect("an ID");
    assert_eq!(id.to_string(), "0123456789abcdef0123456789abcdef");
    assert_eq!(
        id.as_bytes(),
        &[
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef
        ]
    );
    assert_eq!(format!("{id:?}"), "Id(0123456789abcdef0123456789abcdef)");
    assert_eq!(Id::from_bytes(*id.as_bytes()), Ok(id));
    let low: Id = "00000000000000000000000000000001".parse().expect("an ID");
    assert_eq!(low.as_bytes()[15], 1);
    assert_eq!(low.to_string(), "00000000000000000000000000000001");

    let multibyte = "é".repeat(16); // 32 bytes, not hex
    let refused: Vec<&str> = vec![
        "",
        "0",
        "00000000000000000000000000000000",  // all zero
        "0123456789ABCDEF0123456789ABCDEF",  // upper case
        "0123456789abcdef0123456789abcde",   // 31
        "0123456789abcdef0123456789abcdef0", // 33
        "0123456789abcdef0123456789abcdeg",
        "0x23456789abcdef0123456789abcdef",
        " 123456789abcdef0123456789abcdef",
        "0123456789abcdef0123456789abcde\n",
        "0123456789abcdef-0123456789abcdef",
        "+123456789abcdef0123456789abcdef",
        multibyte.as_str(),
    ];
    for text in refused {
        let err = text.parse::<Id>().expect_err(text);
        assert_eq!(err.code(), Code::Invalid, "{text:?}");
        assert_eq!(err.detail(), "id", "{text:?}");
        assert!(!err.retryable());
    }
    assert_eq!(
        Id::from_bytes([0; 16]).expect_err("zero").code(),
        Code::Invalid
    );
}

// obligation: D4-1
#[test]
fn random_ids_are_never_zero_and_come_from_the_injected_source() {
    // two words per attempt, big endian; an all-zero attempt is discarded, not returned
    let mut script = Script(
        vec![
            0,
            0,
            0,
            0,
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            7,
            7,
        ],
        0,
    );
    let id = Id::random(&mut script);
    assert_eq!(id.to_string(), "0123456789abcdeffedcba9876543210");
    assert_eq!(
        script.1, 6,
        "it consumed exactly the discarded attempts and its own"
    );

    // zero in one half only is a valid ID
    let mut script = Script(vec![0, 5], 0);
    assert_eq!(
        Id::random(&mut script).to_string(),
        "00000000000000000000000000000005"
    );

    // the same seed gives the same ID; the stream gives different ones; none is zero
    let mut a = SimRng::new(Seed(42));
    let mut b = SimRng::new(Seed(42));
    let mut seen = Vec::new();
    for _ in 0..1000 {
        let x = Id::random(&mut a);
        assert_eq!(x, Id::random(&mut b));
        assert_ne!(x.as_bytes(), &[0u8; 16]);
        assert_eq!(x.to_string().parse::<Id>(), Ok(x));
        seen.push(x);
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 1000);
}

// obligation: C01-8
#[test]
fn a_span_id_is_16_lowercase_hex_digits_and_the_zero_span_id_is_rejected() {
    let span: SpanId = "0123456789abcdef".parse().expect("a span ID");
    assert_eq!(span.to_string(), "0123456789abcdef");
    assert_eq!(
        span.as_bytes(),
        &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
    );
    assert_eq!(SpanId::from_bytes(*span.as_bytes()), Ok(span));
    let multibyte = "é".repeat(8); // 16 bytes, not hex
    for text in [
        "",
        "0000000000000000",
        "0123456789ABCDEF",
        "0123456789abcde",
        "0123456789abcdef0",
        "0123456789abcdeg",
        "0123456789abcdef0123456789abcdef", // an ID is not a span ID
        multibyte.as_str(),
    ] {
        let err = text.parse::<SpanId>().expect_err(text);
        assert_eq!(err.code(), Code::Invalid, "{text:?}");
        assert_eq!(err.detail(), "span_id", "{text:?}");
    }
    assert!(SpanId::from_bytes([0; 8]).is_err());
    // and an ID text of 32 digits is not an ID if it is the span's 16 repeated by mistake of length
    assert!("0123456789abcdef".parse::<Id>().is_err());

    // random: one word, big endian, all-zero is discarded
    let mut script = Script(vec![0, 0, 0x0123_4567_89ab_cdef, 9], 0);
    assert_eq!(SpanId::random(&mut script).to_string(), "0123456789abcdef");
    assert_eq!(script.1, 3);
    let mut rng = SimRng::new(Seed(7));
    for _ in 0..1000 {
        let s = SpanId::random(&mut rng);
        assert_ne!(s.as_bytes(), &[0u8; 8]);
        assert_eq!(s.to_string().parse::<SpanId>(), Ok(s));
    }
}
