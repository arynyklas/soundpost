//! Strict JSON and the canonical bytes of the batch hash. The rule is `docs/protocol/ingestion-v1.md`, "Canonical bytes
//! and the batch hash" (controller ruling R-4: the SDKs compute the hash, so their canonical form is the rule). Every
//! expected byte below is written by hand from that rule, never taken from the implementation or from the Go build.

use sp_model::{Code, canonicalize, hash_canonical, sha256, validate};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn canon(raw: &[u8]) -> Vec<u8> {
    match canonicalize(raw) {
        Ok(bytes) => bytes,
        Err(fault) => panic!("{} is valid but was refused: {fault}", hex(raw)),
    }
}

/// `raw` is refused whole, with `invalid` and the given reason code, by both entry points.
fn refused(raw: &[u8], detail: &str) {
    let shown = String::from_utf8_lossy(raw);
    match canonicalize(raw) {
        Ok(bytes) => panic!("{shown:?} was accepted as {bytes:?}"),
        Err(fault) => {
            assert_eq!(fault.code(), Code::Invalid, "{shown:?}");
            assert!(!fault.retryable(), "{shown:?}");
            assert_eq!(fault.detail(), detail, "{shown:?}");
        }
    }
    match validate(raw) {
        Ok(()) => panic!("{shown:?} validated"),
        Err(fault) => assert_eq!(fault.detail(), detail, "validate {shown:?}"),
    }
    match hash_canonical(raw) {
        Ok(hash) => panic!("{shown:?} hashed to {}", hex(&hash)),
        Err(fault) => assert_eq!(fault.code(), Code::Invalid, "hash {shown:?}"),
    }
}

// obligation: P-ingest-1, D6-6
#[test]
fn canonical_vectors_from_the_protocol_rules() {
    let string_escapes_expected = [
        b"\"/A\\n\\u001f".as_slice(),
        &[0x7f],
        br#"<>&\b\f\t\r\"\\""#,
    ]
    .concat();
    let code_point_expected = format!("{{\"{}\":2,\"{}\":1}}", '\u{e000}', '\u{10000}');
    let vectors: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
        (
            "key-order",
            br#"{"b":1,"a":2}"#.to_vec(),
            br#"{"a":2,"b":1}"#.to_vec(),
        ),
        (
            "nested-order",
            br#"{"z":{"y":[3,{"d":null,"c":true}],"x":false},"a":"s"}"#.to_vec(),
            br#"{"a":"s","z":{"x":false,"y":[3,{"c":true,"d":null}]}}"#.to_vec(),
        ),
        (
            "whitespace",
            " \t\r\n{ \"a\" : [ 1 , 2 ] ,\n \"b\" : { } , \"c\": [ ] } \n"
                .as_bytes()
                .to_vec(),
            br#"{"a":[1,2],"b":{},"c":[]}"#.to_vec(),
        ),
        (
            "utf8-raw",
            "{\"k\":\"é€😀\"}".as_bytes().to_vec(),
            "{\"k\":\"é€😀\"}".as_bytes().to_vec(),
        ),
        (
            "unicode-escapes",
            br#"{"k":"\u00e9\u20ac\ud83d\ude00"}"#.to_vec(),
            "{\"k\":\"é€😀\"}".as_bytes().to_vec(),
        ),
        (
            "string-escapes",
            br#""\/\u0041\u000a\u001f\u007f<>&\b\f\t\r\"\\""#.to_vec(),
            string_escapes_expected,
        ),
        (
            "line-separators-escaped",
            br#""\u2028\u2029""#.to_vec(),
            br#""\u2028\u2029""#.to_vec(),
        ),
        (
            "line-separators-raw",
            "\"\u{2028}\u{2029}\"".as_bytes().to_vec(),
            br#""\u2028\u2029""#.to_vec(),
        ),
        (
            "key-order-code-point",
            br#"{"\ud800\udc00":1,"\ue000":2}"#.to_vec(),
            code_point_expected.into_bytes(),
        ),
        (
            "escaped-keys-sort-by-their-decoded-text",
            br#"{"\u0062":1,"a":2,"\u0041\n":3}"#.to_vec(),
            br#"{"A\n":3,"a":2,"b":1}"#.to_vec(),
        ),
        (
            "integers",
            br#"[0,-0,12,-12,18446744073709551615,-9223372036854775808]"#.to_vec(),
            br#"[0,0,12,-12,18446744073709551615,-9223372036854775808]"#.to_vec(),
        ),
        (
            "numbers-and-digit-strings-stay-what-they-were",
            br#"{"s":"01","n":5,"d":"5"}"#.to_vec(),
            br#"{"d":"5","n":5,"s":"01"}"#.to_vec(),
        ),
        (
            "literals-and-empties",
            br#"[true,false,null,{},[],"",{"a":{}}]"#.to_vec(),
            br#"[true,false,null,{},[],"",{"a":{}}]"#.to_vec(),
        ),
        (
            "array-order-is-kept",
            br#"[3,1,2,{"b":[],"a":[9,8]}]"#.to_vec(),
            br#"[3,1,2,{"a":[9,8],"b":[]}]"#.to_vec(),
        ),
        (
            "batch",
            fixture("canonical/batch.input.json"),
            fixture("canonical/batch.expected.json"),
        ),
    ];
    for (name, input, expected) in &vectors {
        let got = canon(input);
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(expected),
            "vector {name}"
        );
        assert_eq!(&got, expected, "vector {name}: bytes");
        // canonical form is a fixed point: equal parsed values give identical bytes
        assert_eq!(&canon(&got), expected, "vector {name}: idempotent");
    }
    // The code point order spelled out in bytes: U+E000 is EE 80 80 and sorts before U+10000, F0 90 80 80, although
    // its UTF-16 unit (E000) is greater than the first unit of U+10000 (D800): RFC 8785 would put them the other way.
    assert_eq!(
        canon(br#"{"\ud800\udc00":1,"\ue000":2}"#),
        [
            0x7b, 0x22, 0xee, 0x80, 0x80, 0x22, 0x3a, 0x32, 0x2c, 0x22, 0xf0, 0x90, 0x80, 0x80,
            0x22, 0x3a, 0x31, 0x7d
        ]
    );
}

// obligation: P-ingest-1
#[test]
fn equal_values_give_identical_bytes_whatever_the_spacing_or_key_order() {
    let forms: [&[u8]; 4] = [
        br#"{"a":{"x":1,"y":[1,2]},"b":"t"}"#,
        br#"{"b":"t","a":{"y":[1,2],"x":1}}"#,
        b" {\"b\" :\"t\",\n\t\"a\":{ \"y\":[ 1 ,2 ] ,\"x\":1}}\r\n",
        br#"{"\u0062":"\u0074","a":{"x":1,"\u0079":[1,2]}}"#,
    ];
    let first = canon(forms[0]);
    for form in forms {
        assert_eq!(canon(form), first);
    }
    assert_eq!(first, br#"{"a":{"x":1,"y":[1,2]},"b":"t"}"#);
    // ... and a different value gives different bytes
    assert_ne!(canon(br#"{"a":{"x":1,"y":[2,1]},"b":"t"}"#), first);
}

// obligation: D6-1
#[test]
fn duplicate_keys_are_rejected_before_any_value_is_built() {
    refused(br#"{"a":1,"a":2}"#, "duplicate_key");
    refused(br#"{"a":1,"a":1}"#, "duplicate_key");
    refused(br#"{"a":{"b":1,"b":2}}"#, "duplicate_key");
    refused(br#"[{"k":1},{"k":1,"k":1}]"#, "duplicate_key");
    // the same key spelled with an escape is the same key
    refused(br#"{"a":1,"\u0061":2}"#, "duplicate_key");
    refused(br#"{"\u00e9":1,"\u00E9":2}"#, "duplicate_key");
    // the duplicate is found at its key, before its value is read: a value that would be refused for another reason
    // (overflow, a lone surrogate, a float, the end of the input) is never looked at
    refused(br#"{"a":1,"a":99999999999999999999999}"#, "duplicate_key");
    refused(br#"{"a":1,"a":"\ud800"}"#, "duplicate_key");
    refused(br#"{"a":1,"a":1.5}"#, "duplicate_key");
    refused(br#"{"a":1,"a":"#, "duplicate_key");
    // far from its twin
    let mut wide = String::from("{");
    for n in 0..1000 {
        wide.push_str(&format!("\"k{n}\":{n},"));
    }
    wide.push_str("\"k417\":0}");
    refused(wide.as_bytes(), "duplicate_key");
    // keys that merely look alike are different keys
    assert_eq!(canon(br#"{"a":1,"A":2}"#), br#"{"A":2,"a":1}"#);
    assert_eq!(
        canon("{\"\u{e9}\":1,\"e\u{301}\":2}".as_bytes()),
        "{\"e\u{301}\":2,\"\u{e9}\":1}".as_bytes()
    );
    // the same key in different objects is not a duplicate
    assert_eq!(
        canon(br#"{"a":{"a":1},"b":{"a":2}}"#),
        br#"{"a":{"a":1},"b":{"a":2}}"#
    );
}

// obligation: D6-1
#[test]
fn strict_parsing_refuses_the_whole_document() {
    // invalid UTF-8, inside and outside a string
    refused(b"\"\xff\"", "utf8");
    refused(b"{\"a\":\"\xc3\"}", "utf8");
    refused(b"\xef\xbb\xbf{}", "json"); // a byte order mark is not whitespace
    // lone UTF-16 surrogate escapes
    refused(br#""\ud800""#, "surrogate");
    refused(br#""\udc00x""#, "surrogate");
    refused(br#"["\ud83d"]"#, "surrogate");
    refused(br#""\ud83d\u0041""#, "surrogate");
    refused(br#"{"\ude00":1}"#, "surrogate");
    // nesting: 64 open containers are accepted, 65 are not
    let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    assert_eq!(canon(deep(64).as_bytes()), deep(64).as_bytes());
    refused(deep(65).as_bytes(), "depth");
    let nested_objects = |n: usize| format!("{}1{}", "{\"a\":".repeat(n), "}".repeat(n));
    assert_eq!(
        canon(nested_objects(64).as_bytes()),
        nested_objects(64).as_bytes()
    );
    refused(nested_objects(65).as_bytes(), "depth");
    // integers: the exact range is [-2^63, 2^64-1]
    assert_eq!(
        canon(b"[18446744073709551615,-9223372036854775808]"),
        b"[18446744073709551615,-9223372036854775808]"
    );
    refused(b"18446744073709551616", "integer_overflow");
    refused(b"-9223372036854775809", "integer_overflow");
    refused(b"123456789012345678901234567890", "integer_overflow");
    // numbers that are not integers
    refused(b"1.0", "number");
    refused(b"1e2", "number");
    refused(b"1E+2", "number");
    refused(b"-0.5", "number");
    // malformed numbers
    refused(b"01", "json");
    refused(b"+1", "json");
    refused(b"-", "json");
    refused(b".5", "json");
    refused(b"[1,]", "json");
    // malformed documents
    refused(b"", "json");
    refused(b"  \n", "json");
    refused(b"{}{}", "json");
    refused(b"{} x", "json");
    refused(b"{\"a\" 1}", "json");
    refused(b"{a:1}", "json");
    refused(b"{\"a\":1,}", "json");
    refused(b"[1 2]", "json");
    refused(b"nul", "json");
    refused(b"truex", "json");
    refused(b"'a'", "json");
    refused(b"\"abc", "json");
    // strings: a raw control character and an unknown escape
    refused(b"\"a\nb\"", "json");
    refused(b"\"a\x01b\"", "json");
    refused(br#""\x41""#, "json");
    refused(br#""\u12""#, "json");
    refused(br#""\uZZZZ""#, "json");
    // vertical tab and form feed are not JSON whitespace
    refused(b"\x0b{}", "json");
    refused(b"{}\x0c", "json");
}

// obligation: P-ingest-1
#[test]
fn a_nul_character_and_other_controls_round_trip_as_escapes() {
    assert_eq!(
        canon(br#""\u0000\u0007\u001F""#),
        br#""\u0000\u0007\u001f""#
    );
    assert_eq!(
        canon(br#""\u0000\u0007\u001f""#),
        br#""\u0000\u0007\u001f""#
    );
    assert_eq!(canon(br#""\u007f""#), [b'"', 0x7f, b'"']);
    assert_eq!(canon(br#""\u003c\u003e\u0026\u002f""#), br#""<>&/""#);
}

// obligation: D6-6
#[test]
fn sha256_matches_the_fips_180_4_vectors() {
    let cases: [(&[u8], &str); 4] = [
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(hex(&sha256(input)), expected);
    }
    // one million 'a' (FIPS 180-4 example) and the block boundaries (padding spills into a second block at 56 bytes)
    assert_eq!(
        hex(&sha256(&vec![b'a'; 1_000_000])),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    let boundaries = [
        (
            1,
            "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
        ),
        (
            55,
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
        ),
        (
            56,
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
        ),
        (
            63,
            "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
        ),
        (
            64,
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
        ),
        (
            65,
            "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
        ),
        (
            119,
            "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb",
        ),
        (
            120,
            "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c",
        ),
        (
            128,
            "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e",
        ),
    ];
    for (n, expected) in boundaries {
        assert_eq!(hex(&sha256(&vec![b'a'; n])), expected, "{n} bytes");
    }
}

// obligation: D6-6, P-ingest-1
#[test]
fn the_batch_hash_covers_the_canonical_bytes_only() {
    // SHA-256 of the 677 canonical bytes of the batch vector; the value is what `hashlib.sha256(raw)` of the Python SDK
    // and `hashBytes(body)` of the core SDK give for the frozen body, and so what the receipt `hash` must be.
    let expected = "06a9a612bda024b95d0e8c6886486bbd9bdd02872167b49b2ef24742ec1e16c9";
    let canonical = fixture("canonical/batch.expected.json");
    assert_eq!(canonical.len(), 677);
    assert_eq!(hex(&sha256(&canonical)), expected);
    let from_input = hash_canonical(&fixture("canonical/batch.input.json")).expect("valid batch");
    assert_eq!(hex(&from_input), expected);
    let from_canonical = hash_canonical(&canonical).expect("valid batch");
    assert_eq!(hex(&from_canonical), expected);
    // spacing and member order do not matter
    let reordered = br#"{"version":1,"source":"22222222222222222222222222222222","route_slot":0,"project":"11111111111111111111111111111111","producer":"55555555555555555555555555555555","policy_revision":"1","id":"66666666666666666666666666666666","records":[{"id":"44444444444444444444444444444444","observed_at_ns":"9007199254740993","kind":"metric","resource":{"service_id":"11111111111111111111111111111111","labels":[],"instance_pseudonym":"registered-opaque-instance","environment_id":"22222222222222222222222222222222","build_id":"33333333333333333333333333333333"},"payload":{"value":"3ff0000000000000","unit":"1","type":"counter","sample_kind":"float","name":"requests_total","labels":[]}}]}"#;
    assert_eq!(
        hex(&hash_canonical(reordered).expect("valid batch")),
        expected
    );
    // any change of a covered byte changes the hash
    let mut changed = canonical.clone();
    let at = changed
        .windows(b"\"route_slot\":0".len())
        .position(|w| w == b"\"route_slot\":0")
        .expect("route_slot");
    changed[at + b"\"route_slot\":".len()] = b'1';
    assert_ne!(hex(&hash_canonical(&changed).expect("valid")), expected);
    // a small document, by hand: SHA-256 of {"a":2,"b":1}
    assert_eq!(
        hex(&hash_canonical(br#"{ "b": 1, "a": 2 }"#).expect("valid")),
        "d3626ac30a87e6f7a6428233b3c68299976865fa5508e4267c5415c76af7a772"
    );
    // a refused document has no hash
    refused(br#"{"a":1,"a":1}"#, "duplicate_key");
}
