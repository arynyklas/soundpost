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
        Ok(hash) => panic!("{shown:?} hashed to {hash}"),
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
            "oversized-integers",
            br#"[18446744073709551616,-9223372036854775809,123456789012345678901234567890]"#
                .to_vec(),
            br#"[18446744073709551616,-9223372036854775809,123456789012345678901234567890]"#
                .to_vec(),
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
    // nesting: 64 open containers are accepted, 65 are not, whatever the innermost holds (an empty array, an empty
    // object or a scalar), for arrays and for objects
    let arrays = |n: usize, tail: &str| format!("{}{tail}{}", "[".repeat(n), "]".repeat(n));
    let objects = |n: usize, tail: &str| format!("{}{tail}{}", "{\"a\":".repeat(n), "}".repeat(n));
    for n in [1, 2, 63, 64] {
        let forms = [
            arrays(n - 1, "[]"),
            arrays(n, "1"),
            objects(n - 1, "{}"),
            objects(n, "1"),
        ];
        for form in forms {
            assert_eq!(canon(form.as_bytes()), form.as_bytes(), "{n} deep: {form}");
        }
    }
    for form in [
        arrays(64, "[]"),
        arrays(65, "1"),
        objects(64, "{}"),
        objects(65, "1"),
        arrays(100, "1"),
    ] {
        refused(form.as_bytes(), "depth");
    }
    // integers have no magnitude bound here: a token outside every exact integer type is preserved like any other
    // number the protocol does not type (an unknown extension, say); declared fields are ranged by the typed layer
    assert_eq!(
        canon(b"[18446744073709551615,-9223372036854775808]"),
        b"[18446744073709551615,-9223372036854775808]"
    );
    assert_eq!(
        canon(b"[18446744073709551616,-9223372036854775809,123456789012345678901234567890]"),
        b"[18446744073709551616,-9223372036854775809,123456789012345678901234567890]"
    );
    assert_eq!(
        canon(br#"{"extension":18446744073709551616,"a":1}"#),
        br#"{"a":1,"extension":18446744073709551616}"#
    );
    assert_eq!(
        canon(br#"{"extension":18446744073709551616.0}"#),
        br#"{"extension":18446744073709551616.0}"#
    );
    // a number that is not an integer is written as it was received (no SDK sends one; it is not rewritten)
    assert_eq!(
        canon(b"[1.0,1e2,1E+2,-0.5,0.0,-0.0,1.5e-3]"),
        b"[1.0,1e2,1E+2,-0.5,0.0,-0.0,1.5e-3]"
    );
    assert_eq!(canon(br#"{"ext":1.5,"a":1}"#), br#"{"a":1,"ext":1.5}"#);
    refused(b"1.", "json");
    refused(b"1e", "json");
    refused(b"1e+", "json");
    refused(b"1.e2", "json");
    refused(b"1.5.2", "json");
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
    assert_eq!(from_input.to_string(), expected);
    let from_canonical = hash_canonical(&canonical).expect("valid batch");
    assert_eq!(from_canonical.to_string(), expected);
    // spacing and member order do not matter
    let reordered = br#"{"version":1,"source":"22222222222222222222222222222222","route_slot":0,"project":"11111111111111111111111111111111","producer":"55555555555555555555555555555555","policy_revision":"1","id":"66666666666666666666666666666666","records":[{"id":"44444444444444444444444444444444","observed_at_ns":"9007199254740993","kind":"metric","resource":{"service_id":"11111111111111111111111111111111","labels":[],"instance_pseudonym":"registered-opaque-instance","environment_id":"22222222222222222222222222222222","build_id":"33333333333333333333333333333333"},"payload":{"value":"3ff0000000000000","unit":"1","type":"counter","sample_kind":"float","name":"requests_total","labels":[]}}]}"#;
    assert_eq!(
        hash_canonical(reordered).expect("valid batch").to_string(),
        expected
    );
    // any change of a covered byte changes the hash
    let mut changed = canonical.clone();
    let at = changed
        .windows(b"\"route_slot\":0".len())
        .position(|w| w == b"\"route_slot\":0")
        .expect("route_slot");
    changed[at + b"\"route_slot\":".len()] = b'1';
    assert_ne!(
        hash_canonical(&changed).expect("valid").to_string(),
        expected
    );
    // a small document, by hand: SHA-256 of {"a":2,"b":1}
    assert_eq!(
        hash_canonical(br#"{ "b": 1, "a": 2 }"#)
            .expect("valid")
            .to_string(),
        "d3626ac30a87e6f7a6428233b3c68299976865fa5508e4267c5415c76af7a772"
    );
    // a refused document has no hash
    refused(br#"{"a":1,"a":1}"#, "duplicate_key");
}

// obligation: D6-6
#[test]
fn the_hash_is_over_the_received_document_before_normalization() {
    // Controller ruling R-12: the SDKs hash the exact bytes they send, so the server hashes the canonical rendering of
    // the received document as parsed, before any semantic normalization. A TypeScript runtime profile may carry
    // `complete: false`, a default that normalization deletes; the hash still covers it. Expected bytes by hand.
    let received = br#"{ "version": 1, "source": "22222222222222222222222222222222", "route_slot": 0,
        "records": [ { "resource": { "service_id": "11111111111111111111111111111111", "labels": [],
        "instance_pseudonym": "registered-opaque-instance", "environment_id": "22222222222222222222222222222222",
        "build_id": "33333333333333333333333333333333" }, "payload": { "units": "ns", "truncated": false,
        "stacks": [], "start_ns": "1000", "samples": [], "method": "cpu", "loss": "0", "intervals": [],
        "frames": [], "end_ns": "2000", "complete": false, "clock": { "wall_ns": "1000", "uncertainty_ns": "1",
        "mono_ns": "5", "domain": "d" }, "capability_id": "77777777777777777777777777777777" },
        "observed_at_ns": "1500", "kind": "profile_chunk", "id": "44444444444444444444444444444444" } ],
        "project": "11111111111111111111111111111111", "producer": "55555555555555555555555555555555",
        "policy_revision": "1", "id": "66666666666666666666666666666666" }"#;
    let with_complete = br#"{"id":"66666666666666666666666666666666","policy_revision":"1","producer":"55555555555555555555555555555555","project":"11111111111111111111111111111111","records":[{"id":"44444444444444444444444444444444","kind":"profile_chunk","observed_at_ns":"1500","payload":{"capability_id":"77777777777777777777777777777777","clock":{"domain":"d","mono_ns":"5","uncertainty_ns":"1","wall_ns":"1000"},"complete":false,"end_ns":"2000","frames":[],"intervals":[],"loss":"0","method":"cpu","samples":[],"stacks":[],"start_ns":"1000","truncated":false,"units":"ns"},"resource":{"build_id":"33333333333333333333333333333333","environment_id":"22222222222222222222222222222222","instance_pseudonym":"registered-opaque-instance","labels":[],"service_id":"11111111111111111111111111111111"}}],"route_slot":0,"source":"22222222222222222222222222222222","version":1}"#;
    let without = br#"{"id":"66666666666666666666666666666666","policy_revision":"1","producer":"55555555555555555555555555555555","project":"11111111111111111111111111111111","records":[{"id":"44444444444444444444444444444444","kind":"profile_chunk","observed_at_ns":"1500","payload":{"capability_id":"77777777777777777777777777777777","clock":{"domain":"d","mono_ns":"5","uncertainty_ns":"1","wall_ns":"1000"},"end_ns":"2000","frames":[],"intervals":[],"loss":"0","method":"cpu","samples":[],"stacks":[],"start_ns":"1000","truncated":false,"units":"ns"},"resource":{"build_id":"33333333333333333333333333333333","environment_id":"22222222222222222222222222222222","instance_pseudonym":"registered-opaque-instance","labels":[],"service_id":"11111111111111111111111111111111"}}],"route_slot":0,"source":"22222222222222222222222222222222","version":1}"#;
    assert_eq!(with_complete.len(), 845);
    assert_eq!(canon(received), with_complete);
    assert_eq!(
        hash_canonical(received).expect("valid").to_string(),
        "4efba945a5a18ce0be470ffed2620a10daa04aa7c23598a5d687e56ece6bd527"
    );
    // normalization deletes `complete: false`; that document is another one, with another hash: the hash taken before
    // normalization is the one the SDK computed over what it sent
    assert_eq!(
        hash_canonical(without).expect("valid").to_string(),
        "dd2cbc86e97261f9e269ed18da6f941e3d8156c031cea5e5f8347ea16c500e48"
    );
    // an unknown optional extension is hashed as received too (the typed step drops it after hashing)
    let extended = br#"{"b":1,"extension":{"x":1.5}}"#;
    assert_eq!(canon(extended), br#"{"b":1,"extension":{"x":1.5}}"#);
    assert_ne!(
        hash_canonical(extended).expect("valid"),
        hash_canonical(br#"{"b":1}"#).expect("valid")
    );
}

// obligation: D6-6, P-ingest-1
#[test]
fn bodies_frozen_by_the_unchanged_sdk_queues_are_canonical_and_hash_to_the_sdk_digest() {
    // tests/fixtures/sdk-queue/matrix.tsv: `name TAB sha256 TAB body` per line, made by running the unchanged Python
    // `DeliveryQueue` and TypeScript `DeliveryQueue` over error records (plain, Unicode metadata with U+2028, U+2029,
    // controls, `<>&/` and supplementary characters, the largest UnixNano, two records in two route slots) and
    // freezing them: `body` is the exact frozen batch, `sha256` the hash the queue computed.
    let text = String::from_utf8(fixture("sdk-queue/matrix.tsv")).expect("UTF-8");
    let mut seen = Vec::new();
    for line in text.lines() {
        let mut cells = line.split('\t');
        let (name, digest, body) = (
            cells.next().expect("name"),
            cells.next().expect("hash"),
            cells.next().expect("body"),
        );
        assert_eq!(cells.next(), None, "{name}: three cells");
        assert_eq!(
            canon(body.as_bytes()),
            body.as_bytes(),
            "{name}: fixed point"
        );
        let hash = hash_canonical(body.as_bytes()).expect("valid");
        assert_eq!(hash.to_string(), digest, "{name}");
        seen.push((name.to_owned(), digest.to_owned(), body.to_owned()));
    }
    assert_eq!(seen.len(), 14);
    assert!(
        seen.iter().any(|(n, ..)| n.starts_with("py-"))
            && seen.iter().any(|(n, ..)| n.starts_with("ts-"))
    );
    // Real native profile batches (a `profile_chunk` with native domain, from the shared SDK delivery vectors, given
    // `complete: false`): the TypeScript queue freezes the body WITH `"complete":false` (its normalizer deletes the
    // member from the parsed copy but the frozen text keeps it), the Python queue freezes it WITHOUT. The server hash
    // of the received body equals each SDK's own digest, so the two documents differ and so do their hashes.
    let get = |name: &str| {
        seen.iter()
            .find(|(n, ..)| n == name)
            .unwrap_or_else(|| panic!("{name} in the matrix"))
    };
    let (_, ts_hash, ts_body) = get("ts-profile-complete-false-0");
    let (_, py_hash, py_body) = get("py-profile-complete-false-0");
    let (_, ts_plain_hash, ts_plain_body) = get("ts-profile-plain-0");
    assert!(ts_body.contains("\"kind\":\"profile_chunk\""));
    assert!(ts_body.contains("\"complete\":false"));
    assert!(!py_body.contains("\"complete\""));
    assert!(!ts_plain_body.contains("\"complete\""));
    assert_ne!(ts_hash, py_hash);
    assert_ne!(ts_hash, ts_plain_hash);
    assert_eq!(
        hash_canonical(ts_body.as_bytes())
            .expect("valid")
            .to_string(),
        *ts_hash
    );
    // normalization (dropping `complete: false`) after hashing cannot give the TypeScript queue's digest back
    let normalized = ts_body.replace(",\"complete\":false", "");
    assert_ne!(normalized, *ts_body);
    assert_ne!(
        hash_canonical(normalized.as_bytes())
            .expect("valid")
            .to_string(),
        *ts_hash
    );
}
