// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

use std::convert::Infallible;

use sp_gojson::{
    JsonError, JsonValue, Limits, ObjectEachError, ValueType, array_each, each_key,
    each_key_with_limits, get, get_bool, get_float, get_int, get_string, get_with_limits,
    object_each, parse_float, parse_int, parse_json_value, stringify_value, unescape,
};

// obligation: D8-2
// obligation: R00-3
#[test]
fn get_nested_paths_and_array_indices() {
    let doc =
        br#"{"a":{"b":[{"c":"hello\u0020world","n":42,"ok":true,"nil":null}]},"arr":[10,20,30]}"#;

    let (v, t, _) = get(doc, &["a", "b", "[0]", "c"]).unwrap();
    assert_eq!(t, ValueType::String);
    assert_eq!(v, br#"hello\u0020world"#);
    assert_eq!(
        get_string(doc, &["a", "b", "[0]", "c"]).unwrap(),
        "hello world"
    );

    assert_eq!(get_int(doc, &["a", "b", "[0]", "n"]).unwrap(), 42);
    assert_eq!(get_float(doc, &["a", "b", "[0]", "n"]).unwrap(), 42.0);
    assert!(get_bool(doc, &["a", "b", "[0]", "ok"]).unwrap());

    let (nv, nt, _) = get(doc, &["a", "b", "[0]", "nil"]).unwrap();
    assert_eq!(nt, ValueType::Null);
    assert_eq!(nv, b"null");
    assert_eq!(stringify_value(nv, nt), "");

    assert_eq!(get_int(doc, &["arr", "[2]"]).unwrap(), 30);
    assert_eq!(
        get(doc, &["arr", "[9]"]).unwrap_err(),
        JsonError::KeyPathNotFound
    );
    assert_eq!(
        get(doc, &["missing"]).unwrap_err(),
        JsonError::KeyPathNotFound
    );
}

// obligation: D8-2
// obligation: R00-3
#[test]
fn unescape_basic_and_surrogate_pairs() {
    assert_eq!(unescape(b"plain").unwrap().as_ref(), b"plain");
    assert_eq!(
        unescape(br#"\"\\\/\b\f\n\r\t"#).unwrap().as_ref(),
        b"\"\\/\x08\x0c\n\r\t"
    );
    // BMP \u0041 -> 'A'
    assert_eq!(unescape(br#"x\u0041y"#).unwrap().as_ref(), b"xAy");
    // Surrogate pair U+1F600 (😀) = \uD83D\uDE00
    assert_eq!(
        unescape(br#"\uD83D\uDE00"#).unwrap().as_ref(),
        "😀".as_bytes()
    );
    // Invalid escapes
    assert_eq!(
        unescape(br#"\x"#).unwrap_err(),
        JsonError::MalformedStringEscape
    );
    assert_eq!(
        unescape(br#"\u123"#).unwrap_err(),
        JsonError::MalformedStringEscape
    );
    assert_eq!(
        unescape(br#"\uD83D"#).unwrap_err(),
        JsonError::MalformedStringEscape
    );
    assert_eq!(
        unescape(br#"\uD83D\u0041"#).unwrap_err(),
        JsonError::MalformedStringEscape
    );
}

// obligation: D8-2
// obligation: R00-3
#[test]
fn object_each_matches_loki_malformed_and_tail_tolerance() {
    let collect = |input: &[u8]| -> (Vec<(String, String, ValueType)>, Option<JsonError>) {
        let mut items = Vec::new();
        let res: Result<(), ObjectEachError<Infallible>> =
            object_each(input, &[], |k, v, vt, _| {
                items.push((
                    String::from_utf8_lossy(k).into_owned(),
                    stringify_value(v, vt),
                    vt,
                ));
                Ok(())
            });
        let err = match res {
            Ok(()) => None,
            Err(ObjectEachError::Json(e)) => Some(e),
            Err(ObjectEachError::Callback(never)) => match never {},
        };
        (items, err)
    };

    // Malformed tail tolerance
    let (items, err) = collect(br#"{"a":1} trailing garbage"#);
    assert_eq!(err, None);
    assert_eq!(items, vec![("a".into(), "1".into(), ValueType::Number)]);

    // Trailing comma tolerated by buger/jsonparser ObjectEach
    let (items, err) = collect(br#"{"a":1,}"#);
    assert_eq!(err, None);
    assert_eq!(items, vec![("a".into(), "1".into(), ValueType::Number)]);

    // Extra closing brace tolerated
    let (items, err) = collect(br#"{"a":1}}"#);
    assert_eq!(err, None);
    assert_eq!(items, vec![("a".into(), "1".into(), ValueType::Number)]);

    // Truncated object yields key then MalformedArray (exact buger/jsonparser v1.1.1 message)
    let (items, err) = collect(br#"{"a":1"#);
    assert_eq!(err, Some(JsonError::MalformedArray));
    assert_eq!(items, vec![("a".into(), "1".into(), ValueType::Number)]);

    // Duplicate keys preserved in source order
    let (items, err) = collect(br#"{"k":"first","b":2,"k":"second"}"#);
    assert_eq!(err, None);
    assert_eq!(
        items,
        vec![
            ("k".into(), "first".into(), ValueType::String),
            ("b".into(), "2".into(), ValueType::Number),
            ("k".into(), "second".into(), ValueType::String),
        ]
    );

    // Non-standard numbers kept verbatim as Number
    let (items, err) = collect(br#"{"a":01,"b":1e}"#);
    assert_eq!(err, None);
    assert_eq!(items[0].1, "01");
    assert_eq!(items[1].1, "1e");

    // Invalid string escape produces empty string via stringify_value
    let (items, err) = collect(br#"{"a":"\x"}"#);
    assert_eq!(err, None);
    assert_eq!(items, vec![("a".into(), "".into(), ValueType::String)]);
}

// obligation: D8-2
// obligation: R00-3
#[test]
fn each_key_and_array_each_semantics() {
    let doc = br#"{"user":{"name":"ada","roles":[{"k":"admin"},{"k":"dev"}],"tags":["x","y"]},"status":200}"#;
    let paths: &[&[&str]] = &[
        &["user", "name"],
        &["user", "roles", "[1]", "k"],
        &["status"],
        &["missing"],
    ];
    let mut found = Vec::new();
    each_key(doc, paths, |idx, raw, vt, err| {
        found.push((idx, stringify_value(raw, vt), vt, err));
    });
    assert_eq!(
        found,
        vec![
            (0, "ada".into(), ValueType::String, None),
            (1, "dev".into(), ValueType::String, None),
            (2, "200".into(), ValueType::Number, None),
        ]
    );
    // Exact buger/jsonparser v1.1.1 parity: get() returns string array element, while EachKey
    // ending on a string array element surfaces UnknownValueType.
    assert_eq!(get_string(doc, &["user", "tags", "[1]"]).unwrap(), "y");
    let mut str_arr_res = Vec::new();
    each_key(doc, &[&["user", "tags", "[1]"]], |idx, _, vt, err| {
        str_arr_res.push((idx, vt, err));
    });
    assert_eq!(
        str_arr_res,
        vec![(0, ValueType::Unknown, Some(JsonError::UnknownValueType))]
    );

    let mut elems = Vec::new();
    array_each(doc, &["user", "tags"], |v, vt, _, _| {
        elems.push((stringify_value(v, vt), vt));
    })
    .unwrap();
    assert_eq!(
        elems,
        vec![
            ("x".into(), ValueType::String),
            ("y".into(), ValueType::String),
        ]
    );
}

// obligation: D8-2
// obligation: R00-3
#[test]
fn bounded_depth_and_bytes_and_integer_overflow() {
    let deep = "{".repeat(20) + &"}".repeat(20);
    let deep_arr = "[".repeat(20) + &"]".repeat(20);
    let tight = Limits {
        max_depth: 5,
        max_bytes: 1024,
    };
    assert_eq!(
        get_with_limits(deep.as_bytes(), &[], tight).unwrap_err(),
        JsonError::DepthLimitExceeded
    );

    let tiny = Limits {
        max_depth: 100,
        max_bytes: 4,
    };
    assert_eq!(
        get_with_limits(br#"{"a":1}"#, &["a"], tiny).unwrap_err(),
        JsonError::InputLimitExceeded
    );

    let mut seen_err = None;
    each_key_with_limits(deep.as_bytes(), &[&["a"]], tight, |_, _, _, e| {
        seen_err = e;
    });
    assert_eq!(seen_err, Some(JsonError::DepthLimitExceeded));

    assert_eq!(parse_int(b"-9223372036854775808").unwrap(), i64::MIN);
    assert_eq!(parse_int(b"9223372036854775807").unwrap(), i64::MAX);
    assert_eq!(
        parse_int(b"9223372036854775808").unwrap_err(),
        JsonError::OverflowInteger
    );

    let parsed = parse_json_value(br#"{"a":[1,true,null,"hi\uD83D\uDE00"]}"#, 16).unwrap();
    match parsed {
        JsonValue::Object(m) => {
            assert!(matches!(m.get("a"), Some(JsonValue::Array(arr)) if arr.len() == 4));
        }
        other => panic!("unexpected value: {other:?}"),
    }
    assert_eq!(
        parse_json_value(deep_arr.as_bytes(), 5).unwrap_err(),
        JsonError::DepthLimitExceeded
    );
}

// obligation: D8-2
// obligation: R00-3
#[test]
fn buger_v111_differential_edge_regressions() {
    // Multi-root object search matches buger/jsonparser signed keyLevel decrement
    assert_eq!(
        get(br#"{} {"b":2}"#, &["b"]).unwrap_err(),
        JsonError::KeyPathNotFound
    );

    // Non-ASCII segment in each_key must never panic on UTF-8 char boundary
    let mut hits = Vec::new();
    let ret = each_key(
        br#"{"arr":[1,2]}"#,
        &[&["arr", "[é"]],
        |idx, v, vt, err| {
            hits.push((idx, String::from_utf8_lossy(v).into_owned(), vt, err));
        },
    );
    assert_eq!(ret, 7);
    assert_eq!(hits, vec![(0, "1".into(), ValueType::Number, None)]);

    // buger/jsonparser v1.1.1 escape.go surrogate pair tolerance
    assert_eq!(
        unescape(br"\uD83DXXDE00").unwrap().as_ref(),
        "😀".as_bytes()
    );

    // buger/jsonparser ParseFloat delegates to Go strconv.ParseFloat
    assert!(parse_float(b"1e400").is_err());
    assert_eq!(parse_float(b"1_000").unwrap(), 1000.0);
    assert_eq!(parse_float(b"0x1p2").unwrap(), 4.0);
    assert_eq!(
        parse_float(b"NaN").unwrap().to_bits(),
        0x7ff8_0000_0000_0001
    );

    // Go encoding/json calls utf8.DecodeRune on invalid UTF-8 inside strings,
    // emitting one U+FFFD per invalid byte (not collapsing multi-byte invalid prefixes).
    let invalid_2byte_prefix = b"\"a\xe0\xa0b\"";
    assert_eq!(
        parse_json_value(invalid_2byte_prefix, 16).unwrap(),
        JsonValue::String("a\u{FFFD}\u{FFFD}b".to_owned())
    );
    let invalid_3byte_prefix = b"\"x\xf0\x90\x80y\"";
    assert_eq!(
        parse_json_value(invalid_3byte_prefix, 16).unwrap(),
        JsonValue::String("x\u{FFFD}\u{FFFD}\u{FFFD}y".to_owned())
    );
    let invalid_overlong_and_surrogate = b"\"\xe0\x80\xaf\xed\xa0\x80\xf4\x90\x80\x80\"";
    assert_eq!(
        parse_json_value(invalid_overlong_and_surrogate, 16).unwrap(),
        JsonValue::String("\u{FFFD}".repeat(10))
    );

    // Linear O(N) non-ASCII UTF-8 decoding (regression for O(N^2) from_utf8 remainder scan)
    let mut large_utf8 = Vec::with_capacity(60_002);
    large_utf8.push(b'"');
    for _ in 0..20_000 {
        large_utf8.extend_from_slice("中".as_bytes());
    }
    large_utf8.push(b'"');
    let parsed_large = parse_json_value(&large_utf8, 16).unwrap();
    assert_eq!(parsed_large, JsonValue::String("中".repeat(20_000)));
}
