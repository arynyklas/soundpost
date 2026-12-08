// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use sp_gotemplate::{
    FuncSet, SemanticCode, Template, TemplateInput, TemplateLimits, TemplatePhase, TemplateRuntime,
};

fn eval(src: &str, labels: &[(&str, &str)]) -> String {
    let tmpl = Template::compile(src, TemplateRuntime::default()).unwrap();
    let mut map = BTreeMap::new();
    for (k, v) in labels {
        map.insert((*k).to_string(), (*v).to_string());
    }
    let input = TemplateInput {
        line: "raw log line".to_string(),
        timestamp_nanos: 1_700_000_000_123_456_789,
        labels: map,
        fields: BTreeMap::new(),
    };
    tmpl.execute(&input, None).unwrap()
}

// obligation: D8-2
// obligation: R00-3
#[test]
fn core_syntax_trim_pipelines_control_flow_and_define_block() {
    // Whitespace trimming & comments
    assert_eq!(
        eval("  {{- /* comment */ -}} {{- .a -}}  ", &[("a", "ok")]),
        "ok"
    );
    assert_eq!(eval("{{-1}}", &[]), "-1");

    // Variables, assignment, if/else if/end, with/else/end
    assert_eq!(
        eval(
            "{{$x := 1}}{{if eq $x 2}}two{{else if eq $x 1}}one{{else}}other{{end}}",
            &[]
        ),
        "one"
    );
    assert_eq!(eval("{{$x := 1}}{{$x = 5}}{{$x}}", &[]), "5");
    assert_eq!(
        eval("{{with .a}}got:{{.}}{{else}}empty{{end}}", &[("a", "hi")]),
        "got:hi"
    );
    assert_eq!(
        eval("{{with .missing}}got{{else}}empty{{end}}", &[]),
        "empty"
    );

    // Range with break/continue and key/value bindings
    assert_eq!(
        eval(
            "{{range $i, $v := (list \"a\" \"b\" \"c\" \"d\")}}{{if eq $v \"b\"}}{{continue}}{{end}}{{if eq $v \"d\"}}{{break}}{{end}}{{$i}}={{$v}};{{end}}",
            &[]
        ),
        "0=a;2=c;"
    );

    // define / template / block
    assert_eq!(
        eval(
            "{{define \"greet\"}}hi {{.}}{{end}}{{template \"greet\" .who}}",
            &[("who", "world")]
        ),
        "hi world"
    );
    assert_eq!(
        eval("{{block \"b\" .who}}[{{.}}]{{end}}", &[("who", "z")]),
        "[z]"
    );

    // Raw string, rune literal, parenthesized sub-pipeline
    assert_eq!(
        eval(
            "{{`a\\nb`}} {{'A'}} {{(printf \"%s!\" .a) | toUpper}}",
            &[("a", "go")]
        ),
        "a\\nb 65 GO!"
    );
}

// obligation: D8-2
// obligation: R00-3
#[test]
fn logql_and_humanize_function_whitelist() {
    assert_eq!(eval("{{humanize 1500}}", &[]), "1.5k");
    assert_eq!(eval("{{humanize1024 2048}}", &[]), "2Ki");
    assert_eq!(eval("{{humanizeDuration 3661}}", &[]), "1h 1m 1s");
    assert_eq!(eval("{{humanizePercentage 0.125}}", &[]), "12.5%");
    assert_eq!(
        eval("{{humanizeTimestamp 1700000000}}", &[]),
        "2023-11-14 22:13:20 +0000 UTC"
    );

    // Strings & regex
    assert_eq!(eval("{{replace \"o\" \"0\" \"foo\"}}", &[]), "f00");
    assert_eq!(eval("{{trim \"  hi  \"}}", &[]), "hi");
    assert_eq!(eval("{{trimAll \"!\" \"!!hi!!\"}}", &[]), "hi");
    assert_eq!(eval("{{trimPrefix \"pre_\" \"pre_ok\"}}", &[]), "ok");
    assert_eq!(eval("{{trimSuffix \"_suf\" \"ok_suf\"}}", &[]), "ok");
    assert_eq!(
        eval("{{regexReplaceAll \"([0-9]+)\" \"id=42\" \"[$1]\"}}", &[]),
        "id=[42]"
    );
    assert_eq!(
        eval(
            "{{regexReplaceAllLiteral \"([0-9]+)\" \"id=42\" \"$1\"}}",
            &[]
        ),
        "id=$1"
    );
    assert_eq!(
        eval(
            "{{toLower \"HeLLo\"}} {{toUpper \"HeLLo\"}} {{title \"hello world\"}}",
            &[]
        ),
        "hello HELLO Hello World"
    );
    assert_eq!(eval("{{indent 2 \"a\\nb\"}}", &[]), "  a\n  b");
    assert_eq!(eval("{{nindent 2 \"a\"}}", &[]), "\n  a");
    assert_eq!(eval("{{repeat 3 \"ab\"}}", &[]), "ababab");
    assert_eq!(
        eval("{{substr 1 4 \"abcdef\"}} {{trunc 3 \"abcdef\"}}", &[]),
        "bcd abc"
    );
    assert_eq!(
        eval(
            "{{contains \"bc\" \"abcd\"}} {{hasPrefix \"ab\" \"abcd\"}} {{hasSuffix \"cd\" \"abcd\"}}",
            &[]
        ),
        "true true true"
    );
    assert_eq!(
        eval(
            "{{$m := split \",\" \"x,y\"}}{{$m._1}}:{{join \"-\" (splitList \",\" \"a,b,c\")}}",
            &[]
        ),
        "y:a-b-c"
    );

    // Math & decimal
    assert_eq!(
        eval(
            "{{add 1 2 3}} {{sub 10 3}} {{mul 2 3 4}} {{div 10 3}} {{mod 10 3}}",
            &[]
        ),
        "6 7 24 3 1"
    );
    assert_eq!(
        eval(
            "{{addf 0.1 0.2}} {{subf 1.0 0.3}} {{mulf 1.5 2}} {{divf 1 4}}",
            &[]
        ),
        "0.3 0.7 3 0.25"
    );
    assert_eq!(
        eval(
            "{{max 1 9 3}} {{min 1 9 3}} {{maxf 1.5 2.5}} {{minf 1.5 2.5}} {{floor 1.9}} {{ceil 1.1}} {{round 1.236 2}}",
            &[]
        ),
        "9 1 2.5 1.5 1 2 1.24"
    );
    assert_eq!(
        eval("{{int \"42.00\"}} {{float64 \"3.5\"}} {{toString 99}}", &[]),
        "42 3.5 99"
    );

    // Collections, logic, JSON, base64
    assert_eq!(
        eval(
            "{{$d := dict \"k\" \"v\"}}{{$d.k}} {{default \"fb\" \"\"}} {{empty \"\"}} {{coalesce \"\" 0 \"win\"}} {{ternary \"yes\" \"no\" true}}",
            &[]
        ),
        "v fb true win yes"
    );
    assert_eq!(
        eval("{{$j := fromJson `{\"a\":[10,20]}`}}{{index $j.a 1}}", &[]),
        "20"
    );
    assert_eq!(
        eval("{{b64enc \"hello\"}} {{b64dec \"aGVsbG8=\"}}", &[]),
        "aGVsbG8= hello"
    );

    // Time, timezone (pinned sp-model::timezone), duration
    assert_eq!(
        eval(
            "{{unixEpochSeconds __timestamp__}} {{unixEpochMillis __timestamp__}} {{unixEpochNanos __timestamp__}}",
            &[]
        ),
        "1700000000 1700000000123 1700000000123456789"
    );
    assert_eq!(
        eval(
            "{{date \"2006-01-02\" __timestamp__}} {{duration \"1m30s\"}} {{duration_seconds \"500ms\"}}",
            &[]
        ),
        "2023-11-14 90 0.5"
    );

    // Timezone conversion via pinned sp-model::timezone (America/New_York EST = UTC-5 on 2023-11-14)
    let ny_rt = TemplateRuntime {
        location: "America/New_York".to_string(),
        ..TemplateRuntime::default()
    };
    let ny_tmpl =
        Template::compile("{{date \"2006-01-02 15:04:05 MST\" __timestamp__}}", ny_rt).unwrap();
    let input = TemplateInput {
        timestamp_nanos: 1_700_000_000_000_000_000,
        ..TemplateInput::default()
    };
    assert_eq!(
        ny_tmpl.execute(&input, None).unwrap(),
        "2023-11-14 17:13:20 EST"
    );

    // toDate + time.Time.Format method
    assert_eq!(
        eval(
            "{{(toDate \"2006-01-02\" \"2025-03-15\").Format \"02 Jan 2006\"}}",
            &[]
        ),
        "15 Mar 2025"
    );

    // Builtins: and/or short-circuit, not, comparisons, len, printf
    assert_eq!(
        eval(
            "{{and false (div 1 0)}} {{or \"ok\" (div 1 0)}} {{not false}} {{lt 1 2}} {{le 2 2}} {{gt 3 2}} {{ge 3 3}} {{ne 1 2}} {{len \"abc\"}}",
            &[]
        ),
        "false ok true true true true true true 3"
    );
}

// obligation: D8-2
// obligation: R00-3
#[test]
fn strict_error_classification_limits_and_fail_closed() {
    // Strict Logql352 rejects extra functions outside pinned whitelist
    let strict_rt = TemplateRuntime {
        func_set: FuncSet::Logql352,
        ..TemplateRuntime::default()
    };
    let err = Template::compile("{{humanize 10}}", strict_rt).unwrap_err();
    assert_eq!(err.phase(), TemplatePhase::Parse);
    assert_eq!(err.semantic_code(), SemanticCode::Parse);

    // Arity error
    let tmpl = Template::compile("{{sub 1}}", TemplateRuntime::default()).unwrap();
    let err = tmpl.execute(&TemplateInput::default(), None).unwrap_err();
    assert_eq!(err.semantic_code(), SemanticCode::Arity);

    // Argument type error
    let tmpl = Template::compile("{{toUpper 123}}", TemplateRuntime::default()).unwrap();
    let err = tmpl.execute(&TemplateInput::default(), None).unwrap_err();
    assert_eq!(err.semantic_code(), SemanticCode::ArgumentType);

    // Helper call error (divide by zero)
    let tmpl = Template::compile("prefix-{{div 1 0}}", TemplateRuntime::default()).unwrap();
    let err = tmpl.execute(&TemplateInput::default(), None).unwrap_err();
    assert_eq!(err.semantic_code(), SemanticCode::HelperCall);
    assert!(err.language_detail().contains("integer divide by zero"));

    // Infinite recursion hits depth limit and fails closed
    let rec = Template::compile(
        "{{define \"r\"}}x{{template \"r\"}}{{end}}{{template \"r\"}}",
        TemplateRuntime {
            limits: TemplateLimits {
                max_depth: 8,
                ..TemplateLimits::default()
            },
            ..TemplateRuntime::default()
        },
    )
    .unwrap();
    let err = rec.execute(&TemplateInput::default(), None).unwrap_err();
    assert!(err.is_limit());
    assert_eq!(err.limit_resource(), Some("depth"));

    // Output byte limit fails closed (never returns partial output)
    let big = Template::compile(
        "{{repeat 1000 \"abcdefghij\"}}",
        TemplateRuntime {
            limits: TemplateLimits {
                max_output_bytes: 64,
                ..TemplateLimits::default()
            },
            ..TemplateRuntime::default()
        },
    )
    .unwrap();
    let err = big.execute(&TemplateInput::default(), None).unwrap_err();
    assert!(err.is_limit());
    assert_eq!(err.limit_resource(), Some("output"));

    // Step limit fails closed
    let steps = Template::compile(
        "{{range 500}}a{{end}}",
        TemplateRuntime {
            limits: TemplateLimits {
                max_steps: 50,
                ..TemplateLimits::default()
            },
            ..TemplateRuntime::default()
        },
    )
    .unwrap();
    let err = steps.execute(&TemplateInput::default(), None).unwrap_err();
    assert!(err.is_limit());
    assert_eq!(err.limit_resource(), Some("work"));

    // Cooperative cancellation fails closed
    let cancel = || true;
    let ok_tmpl = Template::compile("hello", TemplateRuntime::default()).unwrap();
    let err = ok_tmpl
        .execute(&TemplateInput::default(), Some(&cancel))
        .unwrap_err();
    assert_eq!(err.semantic_code(), SemanticCode::Cancelled);
}

// obligation: D8-2
// obligation: R00-3
#[test]
fn method_receiver_dot_scoping_and_decimal_rounding() {
    // Method argument `.fmt` evaluates against outer dot, not receiver `$t`
    assert_eq!(
        eval(
            "{{$t := toDate \"2006-01-02\" \"2025-03-15\"}}{{$t.Format .fmt}}",
            &[("fmt", "2006/01/02")]
        ),
        "2025/03/15"
    );
    // Exact 16-place decimal division rounding & negative round threshold
    assert_eq!(eval("{{divf 1 3}}", &[]), "0.3333333333333333");
    assert_eq!(eval("{{addf 1.1 2.2 3.3}}", &[]), "6.6");
    assert_eq!(eval("{{mulf 1e-10 1e-10}}", &[]), "1e-20");
    assert_eq!(eval("{{slice \"abcdef\" 1 4}}", &[]), "bcd");
}

// obligation: D8-2
// obligation: R00-3
#[test]
fn go_template_differential_edge_regressions() {
    // Nested range else: `continue` escapes to enclosing range, `break` is caught by inner range
    // (exact Go text/template walkRange defer semantics).
    assert_eq!(
        eval(
            "{{ range $a := list 1 2 }}{{ range list }}{{ else }}{{ continue }}{{ end }}X{{ end }}",
            &[]
        ),
        ""
    );
    assert_eq!(
        eval(
            "{{ range $a := list 1 2 }}{{ range list }}{{ else }}{{ break }}{{ end }}X{{ end }}",
            &[]
        ),
        "XX"
    );

    // Range variable visible in else branch (bound to pipeline result)
    assert_eq!(
        eval("{{ range $x := list }}{{ else }}{{ $x }}{{ end }}", &[]),
        "[]"
    );
    assert_eq!(
        eval(
            "{{ range $k, $v := list }}{{ else }}{{ $k }}|{{ $v }}{{ end }}",
            &[]
        ),
        "[]|[]"
    );

    // Range over integer with 2 variables fails at execution time like Go text/template
    let bad_int_range = Template::compile(
        "{{ range $i, $v := 3 }}{{ $i }}{{ end }}",
        TemplateRuntime::default(),
    )
    .unwrap();
    assert!(
        bad_int_range
            .execute(&TemplateInput::default(), None)
            .is_err()
    );

    // Duplicate non-empty define/block fails at parse time; empty redefinition allowed
    let dup = Template::compile(
        "{{ block \"blk\" .a }}default{{ end }}{{ define \"blk\" }}override{{ end }}",
        TemplateRuntime::default(),
    );
    assert!(dup.is_err());
    assert_eq!(
        eval(
            "{{ define \"a\" }}   {{ end }}{{ define \"a\" }}x{{ end }}{{ template \"a\" }}",
            &[]
        ),
        "x"
    );

    // Zero time (0001-01-01) and year 0000 without i64 nanosecond overflow
    assert_eq!(
        eval(
            "{{ (toDate \"2006-01-02\" \"bad\").Format \"2006-01-02\" }}",
            &[]
        ),
        "0001-01-01"
    );
    assert_eq!(
        eval("{{ (toDate \"2006-01-02\" \"bad\").IsZero }}", &[]),
        "true"
    );
    assert_eq!(
        eval(
            "{{ (toDate \"15:04:05\" \"12:34:56\").Format \"2006-01-02 15:04:05\" }}",
            &[]
        ),
        "0000-01-01 12:34:56"
    );

    // js builtin escapes \n, \r, \t, \u2028, \u2029 identically to Go template.JSEscapeString
    assert_eq!(
        eval("{{ js \"a'b\\\"c<>&=\\n\" }}", &[]),
        r#"a\'b\"c\u003C\u003E\u0026\u003D\u000A"#
    );

    // urldecode on malformed escape followed by multi-byte UTF-8 must error, never panic
    let bad_url = Template::compile("{{ urldecode \"%aé\" }}", TemplateRuntime::default()).unwrap();
    assert!(bad_url.execute(&TemplateInput::default(), None).is_err());

    // humanizeTimestamp preserves subseconds
    assert_eq!(
        eval("{{ humanizeTimestamp 1700000000.5 }}", &[]),
        "2023-11-14 22:13:20.5 +0000 UTC"
    );
}

#[test]
fn to_date_in_zone_matches_go_parse_in_location_dst_gap_and_overlap() {
    // Europe/London (GMT 0 <-> BST +1)
    assert_eq!(
        eval(
            "{{ (toDateInZone \"2006-01-02 15:04:05\" \"Europe/London\" \"2026-03-29 01:30:00\").Unix }}",
            &[]
        ),
        "1774747800"
    );
    assert_eq!(
        eval(
            "{{ (toDateInZone \"2006-01-02 15:04:05\" \"Europe/London\" \"2026-10-25 01:30:00\").Unix }}",
            &[]
        ),
        "1792891800"
    );
    // America/New_York (EST -5 <-> EDT -4)
    assert_eq!(
        eval(
            "{{ (toDateInZone \"2006-01-02 15:04:05\" \"America/New_York\" \"2026-03-08 02:30:00\").Unix }}",
            &[]
        ),
        "1772951400"
    );
    assert_eq!(
        eval(
            "{{ (toDateInZone \"2006-01-02 15:04:05\" \"America/New_York\" \"2026-11-01 01:30:00\").Unix }}",
            &[]
        ),
        "1793511000"
    );
    // Australia/Lord_Howe (+10:30 <-> +11:00 half-hour DST)
    assert_eq!(
        eval(
            "{{ (toDateInZone \"2006-01-02 15:04:05\" \"Australia/Lord_Howe\" \"2026-10-04 02:15:00\").Unix }}",
            &[]
        ),
        "1791042300"
    );
    assert_eq!(
        eval(
            "{{ (toDateInZone \"2006-01-02 15:04:05\" \"Australia/Lord_Howe\" \"2026-04-05 01:45:00\").Unix }}",
            &[]
        ),
        "1775315700"
    );
    // Europe/Dublin (negative DST: GMT 0 <-> IST +1)
    assert_eq!(
        eval(
            "{{ (toDateInZone \"2006-01-02 15:04:05\" \"Europe/Dublin\" \"2026-03-29 01:30:00\").Unix }}",
            &[]
        ),
        "1774747800"
    );
    assert_eq!(
        eval(
            "{{ (toDateInZone \"2006-01-02 15:04:05\" \"Europe/Dublin\" \"2026-10-25 01:30:00\").Unix }}",
            &[]
        ),
        "1792891800"
    );
    // Pacific/Chatham (+12:45 <-> +13:45 quarter-hour offset DST)
    assert_eq!(
        eval(
            "{{ (toDateInZone \"2006-01-02 15:04:05\" \"Pacific/Chatham\" \"2026-09-27 03:00:00\").Unix }}",
            &[]
        ),
        "1790432100"
    );
    assert_eq!(
        eval(
            "{{ (toDateInZone \"2006-01-02 15:04:05\" \"Pacific/Chatham\" \"2026-04-05 03:00:00\").Unix }}",
            &[]
        ),
        "1775312100"
    );
    // America/St_Johns (-03:30 <-> -02:30 negative half-hour DST)
    assert_eq!(
        eval(
            "{{ (toDateInZone \"2006-01-02 15:04:05\" \"America/St_Johns\" \"2026-03-08 02:30:00\").Unix }}",
            &[]
        ),
        "1772946000"
    );
    assert_eq!(
        eval(
            "{{ (toDateInZone \"2006-01-02 15:04:05\" \"America/St_Johns\" \"2026-11-01 01:30:00\").Unix }}",
            &[]
        ),
        "1793505600"
    );
}

#[test]
fn printf_go124_handles_dynamic_star_width_prec_extra_badindex_and_prequote_truncation() {
    // Dynamic `*` width and precision mixed with `Value::Uint8`.
    assert_eq!(
        eval("{{ printf \"%*d %T\" 5 42 (index \"a\" 0) }}", &[]),
        "   42 uint8"
    );
    assert_eq!(
        eval(
            "{{ printf \"%*.*s %T\" 6 2 \"hello\" (index \"a\" 0) }}",
            &[]
        ),
        "    he uint8"
    );
    assert_eq!(
        eval("{{ printf \"%[2]*[1]d %[3]T\" 42 5 (index \"a\" 0) }}", &[]),
        "   42 uint8"
    );
    // Explicit index reuse with `#` flag before `[n]`.
    assert_eq!(
        eval("{{ printf \"%[1]T %[1]d %#[1]v\" (index \"a\" 0) }}", &[]),
        "uint8 97 0x61"
    );
    // Extra trailing arguments after `Value::Uint8` MUST emit `%!(EXTRA ...)`.
    assert_eq!(
        eval("{{ printf \"%T\" (index \"a\" 0) \"extra\" }}", &[]),
        "uint8%!(EXTRA string=extra)"
    );
    assert_eq!(
        eval("{{ printf \"%d\" 1 (index \"a\" 0) }}", &[]),
        "1%!(EXTRA uint8=97)"
    );
    // Out-of-range explicit argument index MUST emit BADINDEX (not MISSING) and suppress EXTRA.
    assert_eq!(
        eval("{{ printf \"%[99]T\" (index \"a\" 0) }}", &[]),
        "%!T(BADINDEX)"
    );
    assert_eq!(
        eval("{{ printf \"%[0]T\" (index \"a\" 0) }}", &[]),
        "%!T(BADINDEX)"
    );
    // Precision on `%q` truncates the input string BEFORE quoting (not the quoted output).
    assert_eq!(
        eval("{{ printf \"%.2q\" \"abc\u{10D70}\" }}", &[]),
        "\"ab\""
    );
    assert_eq!(
        eval("{{ printf \"%15q\" \"a\u{10D70}\" }}", &[]),
        "  \"a\\U00010d70\""
    );
    // `%#q` backquotes printable-for-backquote Unicode 16+ runes; `%+q` escapes to ASCII.
    assert_eq!(
        eval("{{ printf \"%#q\" \"a\u{10D70}\" }}", &[]),
        "`a\u{10D70}`"
    );
    assert_eq!(
        eval("{{ printf \"%+q\" \"a\u{10D70}\" }}", &[]),
        "\"a\\U00010d70\""
    );
}
