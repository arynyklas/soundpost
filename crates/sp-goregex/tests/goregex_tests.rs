// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

use sp_goregex::{
    Edition, ErrorCode, ExecuteScope, Limits, Mode, RegexError, compile, compile_label,
    compile_label_bytes, simple_fold, to_lower, to_upper,
};

// obligation: D8-2
// obligation: R00-3
#[test]
fn edition_unicode_categories_scripts_and_aliases() {
    // Kawi is Unicode 15.0: valid in all 3 editions
    for ed in [Edition::Go123, Edition::Go124, Edition::Go126] {
        assert!(compile(ed, r"\p{L}").unwrap().is_match("\u{11f04}"));
        assert!(compile(ed, r"\p{Kawi}").unwrap().is_match("\u{11f04}"));
        // Garay (Unicode 16) and Tai_Yo (Unicode 17) are NOT assigned in Go 1.23/1.24/1.26
        assert!(!compile(ed, r"\p{L}").unwrap().is_match("\u{10d50}"));
        assert!(compile(ed, r"\p{Garay}").is_err());
        assert!(compile(ed, r"\p{Tai_Yo}").is_err());
        assert!(compile(ed, r"\P{L}").unwrap().is_match("\u{10d50}"));
        // U+A7CB <-> U+0264 is Unicode 16/17: must NOT fold in Go 1.23/1.24/1.26
        assert!(!compile(ed, r"(?i)\x{a7cb}").unwrap().is_match("\u{0264}"));
        // Classic Unicode 15.0 folds work in all 3 editions
        assert!(compile(ed, "(?i)k").unwrap().is_match("K"));
        assert!(compile(ed, "(?i)s").unwrap().is_match("ſ"));
        assert!(compile(ed, "(?i)σ").unwrap().is_match("ς"));
    }

    // Go 1.23 & Go 1.24 reject Cn, LC, Letter, greek, Assigned, ASCII
    for ed in [Edition::Go123, Edition::Go124] {
        assert!(compile(ed, r"\p{Cn}").is_err());
        assert!(compile(ed, r"\p{LC}").is_err());
        assert!(compile(ed, r"\p{Letter}").is_err());
        assert!(compile(ed, r"\p{greek}").is_err());
        assert!(compile(ed, r"\p{Assigned}").is_err());
        assert!(compile(ed, r"\p{ASCII}").is_err());
        assert!(compile(ed, r"\p{Greek}").unwrap().is_match("σ"));
    }

    // Go 1.26 accepts Cn, LC, Letter, greek, Assigned, ASCII
    assert!(
        compile(Edition::Go126, r"\p{Cn}")
            .unwrap()
            .is_match("\u{10d50}")
    );
    assert!(
        !compile(Edition::Go126, r"\p{Cn}")
            .unwrap()
            .is_match("\u{11f04}")
    );
    assert!(compile(Edition::Go126, r"\p{LC}").unwrap().is_match("A"));
    assert!(
        compile(Edition::Go126, r"\p{Letter}")
            .unwrap()
            .is_match("\u{11f04}")
    );
    assert!(compile(Edition::Go126, r"\p{greek}").unwrap().is_match("σ"));
    assert!(
        !compile(Edition::Go126, r"\p{Assigned}")
            .unwrap()
            .is_match("\u{10d50}")
    );
    assert!(
        compile(Edition::Go126, r"\p{Assigned}")
            .unwrap()
            .is_match("\u{11f04}")
    );
    assert!(compile(Edition::Go126, r"\p{ASCII}").unwrap().is_match("A"));
    assert!(!compile(Edition::Go126, r"\p{ASCII}").unwrap().is_match("é"));
}

// obligation: D8-2
#[test]
fn re2_syntax_errors_anchors_captures_and_replacements() {
    // Unsupported Perl ops & limits
    assert!(matches!(
        compile(Edition::Go124, "(?=x)"),
        Err(RegexError::Syntax(e)) if e.code == ErrorCode::InvalidPerlOp
    ));
    assert!(matches!(
        compile(Edition::Go124, r"(x)\1"),
        Err(RegexError::Syntax(e)) if e.code == ErrorCode::InvalidEscape
    ));
    assert!(matches!(
        compile(Edition::Go124, "a{1001}"),
        Err(RegexError::Syntax(e)) if e.code == ErrorCode::InvalidRepeatSize
    ));
    assert!(
        compile(Edition::Go124, "a{1000}")
            .unwrap()
            .is_match(&"a".repeat(1000))
    );
    assert!(matches!(
        compile(Edition::Go124, "[z-a]"),
        Err(RegexError::Syntax(e)) if e.code == ErrorCode::InvalidCharRange
    ));

    // Search vs Label mode DotNL & anchoring
    let s = compile(Edition::Go124, "a.b").unwrap();
    assert!(!s.is_match("a\nb"));
    assert!(s.is_match("xaZby"));
    let l = compile_label(Edition::Go124, "a.b").unwrap();
    assert!(l.is_match("a\nb"));
    assert!(!l.is_match("xaZby"));
    let l_off = compile_label(Edition::Go124, "(?-s:a.b)").unwrap();
    assert!(!l_off.is_match("a\nb"));

    // Multiline & word boundaries (ASCII-only \b)
    assert!(
        compile(Edition::Go124, "(?m)^b$")
            .unwrap()
            .is_match("a\nb\nc")
    );
    assert!(!compile(Edition::Go124, "a$").unwrap().is_match("a\n"));
    assert!(compile(Edition::Go124, r"\b.").unwrap().is_match("é a"));

    // Leftmost-first captures & named replacement expansion
    let re = compile(Edition::Go124, r"(?P<word>a)(b)?").unwrap();
    assert_eq!(re.find_submatch_index("za"), Some(vec![1, 2, 1, 2, -1, -1]));
    assert_eq!(
        re.replace_all("a ab", "[${word}:$2:$0:$$]"),
        "[a::a:$] [a:b:ab:$]"
    );
    assert_eq!(re.replace_all_literal("a ab", "$1"), "$1 $1");

    // Leftmost-first alternation
    let alt = compile(Edition::Go124, "(a|ab)(b)?").unwrap();
    assert_eq!(alt.find_submatch_index("ab"), Some(vec![0, 2, 0, 1, 1, 2]));

    // Empty-match progression
    let empty_star = compile(Edition::Go124, "a*").unwrap();
    assert_eq!(
        empty_star.find_all_submatch_index("ba", -1),
        vec![vec![0, 0], vec![1, 2]]
    );
}

// obligation: D8-2
#[test]
fn promql_310_fold_quirk_and_invalid_utf8_literal_set() {
    // PromQL 3.1.0 (Go123) label fold_quirk: Kelvin U+212A (3 bytes) vs 'k' (1 byte)
    let re310 = compile_label(Edition::Go123, "(?i)k.*").unwrap();
    assert!(re310.has_fold_quirk());
    assert!(re310.is_match("Kfoo"));
    assert!(!re310.is_match("Kfoo")); // 3.1.0 byte-slice quirk!

    // PromQL 3.13.5 (Go126) has NO fold_quirk: Kelvin matches
    let re313 = compile_label(Edition::Go126, "(?i)k.*").unwrap();
    assert!(!re313.has_fold_quirk());
    assert!(re313.is_match("Kfoo"));

    // Invalid UTF-8 byte-level LiteralSet accepted in Go123 & Go126 label mode, rejected in Go124
    let raw_pat = b"foo|\xff\xfe|bar";
    let lit123 = compile_label_bytes(Edition::Go123, raw_pat).unwrap();
    assert!(lit123.is_literal_set());
    assert!(lit123.is_match_bytes(b"\xff\xfe"));
    assert!(!lit123.is_match_bytes(b"\xff"));

    let lit126 = compile_label_bytes(Edition::Go126, raw_pat).unwrap();
    assert!(lit126.is_literal_set());
    assert!(lit126.is_match_bytes(b"\xff\xfe"));

    assert!(compile_label_bytes(Edition::Go124, raw_pat).is_err());

    // Invalid UTF-8 input bytes decode 1 byte at a time as U+FFFD
    let dot = compile(Edition::Go124, "^..$").unwrap();
    assert!(dot.is_match_bytes(b"\xff\xfe"));
    let repl = compile(Edition::Go124, "\u{FFFD}").unwrap();
    assert_eq!(repl.find_submatch_index_bytes(b"\xffx"), Some(vec![0, 1]));
}

// obligation: D8-2
#[test]
fn execute_scope_enforces_cache_work_and_cancellation() {
    let mut scope = ExecuteScope::new(
        Edition::Go124,
        Limits {
            cache_entries: 2,
            cache_pattern_bytes: 64,
            program_units: 1000,
            pattern_bytes: 32,
            input_bytes: 64,
            work: 50_000,
            matches: 10,
            output_bytes: 256,
        },
    )
    .unwrap();

    let r1 = scope.compile("a+", Mode::Search, None).unwrap();
    let r1_cached = scope.compile("a+", Mode::Search, None).unwrap();
    assert_eq!(scope.cache_len(), 1);
    assert!(scope.is_match(&r1_cached, "baaa", None).unwrap());

    let _r2 = scope.compile("b+", Mode::Search, None).unwrap();
    assert_eq!(scope.cache_len(), 2);
    // 3rd distinct pattern exceeds cache_entries=2
    assert_eq!(
        scope.compile("c+", Mode::Search, None).unwrap_err(),
        RegexError::BudgetExceeded
    );

    // Wrong scope rejected
    let other_re = compile(Edition::Go124, "a+").unwrap();
    assert_eq!(
        scope.is_match(&other_re, "aaa", None).unwrap_err(),
        RegexError::WrongScope
    );

    // External cancellation fails closed
    let cancelled = || true;
    assert_eq!(
        scope.is_match(&r1, "aaa", Some(&cancelled)).unwrap_err(),
        RegexError::Cancelled
    );

    // Scope-level cancel fails closed
    scope.cancel();
    assert_eq!(
        scope.is_match(&r1, "aaa", None).unwrap_err(),
        RegexError::Cancelled
    );

    // Unicode case helpers
    assert_eq!(to_upper(Edition::Go124, "abcß"), "ABCß");
    assert_eq!(to_lower(Edition::Go124, "ABCΣ"), "abcσ");
    assert_eq!(simple_fold(Edition::Go124, 'k' as u32), 0x212A);
}

// obligation: D8-2
// obligation: R00-3
#[test]
fn differential_regression_edge_cases() {
    // Quantifier on multi-char literal applies only to the final rune (`ab?` != `(?:ab)?`)
    let abq = compile(Edition::Go124, "^ab?$").unwrap();
    assert!(abq.is_match("a"));
    assert!(abq.is_match("ab"));
    assert!(!abq.is_match(""));

    // Parenthesized repeat inside quantifier (`(?:bb?)?` generated by simplify of `b{0,2}`)
    let lbl = compile_label(Edition::Go124, ".+?|b{0,2}").unwrap();
    assert!(lbl.is_match("bb"));
    assert!(lbl.is_match(""));
    assert!(lbl.is_match("xyz"));

    // Empty-anchor alternation finds both \A at 0 and $ at len(input)
    let anc = compile(Edition::Go124, r"\A|$").unwrap();
    assert_eq!(
        anc.find_all_submatch_index("ab", -1),
        vec![vec![0, 0], vec![2, 2]]
    );
    assert_eq!(anc.replace_all("ab", "x"), "xabx");

    // Go 1.26 Search (stdsyntax) accepts aliases/ASCII/Assigned; Label (forksyntax) rejects them
    assert!(compile(Edition::Go126, r"\p{Letter}").is_ok());
    assert!(compile_label(Edition::Go126, r"\p{Letter}").is_err());
    assert!(compile(Edition::Go126, r"\p{ASCII}").is_ok());
    assert!(compile_label(Edition::Go126, r"\p{ASCII}").is_err());
    assert!(compile_label(Edition::Go126, r"\p{Cn}").is_ok());
    assert!(compile_label(Edition::Go126, r"\p{LC}").is_ok());

    // Inline flag persistence across `|` alternation: (?m)^|$ applies (?m) to both branches
    let ml = compile(Edition::Go124, "(?m)^|$").unwrap();
    assert_eq!(
        ml.find_all_submatch_index("a\nb\n", -1),
        vec![vec![0, 0], vec![1, 1], vec![2, 2], vec![3, 3], vec![4, 4]]
    );
    let ci = compile(Edition::Go124, "(?i)foo|bar").unwrap();
    assert!(ci.is_match("BAR"));

    // Nullable star priority (golang.org/issue/46123): (|a)* matches empty first
    let ns = compile(Edition::Go124, "(|a)*").unwrap();
    assert_eq!(ns.find_submatch_index("a"), Some(vec![0, 0, 0, 0]));
    assert_eq!(
        ns.find_all_submatch_index("a", -1),
        vec![vec![0, 0, 0, 0], vec![1, 1, 1, 1]]
    );

    // Unicode alphanumeric identifier scanning in Expand ($1é is name "1é", not group 1 + "é")
    let exp = compile(Edition::Go124, "(?P<n>a)(b)").unwrap();
    assert_eq!(exp.replace_all("ab", "$1é|${1}é"), "|aé");

    // OnePass regex respects cancellation
    let mut scope = ExecuteScope::new(Edition::Go124, Limits::default()).unwrap();
    let onepass = scope.compile("abcdef", Mode::Search, None).unwrap();
    let cancelled = || true;
    assert_eq!(
        scope
            .is_match(&onepass, "abcdef", Some(&cancelled))
            .unwrap_err(),
        RegexError::Cancelled
    );

    // LiteralSet subexp_names matches Go literalEngine ([""])
    let lit = compile_label_bytes(Edition::Go123, b"foo|\xff").unwrap();
    assert_eq!(lit.subexp_names(), &[String::new()]);
}

#[test]
fn nested_repeat_product_enforces_go_repeat_is_valid_1000_bound() {
    for ed in [Edition::Go123, Edition::Go124, Edition::Go126] {
        // Exact boundary: 10*10*10 == 1000 is allowed, 10*10*10*2 == 2000 is rejected.
        assert!(compile(ed, "((a{10}){10}){10}").is_ok());
        assert!(compile(ed, "(a{500}){2}").is_ok());
        assert!(compile(ed, "(a{1000}){1}").is_ok());
        assert!(compile(ed, "(a{1000}){0}").is_ok());
        assert!(compile(ed, "((a{1000}){0}){1000}").is_ok());
        assert!(compile(ed, "(a{500}|b{500}){2}").is_ok());
        assert!(compile(ed, "(a{1000})*").is_ok());
        assert!(compile_label(ed, "(a{10}){100}").is_ok());

        for bad in [
            "(a{1000}){1000}",
            "(a{501}){2}",
            "(a{500}|b{501}){2}",
            "((a{10}){10}){11}",
            "(a{100,}){11}",
            "(?:a{32}){32}",
            "(a{1000}){2}?",
            "((a{1000})*){2}",
            "((a{1000})+){2}",
            "((a{1000})?){2}",
        ] {
            let err = compile(ed, bad).unwrap_err();
            assert!(
                matches!(
                    err,
                    RegexError::Syntax(ref s) if s.code == sp_goregex::ErrorCode::InvalidRepeatSize
                ),
                "expected InvalidRepeatSize for {bad} in {ed:?}, got {err:?}"
            );
            let lerr = compile_label(ed, bad).unwrap_err();
            assert!(
                matches!(
                    lerr,
                    RegexError::Syntax(ref s) if s.code == sp_goregex::ErrorCode::InvalidRepeatSize
                ),
                "expected InvalidRepeatSize for label {bad} in {ed:?}, got {lerr:?}"
            );
        }
    }
}

// obligation: D8-2
#[test]
fn differential_1m_fuzz_regressions() {
    for ed in [Edition::Go123, Edition::Go124, Edition::Go126] {
        // 1. (?i)\w and (?i)\W fold ASCII letters to Unicode fold equivalents (ſ U+017F, K U+212A)
        let w_ci = compile(ed, r"(?i)\w").unwrap();
        assert!(w_ci.is_match("ſ"));
        assert!(w_ci.is_match("K"));
        assert!(w_ci.is_match("s"));

        let nw_ci = compile(ed, r"(?i)\W").unwrap();
        assert!(!nw_ci.is_match("ſ"));
        assert!(!nw_ci.is_match("K"));
        assert!(nw_ci.is_match("!"));

        let w_cls = compile(ed, r"(?i)[\w]").unwrap();
        assert!(w_cls.is_match("ſ"));
        assert!(w_cls.is_match("K"));

        let nw_cls = compile(ed, r"(?i)[\W]").unwrap();
        assert!(!nw_cls.is_match("ſ"));
        assert!(!nw_cls.is_match("K"));

        // 2. Duplicate named capture groups resolve to the first group with that name that matched
        let dup = compile(ed, r"(?P<g0>a)|(?P<g0>b)|(?P<g0>c)").unwrap();
        assert_eq!(dup.replace_all("a", "$g0"), "a");
        assert_eq!(dup.replace_all("b", "$g0"), "b");
        assert_eq!(dup.replace_all("c", "${g0}"), "c");

        let dup_both = compile(ed, r"(?P<g0>a)(?P<g0>b)").unwrap();
        assert_eq!(dup_both.replace_all("ab", "$g0"), "a");

        // 3. Negated POSIX classes under (?i) fold before negation (without redundant post-negation refold)
        let nlower = compile(ed, "(?i)[[:^lower:]]").unwrap();
        assert!(!nlower.is_match("a"));
        assert!(!nlower.is_match("A"));
        assert!(!nlower.is_match("ſ"));
        assert!(!nlower.is_match("K"));
        assert!(nlower.is_match("0"));
        assert!(nlower.is_match("α"));

        let nascii = compile(ed, "(?i)[[:^ascii:]]").unwrap();
        assert!(!nascii.is_match("a"));
        assert!(!nascii.is_match("ſ"));
        assert!(!nascii.is_match("K"));
        assert!(nascii.is_match("α"));
        assert!(nascii.is_match("中"));
    }
}
