//! Label lists: sorted, unique names, and at storage level a missing list is not an empty one (C01-7).

use sp_model::{Code, Label, LabelSet, Labels};

fn label(name: &str, value: &str) -> Label {
    Label {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

// obligation: C01-7
#[test]
fn label_lists_are_sorted_with_unique_names() {
    let sorted =
        Labels::new(vec![label("a", "1"), label("b", ""), label("c", "3")]).expect("sorted");
    assert_eq!(sorted.as_slice().len(), 3);
    assert_eq!(sorted.as_slice()[1].name, "b");
    assert_eq!(sorted.as_slice()[1].value, "");
    assert!(
        Labels::new(Vec::new())
            .expect("empty is a list")
            .as_slice()
            .is_empty()
    );

    // out of order, repeated, and equal names with different values are refused whole
    for bad in [
        vec![label("b", "1"), label("a", "2")],
        vec![label("a", "1"), label("a", "1")],
        vec![label("a", "1"), label("a", "2")],
        vec![label("a", "1"), label("c", "x"), label("b", "y")],
    ] {
        let err = Labels::new(bad).expect_err("not sorted and unique");
        assert_eq!(err.code(), Code::Invalid);
        assert_eq!(err.detail(), "labels");
    }

    // names sort by their UTF-8 bytes: upper case before lower case, U+00E9 before U+E000 before U+10000
    let by_bytes = Labels::new(vec![
        label("Z", ""),
        label("a", ""),
        label("\u{e9}", ""),
        label("\u{e000}", ""),
        label("\u{10000}", ""),
    ])
    .expect("byte order");
    assert_eq!(by_bytes.as_slice().len(), 5);
    assert!(Labels::new(vec![label("a", ""), label("Z", "")]).is_err());
    assert!(Labels::new(vec![label("\u{10000}", ""), label("\u{e000}", "")]).is_err());

    // `from_unsorted` is the constructor for input that is a set: it sorts, and still refuses a repeated name
    let made = Labels::from_unsorted(vec![label("b", "2"), label("a", "1")]).expect("sorts");
    assert_eq!(
        made,
        Labels::new(vec![label("a", "1"), label("b", "2")]).expect("sorted")
    );
    assert!(Labels::from_unsorted(vec![label("a", "1"), label("a", "2")]).is_err());
}

// obligation: C01-7
#[test]
fn a_missing_label_list_stays_distinct_from_a_present_empty_one_in_storage() {
    let missing = LabelSet::Missing;
    let empty = LabelSet::Present(Labels::new(Vec::new()).expect("empty"));
    assert_ne!(missing, empty);
    assert_ne!(missing.encode(), empty.encode());
    // by hand: a tag byte (0 missing, 1 present), then for a present list a big-endian u32 count and per label two
    // big-endian u32 length-prefixed byte strings, name then value
    assert_eq!(missing.encode(), vec![0x00]);
    assert_eq!(empty.encode(), vec![0x01, 0, 0, 0, 0]);
    assert_eq!(LabelSet::decode(&[0x00]), Ok(LabelSet::Missing));
    assert_eq!(LabelSet::decode(&[0x01, 0, 0, 0, 0]), Ok(empty.clone()));

    // one present label whose value is empty is not an empty list either
    let one = LabelSet::Present(Labels::new(vec![label("k", "")]).expect("one"));
    assert_eq!(
        one.encode(),
        vec![0x01, 0, 0, 0, 1, 0, 0, 0, 1, b'k', 0, 0, 0, 0]
    );
    for set in [missing, empty, one] {
        assert_eq!(LabelSet::decode(&set.encode()), Ok(set));
    }

    let two =
        LabelSet::Present(Labels::new(vec![label("a", "xy"), label("b", "\u{e9}")]).expect("two"));
    assert_eq!(
        two.encode(),
        vec![
            0x01, 0, 0, 0, 2, //
            0, 0, 0, 1, b'a', 0, 0, 0, 2, b'x', b'y', //
            0, 0, 0, 1, b'b', 0, 0, 0, 2, 0xc3, 0xa9,
        ]
    );
    assert_eq!(LabelSet::decode(&two.encode()), Ok(two));
}

// obligation: C01-7
#[test]
fn stored_bytes_that_break_the_label_rules_are_refused() {
    let bad: [&[u8]; 10] = [
        &[],                                   // nothing
        &[0x02],                               // unknown tag
        &[0x00, 0x00],                         // trailing bytes after missing
        &[0x01, 0, 0, 0],                      // short count
        &[0x01, 0, 0, 0, 1],                   // count without a label
        &[0x01, 0, 0, 0, 1, 0, 0, 0, 5, b'k'], // name longer than the input
        &[0x01, 0, 0, 0, 0, 0xff],             // trailing bytes
        &[
            0x01, 0, 0, 0, 2, 0, 0, 0, 1, b'b', 0, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 0, 0,
        ], // b before a
        &[
            0x01, 0, 0, 0, 2, 0, 0, 0, 1, b'a', 0, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 0, 0,
        ], // a twice
        &[0x01, 0, 0, 0, 1, 0, 0, 0, 1, 0xff, 0, 0, 0, 0], // a name that is not UTF-8
    ];
    for raw in bad {
        let err = LabelSet::decode(raw).expect_err("refused");
        assert_eq!(err.code(), Code::Invalid, "{raw:?}");
        assert_eq!(err.detail(), "labels", "{raw:?}");
    }
}
