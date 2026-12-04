// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Tests for the pinned deterministic IANA timezone database (`O68-1`).

use sp_model::timezone::{
    DATASET_SHA256, LocalResolution, TimezoneError, Zone, ZoneDb, dataset_digest,
};

// obligation: O68-1
#[test]
fn pinned_zoneinfo_zip_matches_locked_sha256_and_never_uses_host_fallback() {
    assert_eq!(dataset_digest(), DATASET_SHA256);
    let db = ZoneDb::global();
    assert_eq!(db.dataset_digest(), DATASET_SHA256);
    assert!(
        db.len() >= 500,
        "expected full Go 1.24.5 IANA database, got {} entries",
        db.len()
    );

    // "" and "UTC" always resolve to UTC with zero offset and no DST.
    for name in ["", "UTC"] {
        let z = Zone::load(name).expect("UTC must load");
        assert_eq!(z.offset_at(0), (0, false, "UTC"));
        assert_eq!(z.offset_at(1_767_243_600), (0, false, "UTC"));
        assert_eq!(
            z.resolve_local(2026, 3, 8, 2, 30, 0).expect("UTC unique"),
            LocalResolution::Unique(1_772_937_000)
        );
    }

    // Host aliases, path traversal, absolute paths, and unknown names must all fail closed.
    for bad in [
        "Local",
        "../UTC",
        "America/../UTC",
        "/etc/localtime",
        "/usr/share/zoneinfo/UTC",
        "Not/A_Zone",
    ] {
        assert_eq!(
            Zone::load(bad),
            Err(TimezoneError::UnknownZone(bad.to_owned())),
            "host fallback or unexpected result for {bad:?}"
        );
    }
}

// obligation: O68-1
#[test]
fn pinned_offsets_for_key_zones_match_go124_dataset() {
    // Matches third_party/timezone/go124/load_test.go pinned epoch assertions.
    let ny = Zone::load("America/New_York").expect("America/New_York");
    assert_eq!(
        ny.resolve_local(2026, 1, 1, 0, 0, 0).expect("NY winter"),
        LocalResolution::Unique(1_767_243_600)
    );
    assert_eq!(ny.offset_at(1_767_243_600), (-18_000, false, "EST"));

    assert_eq!(
        ny.resolve_local(2026, 7, 1, 0, 0, 0).expect("NY summer"),
        LocalResolution::Unique(1_782_878_400)
    );
    assert_eq!(ny.offset_at(1_782_878_400), (-14_400, true, "EDT"));

    // Europe/Berlin: CET (+1h) in winter, CEST (+2h) in summer.
    let berlin = Zone::load("Europe/Berlin").expect("Europe/Berlin");
    assert_eq!(berlin.offset_at(1_767_225_600), (3_600, false, "CET"));
    assert_eq!(berlin.offset_at(1_782_864_000), (7_200, true, "CEST"));

    // Asia/Almaty: UTC+5 permanent since 2024-03-01 (TZif v2/v3 with `<+05>-5` POSIX footer).
    let almaty = Zone::load("Asia/Almaty").expect("Asia/Almaty");
    assert_eq!(almaty.offset_at(1_767_225_600), (18_000, false, "+05"));
    assert_eq!(almaty.offset_at(1_782_864_000), (18_000, false, "+05"));
    assert_eq!(almaty.offset_at(2_524_608_000), (18_000, false, "+05"));

    // Asia/Tokyo: permanent JST (+9h).
    let tokyo = Zone::load("Asia/Tokyo").expect("Asia/Tokyo");
    assert_eq!(tokyo.offset_at(1_767_225_600), (32_400, false, "JST"));
    assert_eq!(tokyo.offset_at(1_782_864_000), (32_400, false, "JST"));
    assert_eq!(tokyo.offset_at(2_524_608_000), (32_400, false, "JST"));

    // Southern Hemisphere: Australia/Sydney (AEDT +11h in Jan, AEST +10h in Jul, including 2050 POSIX footer).
    let sydney = Zone::load("Australia/Sydney").expect("Australia/Sydney");
    assert_eq!(sydney.offset_at(1_767_225_600), (39_600, true, "AEDT"));
    assert_eq!(sydney.offset_at(1_782_864_000), (36_000, false, "AEST"));
    assert_eq!(sydney.offset_at(2_524_608_000), (39_600, true, "AEDT"));
    assert_eq!(sydney.offset_at(2_540_246_400), (36_000, false, "AEST"));

    // Negative DST (IANA vanguard/main): Europe/Dublin uses IST (+1h, is_dst=false) in summer
    // and GMT (+0h, is_dst=true) in winter across both TZif transitions (2026) and POSIX footer (2050).
    let dublin = Zone::load("Europe/Dublin").expect("Europe/Dublin");
    assert_eq!(dublin.offset_at(1_767_225_600), (0, true, "GMT"));
    assert_eq!(dublin.offset_at(1_782_864_000), (3_600, false, "IST"));
    assert_eq!(dublin.offset_at(2_524_608_000), (0, true, "GMT"));
    assert_eq!(dublin.offset_at(2_540_246_400), (3_600, false, "IST"));
}

// obligation: O68-1
#[test]
fn dst_spring_forward_gap_and_fall_back_fold_resolution() {
    // America/New_York 2026:
    // Spring-forward: 2026-03-08 02:00:00 EST (-5h) -> 03:00:00 EDT (-4h) at 2026-03-08T07:00:00Z = 1772953200.
    let ny = Zone::load("America/New_York").expect("America/New_York");
    let ny_spring_utc = 1_772_953_200i64;
    assert_eq!(ny.offset_at(ny_spring_utc - 1), (-18_000, false, "EST"));
    assert_eq!(ny.offset_at(ny_spring_utc), (-14_400, true, "EDT"));

    assert_eq!(
        ny.resolve_local(2026, 3, 8, 1, 59, 59).expect("before gap"),
        LocalResolution::Unique(ny_spring_utc - 1)
    );
    for (h, m, s) in [(2, 0, 0), (2, 30, 0), (2, 59, 59)] {
        assert_eq!(
            ny.resolve_local(2026, 3, 8, h, m, s).expect("inside gap"),
            LocalResolution::Gap {
                before_offset: -18_000,
                after_offset: -14_400,
                next_valid_unix_secs: ny_spring_utc,
            },
            "NY spring gap at {h:02}:{m:02}:{s:02}"
        );
    }
    assert_eq!(
        ny.resolve_local(2026, 3, 8, 3, 0, 0).expect("after gap"),
        LocalResolution::Unique(ny_spring_utc)
    );

    // Fall-back: 2026-11-01 02:00:00 EDT (-4h) -> 01:00:00 EST (-5h) at 2026-11-01T06:00:00Z = 1793512800.
    let ny_fall_utc = 1_793_512_800i64;
    assert_eq!(ny.offset_at(ny_fall_utc - 1), (-14_400, true, "EDT"));
    assert_eq!(ny.offset_at(ny_fall_utc), (-18_000, false, "EST"));

    assert_eq!(
        ny.resolve_local(2026, 11, 1, 0, 59, 59)
            .expect("before fold"),
        LocalResolution::Unique(ny_fall_utc - 3_601)
    );
    assert_eq!(
        ny.resolve_local(2026, 11, 1, 1, 0, 0).expect("fold start"),
        LocalResolution::Ambiguous {
            fold0: ny_fall_utc - 3_600,
            fold1: ny_fall_utc,
        }
    );
    assert_eq!(
        ny.resolve_local(2026, 11, 1, 1, 30, 0).expect("fold mid"),
        LocalResolution::Ambiguous {
            fold0: ny_fall_utc - 1_800,
            fold1: ny_fall_utc + 1_800,
        }
    );
    assert_eq!(
        ny.resolve_local(2026, 11, 1, 1, 59, 59).expect("fold end"),
        LocalResolution::Ambiguous {
            fold0: ny_fall_utc - 1,
            fold1: ny_fall_utc + 3_599,
        }
    );
    assert_eq!(
        ny.resolve_local(2026, 11, 1, 2, 0, 0).expect("after fold"),
        LocalResolution::Unique(ny_fall_utc + 3_600)
    );

    // Europe/Berlin 2026:
    // Spring-forward: 2026-03-29 02:00 CET (+1h) -> 03:00 CEST (+2h) at 2026-03-29T01:00:00Z = 1774746000.
    let berlin = Zone::load("Europe/Berlin").expect("Europe/Berlin");
    let de_spring_utc = 1_774_746_000i64;
    assert_eq!(
        berlin
            .resolve_local(2026, 3, 29, 2, 30, 0)
            .expect("Berlin gap"),
        LocalResolution::Gap {
            before_offset: 3_600,
            after_offset: 7_200,
            next_valid_unix_secs: de_spring_utc,
        }
    );

    // Fall-back: 2026-10-25 03:00 CEST (+2h) -> 02:00 CET (+1h) at 2026-10-25T01:00:00Z = 1792890000.
    let de_fall_utc = 1_792_890_000i64;
    assert_eq!(
        berlin
            .resolve_local(2026, 10, 25, 2, 30, 0)
            .expect("Berlin fold"),
        LocalResolution::Ambiguous {
            fold0: de_fall_utc - 1_800,
            fold1: de_fall_utc + 1_800,
        }
    );

    // Far-future year 2050 (resolved via POSIX TZ footer):
    // 2050-03-13 is the 2nd Sunday of March (America/New_York spring forward at 02:00 EST -> 03:00 EDT).
    assert!(matches!(
        ny.resolve_local(2050, 3, 13, 2, 30, 0).expect("2050 gap"),
        LocalResolution::Gap {
            before_offset: -18_000,
            after_offset: -14_400,
            ..
        }
    ));
    // 2050-11-06 is the 1st Sunday of November (America/New_York fall back at 02:00 EDT -> 01:00 EST).
    assert!(matches!(
        ny.resolve_local(2050, 11, 6, 1, 30, 0).expect("2050 fold"),
        LocalResolution::Ambiguous { fold0, fold1 } if fold1 - fold0 == 3_600
    ));
}

// obligation: O68-1
#[test]
fn invalid_dates_are_rejected_and_all_embedded_iana_zones_parse_cleanly() {
    let utc = Zone::load("UTC").expect("UTC");
    for bad in [
        (2026, 0, 1, 0, 0, 0),
        (2026, 13, 1, 0, 0, 0),
        (2026, 2, 29, 0, 0, 0), // 2026 is not a leap year
        (2026, 4, 31, 0, 0, 0),
        (2026, 1, 0, 0, 0, 0),
        (2026, 1, 1, 24, 0, 0),
        (2026, 1, 1, 0, 60, 0),
        (2026, 1, 1, 0, 0, 60),
    ] {
        assert_eq!(
            utc.resolve_local(bad.0, bad.1, bad.2, bad.3, bad.4, bad.5),
            Err(TimezoneError::InvalidDateTime),
            "expected InvalidDateTime for {bad:?}"
        );
    }
    // 2024 is a leap year.
    assert_eq!(
        utc.resolve_local(2024, 2, 29, 12, 0, 0)
            .expect("2024 leap day"),
        LocalResolution::Unique(1_709_208_000)
    );

    // Every zone inside the pinned Go 1.24.5 archive must parse and evaluate cleanly across
    // historical (1970), current (2026), and POSIX-footer future (2050) timestamps.
    let db = ZoneDb::global();
    let mut count = 0usize;
    for name in db.zone_names() {
        let z = db
            .load(name)
            .unwrap_or_else(|e| panic!("failed to parse pinned zone {name}: {e}"));
        for ts in [0i64, 1_767_225_600, 1_782_864_000, 2_524_608_000] {
            let (off, _, abbrev) = z.offset_at(ts);
            assert!(
                (-86_400..=86_400).contains(&off),
                "implausible offset {off} for {name} at {ts}"
            );
            assert!(!abbrev.is_empty(), "empty abbrev for {name} at {ts}");
        }
        count += 1;
    }
    assert_eq!(count, db.len());
}

// obligation: O68-1
#[test]
fn tzif_v1_payload_parses_deterministically() {
    // Minimal valid RFC 8536 TZif v1 blob: 1 transition at t=1000 switching STD (+0) -> DST (+3600).
    let mut blob = Vec::new();
    blob.extend_from_slice(b"TZif");
    blob.push(0); // version 1
    blob.extend_from_slice(&[0u8; 15]); // reserved
    blob.extend_from_slice(&0u32.to_be_bytes()); // isutcnt
    blob.extend_from_slice(&0u32.to_be_bytes()); // isstdcnt
    blob.extend_from_slice(&0u32.to_be_bytes()); // leapcnt
    blob.extend_from_slice(&1u32.to_be_bytes()); // timecnt = 1
    blob.extend_from_slice(&2u32.to_be_bytes()); // typecnt = 2
    blob.extend_from_slice(&8u32.to_be_bytes()); // charcnt = 8 ("STD\0DST\0")
    blob.extend_from_slice(&1000i32.to_be_bytes()); // transition time
    blob.push(1); // transition -> type 1 (DST)
    // type 0: offset 0, isdst 0, desig 0 ("STD")
    blob.extend_from_slice(&0i32.to_be_bytes());
    blob.push(0);
    blob.push(0);
    // type 1: offset 3600, isdst 1, desig 4 ("DST")
    blob.extend_from_slice(&3600i32.to_be_bytes());
    blob.push(1);
    blob.push(4);
    blob.extend_from_slice(b"STD\0DST\0");

    let z = Zone::from_tzif("Test/V1", &blob).expect("TZif v1 parse");
    assert_eq!(z.name(), "Test/V1");
    assert_eq!(z.offset_at(999), (0, false, "STD"));
    assert_eq!(z.offset_at(1000), (3600, true, "DST"));
    assert_eq!(
        z.resolve_local(1970, 1, 1, 0, 30, 0).expect("v1 gap"),
        LocalResolution::Gap {
            before_offset: 0,
            after_offset: 3600,
            next_valid_unix_secs: 1000,
        }
    );
}

// obligation: O68-1
#[test]
fn deflated_zip_entry_parses_and_malformed_inputs_fail_closed() {
    use flate2::{Compression, Crc, write::DeflateEncoder};
    use std::io::Write as _;

    // Minimal valid TZif v1 payload: permanent +05:30 ("IST").
    let mut tzif = Vec::new();
    tzif.extend_from_slice(b"TZif");
    tzif.push(0);
    tzif.extend_from_slice(&[0u8; 15]);
    tzif.extend_from_slice(&0u32.to_be_bytes());
    tzif.extend_from_slice(&0u32.to_be_bytes());
    tzif.extend_from_slice(&0u32.to_be_bytes());
    tzif.extend_from_slice(&0u32.to_be_bytes());
    tzif.extend_from_slice(&1u32.to_be_bytes());
    tzif.extend_from_slice(&4u32.to_be_bytes());
    tzif.extend_from_slice(&19_800i32.to_be_bytes());
    tzif.push(0);
    tzif.push(0);
    tzif.extend_from_slice(b"IST\0");

    let mut crc = Crc::new();
    crc.update(&tzif);
    let crc32 = crc.sum();

    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&tzif).expect("deflate write");
    let compressed = enc.finish().expect("deflate finish");
    let name = b"Test/Deflated";

    // Build a valid single-entry ZIP archive using method 8 (deflate).
    let mut zip = Vec::new();
    // Local file header
    zip.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes()); // version needed
    zip.extend_from_slice(&0u16.to_le_bytes()); // flags
    zip.extend_from_slice(&8u16.to_le_bytes()); // method = deflate
    zip.extend_from_slice(&0u16.to_le_bytes()); // mod time
    zip.extend_from_slice(&0u16.to_le_bytes()); // mod date
    zip.extend_from_slice(&crc32.to_le_bytes()); // crc32
    zip.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(tzif.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
    zip.extend_from_slice(name);
    zip.extend_from_slice(&compressed);

    let cd_offset = zip.len() as u32;
    // Central directory header
    zip.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&8u16.to_le_bytes()); // method = deflate
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&crc32.to_le_bytes());
    zip.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(tzif.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    zip.extend_from_slice(name);
    let cd_size = zip.len() as u32 - cd_offset;

    // End of central directory
    zip.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());

    let mut bad_crc_zip = zip.clone();
    let cd_crc_off = cd_offset as usize + 16;
    bad_crc_zip[cd_crc_off] ^= 0xff;

    let leaked: &'static [u8] = Box::leak(zip.into_boxed_slice());
    let db = ZoneDb::from_zip_bytes(leaked).expect("deflated zip must index");
    let z = db.load("Test/Deflated").expect("deflated zone must load");
    assert_eq!(z.offset_at(1_767_225_600), (19_800, false, "IST"));

    // Corrupted CRC32 must fail closed.
    let leaked_bad: &'static [u8] = Box::leak(bad_crc_zip.into_boxed_slice());
    let bad_db = ZoneDb::from_zip_bytes(leaked_bad).expect("index succeeds before extraction");
    assert_eq!(
        bad_db.load("Test/Deflated"),
        Err(TimezoneError::InvalidDataset("zip crc32 mismatch"))
    );

    // Malformed ZIP and malformed TZif inputs must fail closed with InvalidDataset.
    assert!(matches!(
        ZoneDb::from_zip_bytes(b"not a zip"),
        Err(TimezoneError::InvalidDataset(_))
    ));
    assert!(matches!(
        Zone::from_tzif("Bad", b"not a tzif"),
        Err(TimezoneError::InvalidDataset(_))
    ));
}

fn make_tzif_v2_with_footer(footer: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    for _ in 0..2 {
        b.extend_from_slice(b"TZif2");
        b.extend_from_slice(&[0u8; 15]);
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&4u32.to_be_bytes());
        b.extend_from_slice(&0i32.to_be_bytes());
        b.push(0);
        b.push(0);
        b.extend_from_slice(b"UTC\0");
    }
    b.extend_from_slice(footer);
    b
}

// obligation: O68-1
#[test]
fn extreme_timestamps_permanent_dst_julian_rules_and_exotic_zones_are_handled_safely() {
    // 1. Extreme i64::MIN / i64::MAX timestamps must never panic on TZif or POSIX-footer zones.
    let ny = Zone::load("America/New_York").expect("America/New_York");
    let _ = ny.offset_at(i64::MIN);
    let _ = ny.offset_at(i64::MAX);
    let footer_only = Zone::from_tzif(
        "Test/FooterOnly",
        &make_tzif_v2_with_footer(b"\nEST5EDT,M3.2.0,M11.1.0\n"),
    )
    .expect("valid POSIX footer");
    let _ = footer_only.offset_at(i64::MIN);
    let _ = footer_only.offset_at(i64::MAX);

    // 2. Malformed footers (1-byte newline, overflowing hours, out-of-range UTC offsets) fail closed.
    for bad_footer in [
        b"\n".as_slice(),
        b"\nSTD9999999999999999\n",
        b"\nEST5EDT,M3.2.0/9999999999999999,M11.1.0\n",
        b"\nBIG72\n",
        b"\nEST5EDT,M3.2.0/168,M11.1.0\n",
    ] {
        assert!(
            matches!(
                Zone::from_tzif("Test/BadFooter", &make_tzif_v2_with_footer(bad_footer)),
                Err(TimezoneError::InvalidDataset(_))
            ),
            "expected InvalidDataset for footer {:?}",
            String::from_utf8_lossy(bad_footer)
        );
    }

    // 3. Permanent / overlapping DST (RFC 8536 §3.3.1: 0/0,J365/25, J1/0,J365/25, 0/0,J365/26).
    for perm in [
        b"\nEST5EDT,0/0,J365/25\n".as_slice(),
        b"\nEST5EDT,J1/0,J365/25\n",
        b"\nEST5EDT,0/0,J365/26\n",
    ] {
        let z = Zone::from_tzif("Test/PermDst", &make_tzif_v2_with_footer(perm))
            .expect("permanent DST must parse");
        for ts in [
            1_735_689_599i64, // 2024-12-31T23:59:59Z (leap year)
            1_767_225_600,    // 2026-01-01T00:00:00Z
            1_767_243_600,    // 2026-01-01T05:00:00Z
            1_767_250_800,    // 2026-01-01T07:00:00Z
            1_782_864_000,    // 2026-07-01T00:00:00Z
        ] {
            assert_eq!(
                z.offset_at(ts),
                (-14_400, true, "EDT"),
                "permanent DST {} failed at {ts}",
                String::from_utf8_lossy(perm).trim()
            );
        }
        assert_eq!(
            z.resolve_local(2026, 1, 1, 0, 30, 0)
                .expect("permanent DST unique"),
            LocalResolution::Unique(1_767_225_600 + 1800 + 14_400)
        );
    }

    // 4. Julian Jn (no leap day) vs n (0-based with leap day) rules in a leap year (2024).
    // J60 is always March 1 (even in leap year 2024), whereas 59 is Feb 29 in leap year 2024.
    let jn = Zone::from_tzif(
        "Test/Jn",
        &make_tzif_v2_with_footer(b"\nUTC0DST-1,J60/0,J300/0\n"),
    )
    .expect("Jn rule");
    // 2024-02-29T23:59:59Z -> still STD (UTC0); 2024-03-01T00:00:00Z -> DST (+1h).
    assert_eq!(jn.offset_at(1_709_251_199), (0, false, "UTC"));
    assert_eq!(jn.offset_at(1_709_251_200), (3_600, true, "DST"));

    let z0 = Zone::from_tzif(
        "Test/Z0",
        &make_tzif_v2_with_footer(b"\nUTC0DST-1,59/0,300/0\n"),
    )
    .expect("0-based julian rule");
    // 2024-02-28T23:59:59Z -> STD; 2024-02-29T00:00:00Z (day 59 of leap year) -> DST.
    assert_eq!(z0.offset_at(1_709_164_799), (0, false, "UTC"));
    assert_eq!(z0.offset_at(1_709_164_800), (3_600, true, "DST"));

    // 5. Exotic real IANA zones: 24h dateline gap, non-DST fold, 2h DST, 30m DST, extended hours.
    let apia = Zone::load("Pacific/Apia").expect("Pacific/Apia");
    assert_eq!(
        apia.resolve_local(2011, 12, 30, 12, 0, 0)
            .expect("Apia 24h gap"),
        LocalResolution::Gap {
            before_offset: -36_000,
            after_offset: 50_400,
            next_valid_unix_secs: 1_325_239_200,
        }
    );

    let almaty = Zone::load("Asia/Almaty").expect("Asia/Almaty");
    assert_eq!(
        almaty
            .resolve_local(2024, 2, 29, 23, 30, 0)
            .expect("Almaty 2024 non-DST fold"),
        LocalResolution::Ambiguous {
            fold0: 1_709_227_800,
            fold1: 1_709_231_400,
        }
    );

    let troll = Zone::load("Antarctica/Troll").expect("Antarctica/Troll");
    assert_eq!(
        troll
            .resolve_local(2050, 3, 27, 2, 30, 0)
            .expect("Troll 2h gap"),
        LocalResolution::Gap {
            before_offset: 0,
            after_offset: 7_200,
            next_valid_unix_secs: 2_531_955_600,
        }
    );

    let lord_howe = Zone::load("Australia/Lord_Howe").expect("Australia/Lord_Howe");
    assert_eq!(
        lord_howe
            .resolve_local(2050, 10, 2, 2, 15, 0)
            .expect("Lord Howe 30m gap"),
        LocalResolution::Gap {
            before_offset: 37_800,
            after_offset: 39_600,
            next_valid_unix_secs: 2_548_251_000,
        }
    );
    assert_eq!(
        lord_howe
            .resolve_local(2050, 4, 3, 1, 45, 0)
            .expect("Lord Howe 30m fold"),
        LocalResolution::Ambiguous {
            fold0: 2_532_523_500,
            fold1: 2_532_525_300,
        }
    );

    let gaza = Zone::load("Asia/Gaza").expect("Asia/Gaza");
    assert_eq!(
        gaza.resolve_local(2050, 3, 26, 2, 30, 0)
            .expect("Gaza /50 extended gap"),
        LocalResolution::Gap {
            before_offset: 7_200,
            after_offset: 10_800,
            next_valid_unix_secs: 2_531_865_600,
        }
    );

    let nuuk = Zone::load("America/Nuuk").expect("America/Nuuk");
    assert_eq!(
        nuuk.resolve_local(2050, 3, 26, 23, 30, 0)
            .expect("Nuuk /-1 negative transition gap"),
        LocalResolution::Gap {
            before_offset: -7_200,
            after_offset: -3_600,
            next_valid_unix_secs: 2_531_955_600,
        }
    );
}
