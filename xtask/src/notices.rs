//! `cargo xtask notices [--check]`: the Rust crates notices (`THIRD_PARTY_NOTICES-rust`), generated from
//! `Cargo.lock` and the license files vendored under `vendor-rust/`. The Go notices file is owned by
//! `go run ./build notices` and is not touched.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const MARKER: &str = "== Rust crates (Cargo.lock, vendor-rust/) ==";

/// A vendored crate as the notices list it.
struct Crate {
    name: String,
    version: String,
    license: Option<String>,
    /// `(path relative to the repository root, text)` of each license or notice file.
    texts: Vec<(String, String)>,
}

/// Whether a file name is a license or notice text: a license-like name that is not source code or data (a name
/// with an alphabetic extension other than `txt` and `md`, such as `license_table.json`, is not).
fn is_license_file(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let named = [
        "LICENSE",
        "LICENCE",
        "COPYING",
        "NOTICE",
        "UNLICENSE",
        "UNICODE_LICENSE",
    ]
    .iter()
    .any(|p| upper.starts_with(p));
    let data = name.rsplit_once('.').is_some_and(|(_, ext)| {
        !ext.is_empty()
            && ext.chars().all(|c| c.is_ascii_alphabetic())
            && !ext.eq_ignore_ascii_case("txt")
            && !ext.eq_ignore_ascii_case("md")
    });
    named && !data
}

fn lf(text: &str) -> String {
    format!("{}\n", text.replace("\r\n", "\n").trim_end_matches('\n'))
}

/// Whether a manifest's `license-file` stays inside the crate: relative, with no `..` and no drive or root.
fn safe_license_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains(':')
        && !path.starts_with(['/', '\\'])
        && path.split(['/', '\\']).all(|part| part != "..")
}

/// The license and notice files of a crate directory, as paths relative to it, sorted: license-named files at its
/// top level, every file in a top-level `LICENSE`/`LICENSES` directory, and license-named files anywhere under
/// `src/` (a crate may carry vendored code with its own license there).
fn license_files(dir: &Path) -> Result<Vec<String>, String> {
    fn walk(
        dir: &Path,
        prefix: &str,
        every_file: bool,
        out: &mut Vec<String>,
    ) -> Result<(), String> {
        let entries =
            fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.path().is_dir() {
                walk(&entry.path(), &format!("{prefix}{name}/"), every_file, out)?;
            } else if every_file || is_license_file(&name) {
                out.push(format!("{prefix}{name}"));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.path().is_dir() {
            if name == "src" {
                walk(&entry.path(), "src/", false, &mut files)?;
            } else if matches!(name.to_ascii_uppercase().as_str(), "LICENSE" | "LICENSES") {
                walk(&entry.path(), &format!("{name}/"), true, &mut files)?;
            }
        } else if is_license_file(&name) {
            files.push(name);
        }
    }
    files.sort();
    Ok(files)
}

/// The vendored crates named by `Cargo.lock`, sorted by name and version.
fn vendored_crates(root: &Path, lock: &str) -> Result<Vec<Crate>, String> {
    let table: toml::Table = lock
        .parse()
        .map_err(|e| format!("Cargo.lock is not valid TOML: {e}"))?;
    let mut wanted: BTreeMap<(String, String), Option<Crate>> = BTreeMap::new();
    for p in table
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let field = |k: &str| p.get(k).and_then(toml::Value::as_str);
        if let (Some(name), Some(version), Some(_)) =
            (field("name"), field("version"), field("source"))
        {
            wanted.insert((name.to_owned(), version.to_owned()), None);
        }
    }
    let vendor = root.join("vendor-rust");
    let dirs =
        fs::read_dir(&vendor).map_err(|e| format!("cannot read {}: {e}", vendor.display()))?;
    for entry in dirs {
        let dir = entry.map_err(|e| e.to_string())?.path();
        let manifest = dir.join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let text = fs::read_to_string(&manifest)
            .map_err(|e| format!("cannot read {}: {e}", manifest.display()))?;
        let parsed: toml::Table = text
            .parse()
            .map_err(|e| format!("{} is not valid TOML: {e}", manifest.display()))?;
        let package = parsed
            .get("package")
            .and_then(toml::Value::as_table)
            .ok_or_else(|| format!("{} has no [package]", manifest.display()))?;
        let field = |k: &str| package.get(k).and_then(toml::Value::as_str);
        let (Some(name), Some(version)) = (field("name"), field("version")) else {
            return Err(format!("{} has no name or version", manifest.display()));
        };
        let Some(slot) = wanted.get_mut(&(name.to_owned(), version.to_owned())) else {
            continue;
        };
        let mut files = license_files(&dir)?;
        if let Some(extra) = field("license-file") {
            if !safe_license_path(extra) {
                return Err(format!(
                    "{} names license-file `{extra}`, which is not a path inside the crate",
                    manifest.display()
                ));
            }
            if dir.join(extra).is_file() && !files.iter().any(|f| f == extra) {
                files.push(extra.to_owned());
            }
        }
        files.sort();
        let dir_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let mut texts = Vec::new();
        for file in files {
            let bytes =
                fs::read(dir.join(&file)).map_err(|e| format!("cannot read {file}: {e}"))?;
            let body = String::from_utf8(bytes)
                .map_err(|_| format!("vendor-rust/{dir_name}/{file} is not UTF-8"))?;
            texts.push((format!("vendor-rust/{dir_name}/{file}"), lf(&body)));
        }
        *slot = Some(Crate {
            name: name.to_owned(),
            version: version.to_owned(),
            license: field("license").map(str::to_owned),
            texts,
        });
    }
    wanted
        .into_iter()
        .map(|((name, version), found)| {
            found.ok_or_else(|| {
                format!("Cargo.lock package {name} {version} is not vendored under vendor-rust/")
            })
        })
        .collect()
}

/// The section text, from the marker line to the end, for `crates`.
fn render_section(crates: &[Crate]) -> String {
    let mut out = String::new();
    out.push_str(MARKER);
    out.push_str("\nGenerated by `cargo xtask notices` from Cargo.lock and the license files under vendor-rust/. Do not edit by hand;\n");
    out.push_str(
        "`cargo xtask notices --check` fails when this section differs from a fresh generation.\n",
    );
    out.push_str("These crates are the vendored sources every Rust build uses; docs/support/rust-dependencies.md records what each\n");
    out.push_str("is for. A row reads \"text no\" when the crate carries no license file (its license is then only the manifest's\n");
    out.push_str("SPDX expression).\n\n");
    for c in crates {
        let license = c.license.as_deref().unwrap_or("NOASSERTION");
        let text = if c.texts.is_empty() { "no" } else { "yes" };
        out.push_str(&format!(
            "{} {} | license {license} | text {text}\n",
            c.name, c.version
        ));
    }
    // identical texts are carried once, listed under every file that has them
    let mut bodies: Vec<(&str, Vec<&str>)> = Vec::new();
    for c in crates {
        for (path, body) in &c.texts {
            match bodies.iter_mut().find(|entry| entry.0 == body.as_str()) {
                Some(entry) => entry.1.push(path.as_str()),
                None => bodies.push((body.as_str(), vec![path.as_str()])),
            }
        }
    }
    for (body, paths) in bodies {
        out.push_str(&format!("\n----- {} -----\n{body}", paths.join(", ")));
    }
    out
}

/// The Rust notices file at the repository root; the Go notices stay in `THIRD_PARTY_NOTICES` until the Phase 8
/// cutover merges the two.
const OUTPUT: &str = "THIRD_PARTY_NOTICES-rust";

/// `cargo xtask notices [--check]`.
pub fn run(root: &Path, args: &[String]) -> Result<String, String> {
    let check = match args {
        [] => false,
        [flag] if flag == "--check" => true,
        _ => return Err("usage: cargo xtask notices [--check]".into()),
    };
    let lock = fs::read_to_string(root.join("Cargo.lock"))
        .map_err(|e| format!("cannot read Cargo.lock: {e}"))?;
    let crates = vendored_crates(root, &lock)?;
    let want = render_section(&crates);
    if check {
        let have = fs::read_to_string(root.join(OUTPUT))
            .map_err(|e| format!("cannot read {OUTPUT}: {e}"))?
            .replace("\r\n", "\n");
        return if have == want {
            Ok(format!("ok {OUTPUT} lists {} Rust crates", crates.len()))
        } else {
            Err(format!(
                "{OUTPUT} differs from a fresh `cargo xtask notices` generation"
            ))
        };
    }
    fs::write(root.join(OUTPUT), &want).map_err(|e| format!("cannot write {OUTPUT}: {e}"))?;
    Ok(format!("wrote {OUTPUT} with {} Rust crates", crates.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn krate(name: &str, license: Option<&str>, texts: &[(&str, &str)]) -> Crate {
        Crate {
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            license: license.map(str::to_owned),
            texts: texts
                .iter()
                .map(|(p, b)| ((*p).to_owned(), (*b).to_owned()))
                .collect(),
        }
    }

    // obligation: I-notice-1
    #[test]
    fn identical_texts_are_carried_once_under_every_file() {
        let section = render_section(&[
            krate("a", Some("MIT"), &[("vendor-rust/a/LICENSE", "MIT text\n")]),
            krate("b", Some("MIT"), &[("vendor-rust/b/LICENSE", "MIT text\n")]),
            krate("c", None, &[]),
        ]);
        assert!(section.starts_with(MARKER));
        assert!(section.contains("a 1.0.0 | license MIT | text yes\n"));
        assert!(section.contains("c 1.0.0 | license NOASSERTION | text no\n"));
        assert_eq!(section.matches("MIT text").count(), 1);
        assert!(
            section
                .contains("\n----- vendor-rust/a/LICENSE, vendor-rust/b/LICENSE -----\nMIT text\n")
        );
    }

    // obligation: I-notice-2
    #[test]
    fn license_file_names() {
        for yes in [
            "LICENSE",
            "LICENSE-MIT",
            "LICENSE-APACHE",
            "COPYING",
            "NOTICE",
            "UNICODE_LICENSE",
            "license.txt",
        ] {
            assert!(is_license_file(yes), "{yes}");
        }
        for no in ["Cargo.toml", "README.md", "src", "notice.rs", "license.rs"] {
            assert!(!is_license_file(no), "{no}");
        }
    }

    // obligation: I-notice-1
    #[test]
    fn crlf_license_text_becomes_lf() {
        assert_eq!(lf("a\r\nb\r\n\r\n"), "a\nb\n");
    }

    // obligation: I-notice-2
    #[test]
    fn only_license_files_are_scanned_and_top_level_license_directories_are_walked() {
        let dir = std::env::temp_dir().join(format!("xtask-notices-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for file in [
            "LICENSE-MIT",
            "LICENSE-Apache-2.0_WITH_LLVM-exception",
            "LICENSES/MIT.txt",
            "src/polyfill/LICENSE-APACHE",
            "src/license_table.json",
            "src/licenses.hbs",
            "src/notice.rs",
            "tests/LICENSE",
            "README.md",
        ] {
            let path = dir.join(file);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, "x").expect("write");
        }
        let files = license_files(&dir).expect("scan");
        fs::remove_dir_all(&dir).expect("cleanup");
        assert_eq!(
            files,
            [
                "LICENSE-Apache-2.0_WITH_LLVM-exception",
                "LICENSE-MIT",
                "LICENSES/MIT.txt",
                "src/polyfill/LICENSE-APACHE",
            ]
        );
    }

    // obligation: I-notice-2
    #[test]
    fn a_license_file_path_must_stay_inside_the_crate() {
        for ok in ["LICENSE", "docs/LICENSE.txt"] {
            assert!(safe_license_path(ok), "{ok}");
        }
        for bad in ["../LICENSE", "a/../../LICENSE", "/etc/passwd", "C:/x", ""] {
            assert!(!safe_license_path(bad), "{bad}");
        }
    }
}
