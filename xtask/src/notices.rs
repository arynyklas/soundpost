//! `cargo xtask notices [--check]`: the Rust crates section of `THIRD_PARTY_NOTICES`, generated from `Cargo.lock` and
//! the license files vendored under `vendor/`.
//!
//! The rest of the file is owned by `go run ./build notices` (which carries this section over unchanged while the Go
//! reference lives). This command replaces everything from the `== Rust crates (` line to the end of the file and
//! leaves what precedes it byte for byte alone.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Start of the first line of the section; the Go generator finds the section by `"\n" + this`.
const MARKER_PREFIX: &str = "== Rust crates (";
const MARKER: &str = "== Rust crates (Cargo.lock, vendor/) ==";

/// A vendored crate as the notices list it.
struct Crate {
    name: String,
    version: String,
    license: Option<String>,
    /// `(path relative to the repository root, text)` of each license or notice file.
    texts: Vec<(String, String)>,
}

/// Whether a top-level file of a crate is a license or notice text.
fn is_license_file(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "LICENSE",
        "LICENCE",
        "COPYING",
        "NOTICE",
        "UNLICENSE",
        "UNICODE_LICENSE",
    ]
    .iter()
    .any(|p| upper.starts_with(p))
        && !upper.ends_with(".RS")
}

fn lf(text: &str) -> String {
    format!("{}\n", text.replace("\r\n", "\n").trim_end_matches('\n'))
}

/// The license and notice files of a crate directory, as paths relative to it: those at its top level and those
/// anywhere under `src/` (a crate may carry vendored code with its own license there). Sorted.
fn license_files(dir: &Path) -> Result<Vec<String>, String> {
    fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<(), String> {
        let entries =
            fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.path().is_dir() {
                walk(&entry.path(), &format!("{prefix}{name}/"), out)?;
            } else if is_license_file(&name) {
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
                walk(&entry.path(), "src/", &mut files)?;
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
    let vendor = root.join("vendor");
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
        if let Some(extra) = field("license-file")
            && dir.join(extra).is_file()
            && !files.iter().any(|f| f == extra)
        {
            files.push(extra.to_owned());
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
                .map_err(|_| format!("vendor/{dir_name}/{file} is not UTF-8"))?;
            texts.push((format!("vendor/{dir_name}/{file}"), lf(&body)));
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
                format!("Cargo.lock package {name} {version} is not vendored under vendor/")
            })
        })
        .collect()
}

/// The section text, from the marker line to the end, for `crates`.
fn render_section(crates: &[Crate]) -> String {
    let mut out = String::new();
    out.push_str(MARKER);
    out.push_str("\nGenerated by `cargo xtask notices` from Cargo.lock and the license files under vendor/. Do not edit by hand;\n");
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

/// `existing` with its Rust crates section (if any) replaced by `section`.
pub fn splice(existing: &str, section: &str) -> String {
    let before = existing
        .find(&format!("\n{MARKER_PREFIX}"))
        .map_or(existing, |i| &existing[..i]);
    format!("{}\n\n{section}", before.trim_end_matches('\n'))
}

/// `cargo xtask notices [--check]`.
pub fn run(root: &Path, args: &[String]) -> Result<String, String> {
    let check = match args {
        [] => false,
        [flag] if flag == "--check" => true,
        _ => return Err("usage: cargo xtask notices [--check]".into()),
    };
    let read = |name: &str| {
        fs::read_to_string(root.join(name)).map_err(|e| format!("cannot read {name}: {e}"))
    };
    let crates = vendored_crates(root, &read("Cargo.lock")?)?;
    let have = read("THIRD_PARTY_NOTICES")?.replace("\r\n", "\n");
    let want = splice(&have, &render_section(&crates));
    if check {
        return if have == want {
            Ok(format!(
                "ok THIRD_PARTY_NOTICES lists {} Rust crates",
                crates.len()
            ))
        } else {
            Err("THIRD_PARTY_NOTICES differs from a fresh `cargo xtask notices` generation".into())
        };
    }
    fs::write(root.join("THIRD_PARTY_NOTICES"), &want)
        .map_err(|e| format!("cannot write THIRD_PARTY_NOTICES: {e}"))?;
    Ok(format!(
        "wrote THIRD_PARTY_NOTICES with {} Rust crates",
        crates.len()
    ))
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

    #[test]
    fn identical_texts_are_carried_once_under_every_file() {
        let section = render_section(&[
            krate("a", Some("MIT"), &[("vendor/a/LICENSE", "MIT text\n")]),
            krate("b", Some("MIT"), &[("vendor/b/LICENSE", "MIT text\n")]),
            krate("c", None, &[]),
        ]);
        assert!(section.starts_with(MARKER));
        assert!(section.contains("a 1.0.0 | license MIT | text yes\n"));
        assert!(section.contains("c 1.0.0 | license NOASSERTION | text no\n"));
        assert_eq!(section.matches("MIT text").count(), 1);
        assert!(section.contains("\n----- vendor/a/LICENSE, vendor/b/LICENSE -----\nMIT text\n"));
    }

    #[test]
    fn splice_keeps_the_go_part_and_replaces_only_the_rust_section() {
        let go = "Soundpost third-party notices\n\n== Go modules and runtime ==\nx\n";
        let one = format!("{MARKER}\none\n");
        let two = format!("{MARKER}\ntwo\n");
        let first = splice(go, &one);
        assert_eq!(first, format!("{go}\n{one}"));
        let second = splice(&first, &two);
        assert_eq!(second, format!("{go}\n{two}"));
        assert_eq!(splice(&second, &two), second);
    }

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

    #[test]
    fn crlf_license_text_becomes_lf() {
        assert_eq!(lf("a\r\nb\r\n\r\n"), "a\nb\n");
    }
}
