//! `cargo xtask notices [--check]`: the Rust crates notices (`THIRD_PARTY_NOTICES-rust`), generated from
//! `Cargo.lock` and the license files vendored under `vendor-rust/`. The Go notices file is owned by
//! `go run ./build notices` and is not touched.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const MARKER: &str = "== Rust crates (Cargo.lock, vendor-rust/, third_party/) ==";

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

/// The license and notice files of a crate that lives under `third_party/<vendor>/`, as paths relative to the repository
/// root: the crate's own (`license_files`) and the top-level license files of every directory from its parent up to the
/// vendor directory (a vendored workspace keeps one `LICENSE` above its crates), mapped to their absolute paths.
fn path_crate_license_files(
    root: &Path,
    dir: &Path,
    license_file: Option<&str>,
) -> Result<BTreeMap<String, PathBuf>, String> {
    let rel_of = |path: &Path| -> Result<String, String> {
        let rel = path
            .strip_prefix(root)
            .map_err(|_| format!("{} is outside the repository", path.display()))?;
        Ok(rel.to_string_lossy().replace('\\', "/"))
    };
    let mut files = BTreeMap::new();
    let own = rel_of(dir)?;
    for file in license_files(dir)? {
        files.insert(format!("{own}/{file}"), dir.join(&file));
    }
    if let Some(extra) = license_file {
        if !safe_license_path(extra) {
            return Err(format!(
                "{own}/Cargo.toml names license-file `{extra}`, which is not a path inside the crate"
            ));
        }
        if dir.join(extra).is_file() {
            files.insert(format!("{own}/{extra}"), dir.join(extra));
        }
    }
    let third_party = root.join("third_party");
    let mut up = dir.parent();
    while let Some(parent) = up {
        if parent == third_party || !parent.starts_with(&third_party) {
            break;
        }
        let entries =
            fs::read_dir(parent).map_err(|e| format!("cannot read {}: {e}", parent.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.path().is_file() && is_license_file(&name) {
                files.insert(format!("{}/{name}", rel_of(parent)?), entry.path());
            }
        }
        up = parent.parent();
    }
    Ok(files)
}

/// The directories under `dir` that hold a `Cargo.toml` with a `[package]`, in path order. Source, test and build
/// directories are not searched.
fn package_dirs(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .map(|e| e.map(|e| e.path()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    entries.sort();
    let manifest = dir.join("Cargo.toml");
    if manifest.is_file() {
        let text = fs::read_to_string(&manifest)
            .map_err(|e| format!("cannot read {}: {e}", manifest.display()))?;
        let parsed: toml::Table = text
            .parse()
            .map_err(|e| format!("{} is not valid TOML: {e}", manifest.display()))?;
        if parsed.contains_key("package") {
            out.push(dir.to_path_buf());
        }
    }
    for path in entries {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if path.is_dir()
            && !name.starts_with('.')
            && !matches!(name, "src" | "tests" | "benches" | "examples" | "target")
        {
            package_dirs(&path, out)?;
        }
    }
    Ok(())
}

/// The crates named by `Cargo.lock` that a Rust build compiles from the repository: the registry packages, vendored
/// under `vendor-rust/`, and the path packages that live under `third_party/` (the audited raft-rs). The repository's
/// own workspace members are the project's code, not a notice.
fn vendored_crates(root: &Path, lock: &str) -> Result<Vec<Crate>, String> {
    let table: toml::Table = lock
        .parse()
        .map_err(|e| format!("Cargo.lock is not valid TOML: {e}"))?;
    let mut wanted: BTreeMap<(String, String), Option<Crate>> = BTreeMap::new();
    let mut path_packages: BTreeSet<(String, String)> = BTreeSet::new();
    for p in table
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let field = |k: &str| p.get(k).and_then(toml::Value::as_str);
        if let (Some(name), Some(version)) = (field("name"), field("version")) {
            let key = (name.to_owned(), version.to_owned());
            if field("source").is_some() {
                wanted.insert(key, None);
            } else {
                path_packages.insert(key);
            }
        }
    }

    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    let vendor = root.join("vendor-rust");
    let dirs =
        fs::read_dir(&vendor).map_err(|e| format!("cannot read {}: {e}", vendor.display()))?;
    for entry in dirs {
        let dir = entry.map_err(|e| e.to_string())?.path();
        let dir_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        candidates.push((dir, format!("vendor-rust/{dir_name}")));
    }
    let third_party = root.join("third_party");
    if third_party.is_dir() {
        let mut dirs = Vec::new();
        package_dirs(&third_party, &mut dirs)?;
        for dir in dirs {
            let rel = dir
                .strip_prefix(root)
                .map_err(|_| format!("{} is outside the repository", dir.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            candidates.push((dir, rel));
        }
    }

    let mut found_paths: BTreeMap<(String, String), Crate> = BTreeMap::new();
    for (dir, rel) in candidates {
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
        let key = (name.to_owned(), version.to_owned());
        let is_vendored = rel.starts_with("vendor-rust/");
        if is_vendored && !wanted.contains_key(&key) {
            continue;
        }
        if !is_vendored && !path_packages.contains(&key) {
            continue;
        }
        let files: BTreeMap<String, PathBuf> = if is_vendored {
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
            files
                .into_iter()
                .map(|f| (format!("{rel}/{f}"), dir.join(&f)))
                .collect()
        } else {
            path_crate_license_files(root, &dir, field("license-file"))?
        };
        let mut texts = Vec::new();
        for (path, file) in files {
            let bytes = fs::read(&file).map_err(|e| format!("cannot read {path}: {e}"))?;
            let body = String::from_utf8(bytes).map_err(|_| format!("{path} is not UTF-8"))?;
            texts.push((path, lf(&body)));
        }
        let krate = Crate {
            name: name.to_owned(),
            version: version.to_owned(),
            license: field("license").map(str::to_owned),
            texts,
        };
        if is_vendored {
            if let Some(slot) = wanted.get_mut(&key) {
                *slot = Some(krate);
            }
        } else {
            found_paths.insert(key, krate);
        }
    }
    let mut all: BTreeMap<(String, String), Crate> = found_paths;
    for ((name, version), found) in wanted {
        let krate = found.ok_or_else(|| {
            format!("Cargo.lock package {name} {version} is not vendored under vendor-rust/")
        })?;
        all.insert((name, version), krate);
    }
    Ok(all.into_values().collect())
}

/// The section text, from the marker line to the end, for `crates`.
fn render_section(crates: &[Crate]) -> String {
    let mut out = String::new();
    out.push_str(MARKER);
    out.push_str("\nGenerated by `cargo xtask notices` from Cargo.lock, the license files under vendor-rust/ and those of the path crates under third_party/. Do not edit by hand;\n");
    out.push_str(
        "`cargo xtask notices --check` fails when this section differs from a fresh generation.\n",
    );
    out.push_str("These crates are the vendored sources every Rust build uses (vendor-rust/ and the audited path crates of third_party/); docs/support/rust-dependencies.md records what each\n");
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
    // identical texts are carried once, listed under every file that has them (a file two crates share, as the license
    // of a vendored workspace, once)
    let mut bodies: Vec<(&str, Vec<&str>)> = Vec::new();
    for c in crates {
        for (path, body) in &c.texts {
            match bodies.iter_mut().find(|entry| entry.0 == body.as_str()) {
                Some(entry) => {
                    if !entry.1.contains(&path.as_str()) {
                        entry.1.push(path.as_str());
                    }
                }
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

    // obligation: I-notice-1
    #[test]
    fn path_crates_under_third_party_carry_the_license_of_their_vendor_directory() {
        let root = std::env::temp_dir().join(format!("xtask-notices-path-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let files: [(&str, &str); 7] = [
            (
                "vendor-rust/reg-2.0.0/Cargo.toml",
                "[package]\nname = \"reg\"\nversion = \"2.0.0\"\nlicense = \"MIT\"\n",
            ),
            ("vendor-rust/reg-2.0.0/LICENSE-MIT", "MIT text\n"),
            ("third_party/v/LICENSE", "Apache text\r\n"),
            (
                "third_party/v/pc/Cargo.toml",
                "[package]\nname = \"pc\"\nversion = \"1.0.0\"\nlicense = \"Apache-2.0\"\n",
            ),
            (
                "third_party/v/unused/Cargo.toml",
                "[package]\nname = \"unused\"\nversion = \"1.0.0\"\n",
            ),
            (
                "third_party/v/Cargo.toml",
                "[workspace]\nmembers = [\"pc\"]\n",
            ),
            ("third_party/golib/LICENSE", "not a crate\n"),
        ];
        for (file, body) in files {
            let path = root.join(file);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, body).expect("write");
        }
        let lock = "[[package]]\nname = \"m\"\nversion = \"0.0.0\"\n\n[[package]]\nname = \"pc\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"reg\"\nversion = \"2.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let crates = vendored_crates(&root, lock).expect("crates");
        fs::remove_dir_all(&root).expect("cleanup");
        let names: Vec<String> = crates
            .iter()
            .map(|c| format!("{} {}", c.name, c.version))
            .collect();
        assert_eq!(
            names,
            ["pc 1.0.0", "reg 2.0.0"],
            "the workspace member `m` and the unlocked `unused` are not listed"
        );
        assert_eq!(crates[0].license.as_deref(), Some("Apache-2.0"));
        assert_eq!(
            crates[0].texts,
            [(
                "third_party/v/LICENSE".to_owned(),
                "Apache text\n".to_owned()
            )]
        );
        assert_eq!(
            crates[1].texts,
            [(
                "vendor-rust/reg-2.0.0/LICENSE-MIT".to_owned(),
                "MIT text\n".to_owned()
            )]
        );
    }

    // obligation: I-notice-1
    #[test]
    fn two_crates_sharing_one_license_file_list_its_path_once() {
        let shared = ("third_party/v/LICENSE", "Apache text\n");
        let section = render_section(&[
            krate("pc", Some("Apache-2.0"), &[shared]),
            krate("pd", Some("Apache-2.0"), &[shared]),
        ]);
        assert!(section.contains("\n----- third_party/v/LICENSE -----\nApache text\n"));
        assert_eq!(section.matches("Apache text").count(), 1);
    }
}
