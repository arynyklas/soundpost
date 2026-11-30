mod campaign;
mod cargo_targets;
mod deps;
mod digest;
mod lint_seams;
mod models;
mod notices;
mod obligations;
mod qualification;
mod raft;
mod release;
mod rustmods;
mod sha256;
mod toolchain;

use std::path::{Path, PathBuf};

const USAGE: &str = "usage: cargo xtask <command>\n  toolchain verify\n  deps check\n  notices [--check]\n  obligations check | run --phase N | campaign [--suite NAME]... [--jobs N]\n  models check | export <config>\n  raft regen-check --protoc BIN [--archive ZIP] [--evidence FILE] (lab gate; fails without protoc)\n  lint-seams\n  source-digest [--root DIR]\n  release --version V --out DIR (refuses --all-features)";

/// The repository root: the nearest directory at or above the working directory that holds `rust-toolchain.toml` and
/// the `xtask` crate. It is looked up at run time: `env!("CARGO_MANIFEST_DIR")` would put the path of the checkout
/// into the binary, and a release of this tool would differ between checkouts (`docs/support/source-digest.md`,
/// "Release build").
fn root() -> PathBuf {
    let start = std::env::current_dir().unwrap_or_default();
    let found = start.ancestors().find(|dir| {
        dir.join("rust-toolchain.toml").is_file() && dir.join("xtask/Cargo.toml").is_file()
    });
    found.map_or_else(|| start.clone(), Path::to_path_buf)
}

fn execute(args: &[String]) -> Result<String, String> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(USAGE.to_owned());
    };
    match cmd.as_str() {
        "toolchain" => toolchain::run(&root(), rest),
        "deps" => deps::run(&root(), rest),
        "notices" => notices::run(&root(), rest),
        "release" => release::run(&root(), rest),
        "source-digest" => digest::run(&root(), rest),
        "obligations" => obligations::run(&root(), rest),
        "lint-seams" => lint_seams::run(&root(), rest),
        "models" => models::run(&root(), rest),
        "raft" => raft::run(&root(), rest),
        _ => Err(USAGE.to_owned()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match execute(&args) {
        Ok(line) => println!("{line}"),
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Result<String, String> {
        execute(&args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>())
    }

    // obligation: I-ws-2
    #[test]
    fn an_unknown_or_missing_command_is_an_error_that_shows_the_usage() {
        for args in [&["dpes", "check"][..], &[]] {
            let err = run(args).expect_err("must fail");
            assert!(err.contains("usage: cargo xtask"), "{err}");
        }
    }

    // obligation: I-dep-7
    #[test]
    fn release_still_refuses_all_features() {
        assert!(
            run(&["release", "--all-features"])
                .expect_err("refused")
                .contains("--all-features")
        );
    }
}
