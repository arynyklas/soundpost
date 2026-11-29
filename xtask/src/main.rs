mod cargo_targets;
mod deps;
mod lint_seams;
mod models;
mod notices;
mod obligations;
mod rustmods;
mod toolchain;

use std::path::PathBuf;

const USAGE: &str = "usage: cargo xtask <command>\n  toolchain verify\n  deps check\n  notices [--check]\n  obligations check | run --phase N\n  models check | export <config>\n  lint-seams\n  release (refuses --all-features)";

/// The repository root: the parent of this crate's directory.
fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(PathBuf::from)
        .unwrap_or_default()
}

fn execute(args: &[String]) -> Result<String, String> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(USAGE.to_owned());
    };
    match cmd.as_str() {
        "toolchain" => toolchain::run(rest),
        "deps" => deps::run(&root(), rest),
        "notices" => notices::run(&root(), rest),
        "release" => deps::release(&root(), rest),
        "obligations" => obligations::run(&root(), rest),
        "lint-seams" => lint_seams::run(&root(), rest),
        "models" => models::run(&root(), rest),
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
