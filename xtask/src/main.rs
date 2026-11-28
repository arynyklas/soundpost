mod deps;
mod notices;
mod toolchain;

use std::path::PathBuf;

/// The repository root: the parent of this crate's directory.
fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(PathBuf::from)
        .unwrap_or_default()
}

fn dispatch(cmd: &str, rest: &[String]) -> Option<Result<String, String>> {
    match cmd {
        "toolchain" => Some(toolchain::run(rest)),
        "deps" => Some(deps::run(&root(), rest)),
        "notices" => Some(notices::run(&root(), rest)),
        "release" => Some(deps::release_args(rest).and_then(|_| {
            Err("xtask release is not implemented before Phase 7; it will build default features only".to_owned())
        })),
        _ => None,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = args
        .split_first()
        .and_then(|(cmd, rest)| dispatch(cmd, rest));
    match result {
        Some(Ok(line)) => println!("{line}"),
        Some(Err(err)) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
        None => println!(
            "usage: cargo xtask <command>\n  toolchain verify\n  deps check\n  notices [--check]\n  release (refuses --all-features)"
        ),
    }
}
