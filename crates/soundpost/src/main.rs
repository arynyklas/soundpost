// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Soundpost server & operator CLI binary (`plan3` Task 3.8).

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sub = args.first().map(String::as_str);
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    match soundpost::dispatch(&args, &mut stdout, &mut stderr).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(stderr, "{}", err.safe_line(sub));
            ExitCode::FAILURE
        }
    }
}
