// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2026, Western Digital Corporation or its affiliates.

//! Generate a seed corpus for the fuzzers by recording message exchanges
//! between the SPDM-Utils requester and responder.
//!
//! Usage: generate_corpus [OUT_DIR]
//!
//! Writes `OUT_DIR/responder/*` and `OUT_DIR/requester/*`, `OUT_DIR`
//! defaults to `fuzz/corpus`.

use std::path::PathBuf;

fn main() {
    let out_dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../fuzz/corpus")));

    match spdm_fuzz_harness::generate_corpus(&out_dir) {
        Ok(n) => println!("Wrote {n} seeds per target to {}", out_dir.display()),
        Err(e) => {
            eprintln!(
                "Failed to generate the corpus in {}: {e}",
                out_dir.display()
            );
            std::process::exit(1);
        }
    }
}
