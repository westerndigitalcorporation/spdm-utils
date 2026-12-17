// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2026, Western Digital Corporation or its affiliates.

//! Fuzz the SPDM-Utils responder (`spdm_utils response`) with requests
//! from the fuzzer. See `spdm_fuzz_harness` for the input format.

#![no_main]

use libfuzzer_sys::fuzz_target;
use spdm_fuzz_harness::ResponderHarness;

thread_local! {
    static HARNESS: ResponderHarness = ResponderHarness::new();
}

fuzz_target!(
    init: spdm_fuzz_harness::silence_stdout(),
    |data: &[u8]| {
        HARNESS.with(|harness| {
            harness.run(data);
        });
    }
);
