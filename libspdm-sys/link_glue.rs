// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2026, Western Digital Corporation or its affiliates.

//! Shared linker glue for the libspdm static libraries.
//!
//! `cargo:rustc-link-arg` only applies to targets belonging to the package
//! whose build script emits it, it does not propagate to dependents. Every
//! package that produces a linkable target (the `spdm-utils` binary and the
//! `libspdm` unit tests) therefore includes this file from its own build
//! script with `#[path = "../libspdm-sys/link_glue.rs"] mod link_glue;`.
//!
//! The `cfg!(feature = ...)` checks are evaluated against the features of
//! the package whose build script includes this file, so all including
//! packages must expose the same feature names (`pci`, `nvme`,
//! `libspdm_tests`).

use std::env;

/// Emit the linker arguments required to link against libspdm and the
/// library search paths to find them.
pub fn emit() {
    // The cargo:rustc-link-lib instruction doesn't support
    // start-group/end-group so pass the linker arguments manually.
    println!("cargo:rustc-link-arg=-Wl,--start-group");

    if env::var("CARGO_FEATURE_PCI").is_ok() {
        println!("cargo:rustc-link-arg=-lpci");
    }

    if env::var("CARGO_FEATURE_NVME").is_ok() {
        println!("cargo:rustc-link-arg=-lnvme");
    }

    println!("cargo:rustc-link-arg=-lmemlib");
    println!("cargo:rustc-link-arg=-lmalloclib");
    println!("cargo:rustc-link-arg=-ldebuglib");
    println!("cargo:rustc-link-arg=-lplatform_lib");
    println!("cargo:rustc-link-arg=-lssl");
    println!("cargo:rustc-link-arg=-lcrypto");
    println!("cargo:rustc-link-arg=-lcryptlib_openssl");
    println!("cargo:rustc-link-arg=-lrnglib");

    println!("cargo:rustc-link-arg=-lspdm_common_lib");
    println!("cargo:rustc-link-arg=-lspdm_requester_lib");
    println!("cargo:rustc-link-arg=-lspdm_responder_lib");
    println!("cargo:rustc-link-arg=-lspdm_secured_message_lib");
    println!("cargo:rustc-link-arg=-lspdm_crypt_lib");
    println!("cargo:rustc-link-arg=-lspdm_crypt_ext_lib");
    println!("cargo:rustc-link-arg=-lspdm_transport_pcidoe_lib");
    println!("cargo:rustc-link-arg=-lspdm_transport_mctp_lib");
    println!("cargo:rustc-link-arg=-lspdm_transport_storage_lib");
    println!("cargo:rustc-link-arg=-lspdm_transport_tcp_lib");

    if env::var("CARGO_FEATURE_LIBSPDM_TESTS").is_ok() {
        println!("cargo:rustc-link-arg=-lcommon_test_utility_lib");
        println!("cargo:rustc-link-arg=-lspdm_responder_conformance_test_lib");
    }

    println!("cargo:rustc-link-arg=-Wl,--end-group");

    // This file is included from build scripts of packages one directory
    // level below the workspace root.
    let workspace_root = format!("{}/..", env!("CARGO_MANIFEST_DIR"));

    if let Ok(sysroot) = env::var("STAGING_DIR") {
        // Append the `STAGING_DIR` information, used for buildroot
        println!("cargo:rustc-link-search={sysroot}/usr/lib/");
    } else if env::var("STAGING_INCDIR").is_err() {
        // Use the local build of libspdm and the responder validator
        println!("cargo:rustc-link-search={workspace_root}/third-party/libspdm/build/lib/");
        if env::var("CARGO_FEATURE_LIBSPDM_TESTS").is_ok() {
            println!(
                "cargo:rustc-link-search={workspace_root}/third-party/SPDM-Responder-Validator/build/lib/"
            );
        }
    }
}
