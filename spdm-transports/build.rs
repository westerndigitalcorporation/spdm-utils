// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

extern crate bindgen;
use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=wrapper_transport.h");

    // Linker arguments for the hardware libraries, applied to this
    // package's targets (tests) and re-emitted for the binary by the
    // spdm-utils build script (libspdm-sys/link_glue.rs).
    if std::env::var("CARGO_FEATURE_PCI").is_ok() {
        println!("cargo:rustc-link-arg=-lpci");
    }
    if std::env::var("CARGO_FEATURE_NVME").is_ok() {
        println!("cargo:rustc-link-arg=-lnvme");
    }

    let mut builder = bindgen::Builder::default().header("wrapper_transport.h");

    if cfg!(feature = "pci") {
        builder = builder.clang_arg("-DPCI");
    }
    if cfg!(feature = "nvme") {
        builder = builder.clang_arg("-DNVME");
    }
    if cfg!(feature = "scsi") {
        builder = builder.clang_arg("-DSCSI");
    }

    if let Ok(sysroot) = env::var("STAGING_DIR") {
        // Append the `STAGING_DIR` information, used for buildroot
        builder = builder.clang_arg(format!("--sysroot={sysroot}"));
    }

    let bindings = builder
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .use_core()
        .blocklist_item("max_align_t")
        .wrap_unsafe_ops(true)
        .generate()
        .expect("Unable to generate transport bindings");

    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out_path.join("bindings.rs"))
        .expect("Couldn't write bindings!");
}
