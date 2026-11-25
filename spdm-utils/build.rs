// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

// Emit the libspdm linker arguments for this package's targets (the
// `spdm_utils` binary and tests). See libspdm-sys/link_glue.rs for why this
// is duplicated per package.
#[path = "../libspdm-sys/link_glue.rs"]
mod link_glue;

fn main() {
    link_glue::emit();
}
