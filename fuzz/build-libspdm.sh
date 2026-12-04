#!/usr/bin/env bash
# Licensed under the Apache License, Version 2.0 or the MIT License.
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (C) 2026, Western Digital Corporation or its affiliates.
#
# Build a coverage instrumented (SanitizerCoverage + ASan) copy of libspdm
# for `cargo fuzz`, see fuzz/README.md.
#
# Usage: fuzz/build-libspdm.sh
#
# The libraries are written to target/libspdm-libfuzzer/lib, which the
# fuzz targets link against unless LIBSPDM_LIB_DIR is set.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="${root}/target/libspdm-libfuzzer"

# Keep these in sync with the libspdm build in README.md and
# .github/workflows/ci.yml
cmake -S "${root}/third-party/libspdm" -B "${build_dir}" \
    -DARCH=x64 \
    -DTOOLCHAIN=LIBFUZZER \
    -DTARGET=Debug \
    -DCRYPTO=openssl \
    -DENABLE_BINARY_BUILD=1 \
    -DCOMPILED_LIBCRYPTO_PATH=/usr/lib/ \
    -DCOMPILED_LIBSSL_PATH=/usr/lib/ \
    -DDISABLE_TESTS=1 \
    -DCMAKE_C_FLAGS=" \
        -DLIBSPDM_ENABLE_CAPABILITY_EVENT_CAP=0 \
        -DLIBSPDM_ENABLE_CAPABILITY_MEL_CAP=0 \
        -DLIBSPDM_HAL_PASS_SPDM_CONTEXT=1 \
        -DLIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP=0 \
        -DLIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP=0 \
        -DLIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP=0 \
        -DLIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT=1 \
        -DLIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP=1 \
        -DLIBSPDM_ENABLE_CAPABILITY_CERT_CAP=1 \
        -DLIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP=1 \
        "

cmake --build "${build_dir}" -j"${JOBS:-$(nproc)}"
