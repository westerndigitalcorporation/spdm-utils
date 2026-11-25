// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! libspdm opaque data callbacks used by the responder.

use super::*;

const OPAQUE_SIZE: usize = 0;

/// Generates the OpaqueData field of the KEY_EXCHANGE_RSP message.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_key_exchange_rsp_opaque_data(
    _spdm_context: *mut c_void,
    _spdm_version: libspdm_rs::spdm_version_number_t,
    _measurement_hash_type: u8,
    _slot_id: u8,
    _session_policy: u8,
    _req_opaque_data: *const c_void,
    _req_opaque_data_size: usize,
    _opaque_data: *mut c_void,
    _opaque_data_size: *mut usize,
) -> bool {
    false
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        libspdm_rs::spdm_version_number_t,
        u8,
        u8,
        u8,
        *const c_void,
        usize,
        *mut c_void,
        *mut usize,
    ) -> bool,
    libspdm_key_exchange_rsp_opaque_data
);

/// Processes the OpaqueData field of the FINISH_RSP message.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_finish_rsp_opaque_data(
    _spdm_context: *mut c_void,
    _session_id: u32,
    _spdm_version: libspdm_rs::spdm_version_number_t,
    _req_slot_id: u8,
    _req_opaque_data: *const c_void,
    _req_opaque_data_size: usize,
    _opaque_data: *mut c_void,
    opaque_data_size: *mut usize,
) -> bool {
    unsafe { *opaque_data_size = 0 };
    true
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        u32,
        libspdm_rs::spdm_version_number_t,
        u8,
        *const c_void,
        usize,
        *mut c_void,
        *mut usize,
    ) -> bool,
    libspdm_finish_rsp_opaque_data
);

/// Generates the OpaqueData field of the PSK_EXCHANGE_RSP message.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_psk_exchange_rsp_opaque_data(
    _spdm_context: *mut c_void,
    _psk_hint: *const c_void,
    _psk_hint_size: u16,
    _spdm_version: libspdm_rs::spdm_version_number_t,
    _measurement_hash_type: u8,
    _req_opaque_data: *const c_void,
    _req_opaque_data_size: usize,
    _opaque_data: *mut c_void,
    _opaque_data_size: *mut usize,
) -> bool {
    false
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        *const c_void,
        u16,
        libspdm_rs::spdm_version_number_t,
        u8,
        *const c_void,
        usize,
        *mut c_void,
        *mut usize,
    ) -> bool,
    libspdm_psk_exchange_rsp_opaque_data
);

/// Processes the OpaqueData field of the PSK_FINISH_RSP message.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_psk_finish_rsp_opaque_data(
    _spdm_context: *mut c_void,
    _session_id: u32,
    _spdm_version: libspdm_rs::spdm_version_number_t,
    _req_opaque_data: *const c_void,
    _req_opaque_data_size: usize,
    _opaque_data: *mut c_void,
    opaque_data_size: *mut usize,
) -> bool {
    unsafe { *opaque_data_size = 0 };
    true
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        u32,
        libspdm_rs::spdm_version_number_t,
        *const c_void,
        usize,
        *mut c_void,
        *mut usize,
    ) -> bool,
    libspdm_psk_finish_rsp_opaque_data
);

/// # Summary
///
/// Format the certificate specified by `path` into what `libspdm` expects
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_measurement_opaque_data(
    _spdm_context: *mut c_void,
    _session_id: *const u32,
    _spdm_version: libspdm_rs::spdm_version_number_t,
    _measurement_specification: u8,
    _measurement_hash_algo: u32,
    _measurement_index: u8,
    _request_attribute: u8,
    _request_context_size: usize,
    _request_context: *const c_void,
    opaque_data: *mut c_void,
    opaque_data_size: *mut usize,
) -> bool {
    let opaque_len = unsafe { OPAQUE_SIZE.min(*opaque_data_size) };
    let opaque_buf = opaque_data as *mut u8;
    let opaque = unsafe { from_raw_parts_mut(opaque_buf, opaque_len) };

    unsafe { *opaque_data_size = opaque_len };

    for (i, b) in opaque.iter_mut().enumerate() {
        *b = i as u8;
    }

    true
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        *const u32,
        libspdm_rs::spdm_version_number_t,
        u8,
        u32,
        u8,
        u8,
        usize,
        *const c_void,
        *mut c_void,
        *mut usize,
    ) -> bool,
    libspdm_measurement_opaque_data
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_challenge_opaque_data(
    _spdm_context: *mut c_void,
    _spdm_version: libspdm_rs::spdm_version_number_t,
    _slot_id: u8,
    _request_context_size: usize,
    _request_context: *const c_void,
    opaque_data: *mut c_void,
    opaque_data_size: *mut usize,
) -> bool {
    let opaque_len = unsafe { OPAQUE_SIZE.min(*opaque_data_size) };
    let opaque_buf = opaque_data as *mut u8;
    let opaque = unsafe { from_raw_parts_mut(opaque_buf, opaque_len) };

    unsafe { *opaque_data_size = opaque_len };

    for (i, b) in opaque.iter_mut().enumerate() {
        *b = i as u8;
    }

    true
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        libspdm_rs::spdm_version_number_t,
        u8,
        usize,
        *const c_void,
        *mut c_void,
        *mut usize,
    ) -> bool,
    libspdm_challenge_opaque_data
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_encap_challenge_opaque_data(
    _spdm_context: *mut c_void,
    _spdm_version: libspdm_rs::spdm_version_number_t,
    _slot_id: u8,
    _request_context_size: usize,
    _request_context: *const c_void,
    opaque_data: *mut c_void,
    opaque_data_size: *mut usize,
) -> bool {
    let opaque_len = unsafe { OPAQUE_SIZE.min(*opaque_data_size) };
    let opaque_buf = opaque_data as *mut u8;
    let opaque = unsafe { from_raw_parts_mut(opaque_buf, opaque_len) };

    unsafe { *opaque_data_size = opaque_len };

    for (i, b) in opaque.iter_mut().enumerate() {
        *b = i as u8;
    }

    true
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        libspdm_rs::spdm_version_number_t,
        u8,
        usize,
        *const c_void,
        *mut c_void,
        *mut usize,
    ) -> bool,
    libspdm_encap_challenge_opaque_data
);
