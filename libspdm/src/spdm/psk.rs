// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! Pre-shared key (PSK) handshake and master secret callbacks.

use super::*;
use crate::libspdm_rs::*;

// This has to be valid during the life of the program due to the way
// libspdm_set_data() utilizes this by pointer.
pub(crate) const PSK_HINT: [u8; PSK_LEN] = [0xff; PSK_LEN];
pub(crate) const PSK_LEN: usize = 11;

/// # Summary
///
///
/// Derive HMAC-based Expand key Derivation Function (HKDF) Expand, based upon
/// the negotiated HKDF algorithm.
///
/// # Parameter
///
/// * `_spdm_version`: The SPDM version
/// * `base_hash_algo`: Indicates the hash algorithm.
/// * `psk_hint`: Pointer to the user-supplied PSK Hint.
/// * `psk_hint_size`: PSK Hint size in bytes.
/// * `info`: Pointer to the application specific info.
/// * `info_size`: `info` size in bytes.
/// * `out`: Pointer to buffer to receive hkdf value.
/// * `out_size`: Size of hkdf bytes to generate.
///
/// # Returns
///
/// True if Hkdf generated successfully, false otherwise
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_psk_handshake_secret_hkdf_expand(
    _spdm_version: libspdm_rs::spdm_version_number_t,
    base_hash_algo: u32,
    psk_hint: *const u8,
    psk_hint_size: usize,
    info: *const u8,
    info_size: usize,
    out: *mut u8,
    out_size: usize,
) -> bool {
    if psk_hint.is_null() {
        return false;
    }

    let psk_hint = unsafe { from_raw_parts(psk_hint, psk_hint_size) };

    debug!("[PSK_HINT]: {:?} || SIZE {}", psk_hint, psk_hint_size);

    let mut psk;
    let psk_size: usize;

    // If no psk-hint or if the psk-hint matches what we expect
    // use the `TestPskData` data. Otherwise return an error
    if psk_hint_size == 0 || (psk_hint == PSK_HINT && psk_hint_size == PSK_LEN) {
        psk = *b"TestPskData\0";
        psk_size = psk.len();
    } else {
        return false;
    }

    debug!("[PSK]: {:x?}", psk);

    let mut m_libspdm_my_zero_filled_buffer: [u8; 64] = [0; 64];
    let mut handshake_secret: [u8; 64] = [0; 64];

    let buffer_ptr = m_libspdm_my_zero_filled_buffer.as_mut_ptr() as *const u8;
    let handshake_ptr = handshake_secret.as_mut_ptr();

    let hash_size = unsafe { libspdm_rs::libspdm_get_hash_size(base_hash_algo) as usize };
    let ret = unsafe {
        libspdm_rs::libspdm_hkdf_extract(
            base_hash_algo,
            psk.as_mut_ptr() as *const u8,
            psk_size,
            buffer_ptr,
            hash_size,
            handshake_ptr,
            hash_size,
        )
    };

    if !ret {
        return ret;
    }

    let ret = unsafe {
        libspdm_rs::libspdm_hkdf_expand(
            base_hash_algo,
            handshake_ptr,
            hash_size,
            info,
            info_size,
            out,
            out_size,
        )
    };

    unsafe {
        libspdm_rs::libspdm_zero_mem(&mut handshake_secret as *mut _ as *mut c_void, hash_size)
    };

    ret
}

#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        _spdm_version: libspdm_rs::spdm_version_number_t,
        base_hash_algo: u32,
        psk_hint: *const u8,
        psk_hint_size: usize,
        info: *const u8,
        info_size: usize,
        out: *mut u8,
        out_size: usize,
    ) -> bool,
    libspdm_psk_handshake_secret_hkdf_expand
);

/// # Summary
///
/// Derive HMAC-based Expand key Derivation Function (HKDF) Expand, based upon
/// the negotiated HKDF algorithm.
///
/// # Parameter
///
/// * `spdm_version`: The SPDM version
/// * `base_hash_algo`: Indicates the hash algorithm.
/// * `psk_hint`: Pointer to the user-supplied PSK Hint.
/// * `psk_hint_size`: PSK Hint size in bytes.
/// * `info`: Pointer to the application specific info.
/// * `info_size`: `info` size in bytes.
/// * `out`: Pointer to buffer to receive hkdf value.
/// * `out_size`: Size of hkdf bytes to generate.
///
/// # Returns
///
/// True if Hkdf generated successfully, false otherwise
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_psk_master_secret_hkdf_expand(
    spdm_version: libspdm_rs::spdm_version_number_t,
    base_hash_algo: u32,
    psk_hint: *const u8,
    psk_hint_size: usize,
    info: *const u8,
    info_size: usize,
    out: *mut u8,
    out_size: usize,
) -> bool {
    if psk_hint.is_null() {
        return false;
    }

    let psk_hint = unsafe { from_raw_parts(psk_hint, psk_hint_size) };

    debug!("[PSK_HINT]: {:?}", psk_hint);

    let mut psk;
    let psk_size: usize;

    // If no psk-hint or if the psk-hint matches what we expect
    // use the `TestPskData` data. Otherwise return an error
    if psk_hint_size == 0 || (psk_hint == PSK_HINT && psk_hint_size == PSK_LEN) {
        psk = *b"TestPskData\0";
        psk_size = psk.len();
    } else {
        return false;
    }

    debug!("[PSK]: {:x?}", psk);

    let mut m_libspdm_my_zero_filled_buffer: [u8; 64] = [0; 64];
    let mut handshake_secret: [u8; 64] = [0; 64];

    let buffer_ptr = m_libspdm_my_zero_filled_buffer.as_mut_ptr() as *const u8;
    let handshake_ptr = handshake_secret.as_mut_ptr();

    let hash_size = unsafe { libspdm_rs::libspdm_get_hash_size(base_hash_algo) as usize };
    let ret = unsafe {
        libspdm_rs::libspdm_hkdf_extract(
            base_hash_algo,
            psk.as_mut_ptr() as *const u8,
            psk_size,
            buffer_ptr,
            hash_size,
            handshake_ptr,
            hash_size,
        )
    };

    if !ret {
        return ret;
    }

    let hash_size_u16 = u16::try_from(hash_size).unwrap();
    let m_libspdm_bin_str0_len = core::mem::size_of::<u16>()
        + SPDM_VERSION_1_1_BIN_CONCAT_LABEL.len()
        + SPDM_BIN_STR_0_LABEL.len();
    let mut m_libspdm_bin_str0: Vec<u8> = Vec::with_capacity(m_libspdm_bin_str0_len);

    m_libspdm_bin_str0.extend_from_slice(&hash_size_u16.to_le_bytes());
    m_libspdm_bin_str0.extend_from_slice(SPDM_VERSION_1_1_BIN_CONCAT_LABEL);
    m_libspdm_bin_str0[6] = b'0' + ((spdm_version >> 12) & 0xF) as u8;
    m_libspdm_bin_str0[8] = b'0' + ((spdm_version >> 8) & 0xF) as u8;
    m_libspdm_bin_str0.extend_from_slice(SPDM_BIN_STR_0_LABEL);

    let mut salt1: [u8; 64] = [0; 64];

    let ret = unsafe {
        libspdm_rs::libspdm_hkdf_expand(
            base_hash_algo,
            handshake_ptr,
            hash_size,
            m_libspdm_bin_str0.as_ptr(),
            m_libspdm_bin_str0_len,
            salt1.as_mut_ptr(),
            hash_size,
        )
    };

    unsafe {
        libspdm_rs::libspdm_zero_mem(handshake_secret.as_mut_ptr() as *mut c_void, hash_size)
    };

    if !ret {
        return ret;
    }

    let mut master_secret: [u8; 64] = [0; 64];

    let ret = unsafe {
        libspdm_rs::libspdm_hkdf_extract(
            base_hash_algo,
            buffer_ptr,
            hash_size,
            salt1.as_mut_ptr(),
            hash_size,
            master_secret.as_mut_ptr(),
            hash_size,
        )
    };

    unsafe { libspdm_rs::libspdm_zero_mem(salt1.as_mut_ptr() as *mut c_void, hash_size) };

    if !ret {
        return ret;
    }

    let ret = unsafe {
        libspdm_rs::libspdm_hkdf_expand(
            base_hash_algo,
            master_secret.as_mut_ptr(),
            hash_size,
            info,
            info_size,
            out,
            out_size,
        )
    };

    unsafe { libspdm_rs::libspdm_zero_mem(master_secret.as_mut_ptr() as *mut c_void, hash_size) };
    ret
}

#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        spdm_version: libspdm_rs::spdm_version_number_t,
        base_hash_algo: u32,
        psk_hint: *const u8,
        psk_hint_size: usize,
        info: *const u8,
        info_size: usize,
        out: *mut u8,
        out_size: usize,
    ) -> bool,
    libspdm_psk_master_secret_hkdf_expand
);
