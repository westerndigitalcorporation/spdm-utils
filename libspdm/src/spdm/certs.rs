// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! Certificate chain helpers and responder certificate callbacks.

use super::signing::libspdm_write_certificate_to_nvm;
use super::*;
use crate::libspdm_rs::*;

/// for the LIBSPDM_DATA_BASE_HASH_ALGO data.
///
/// # Parameter
///
/// * `path`: Path to certificate
/// * `asym_algo`: Indicates the asymmetric algorithm.
/// * `hash_algo`: Indicates the hashing algorithm.
///
/// # Returns
///
/// Returns an owned `Vec<u8>` containing the certificate chain. The
/// caller controls its lifetime: if the chain is being handed to
/// `libspdm_set_data(LIBSPDM_DATA_LOCAL_PUBLIC_CERT_CHAIN, ...)` then
/// libspdm stores the raw pointer (no copy) and the buffer must outlive
/// the SPDM context — `Box::leak`/`mem::forget` it in that case. For
/// APIs that copy the data (e.g. `libspdm_set_certificate`) the buffer
/// can be dropped after the call.
///
/// # Panics
///
/// Panics if `path` is invalid or if a file I/O error occurs.
/// Panics if the cert chain failed to verify in `libspdm`
pub fn get_local_certchain(
    buffer: &[u8],
    _asym_algo: u32,
    hash_algo: u32,
    _is_requester_cert: bool,
) -> Vec<u8> {
    let mut root_cert_buffer: *const u8 = ptr::null_mut();
    let mut root_cert_size = 0;

    let buffer_len = buffer.len();

    if unsafe {
        !libspdm_rs::libspdm_x509_get_cert_from_cert_chain(
            buffer.as_ptr(),
            buffer_len,
            0,
            &mut root_cert_buffer,
            &mut root_cert_size,
        )
    } {
        panic!("Unable to get cert from x509");
    }

    let digest_size = unsafe { libspdm_rs::libspdm_get_hash_size(hash_algo) as usize };

    let header_size = core::mem::size_of::<libspdm_rs::spdm_cert_chain_t>();
    let cert_chain_size = header_size + digest_size + buffer_len;
    let mut cert_chain = vec![0u8; cert_chain_size];

    // SAFETY: `cert_chain` is at least `size_of::<spdm_cert_chain_t>()`
    // bytes and `Vec<u8>` allocations on the global allocator are
    // sufficiently aligned for a `u32` write.
    let cert_chain_hdr =
        unsafe { &mut *(cert_chain.as_mut_ptr() as *mut libspdm_rs::spdm_cert_chain_t) };
    cert_chain_hdr.length = cert_chain_size as u32;

    unsafe {
        if !libspdm_rs::libspdm_hash_all(
            hash_algo,
            root_cert_buffer as *const _ as *const c_void,
            root_cert_size,
            cert_chain.as_mut_ptr().add(header_size),
        ) {
            panic!("Unable to hash data");
        }
    }

    cert_chain[header_size + digest_size..].copy_from_slice(buffer);

    cert_chain
}

/// return if current code is running in a trusted environment.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_is_in_trusted_environment(
    _spdm_context: *mut c_void,
    _session_id: *const u32,
) -> bool {
    true
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(*mut c_void, *const u32) -> bool,
    libspdm_is_in_trusted_environment
);

/// Return the size of storage space for a certificate chain in a specific slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_get_cert_chain_slot_storage_size(
    _spdm_context: *mut c_void,
    _slot_id: u8,
) -> u32 {
    libspdm_rs::SPDM_MAX_CERTIFICATE_CHAIN_SIZE_14
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(*mut c_void, u8) -> u32,
    libspdm_get_cert_chain_slot_storage_size
);

/// # Summary
///
/// Refresh the spdm_context local certificate after a successful
/// SET_CERTIFICATE. This is a port of the sample
/// `libspdm_update_local_cert_chain()` from
/// `os_stub/spdm_device_secret_lib_sample/set_cert.c`.
///
/// After a successful SET_CERTIFICATE this callback is called. The new and
/// old certificates are supplied as arguments. This function stores the new
/// certificate chain in non-volatile memory. If the `cert_chain` is NULL
/// and `cert_chain_size` is 0, the certificate chain is erased instead.
///
/// If a reset isn't required, then the local certificate chain is updated
/// in libspdm (`LIBSPDM_DATA_LOCAL_PUBLIC_CERT_CHAIN`) to reference the new
/// chain. The buffer for the new chain is intentionally leaked, as libspdm
/// stores the raw pointer for the lifetime of the context.
///
/// # Parameter
///
/// * `spdm_context`: The SPDM context
/// * `slot_id`: The number of slot for the certificate chain
/// * `key_pair_id`: The KeyPairID from the request, or 0 if
///                  MULTI_KEY_CONN_RSP is false
/// * `base_hash_algo`: Indicates the negotiated hash algorithm
/// * `base_asym_algo`: Indicates the negotiated signing algorithms
/// * `pqc_asym_algo`: Indicates the negotiated PQC signing algorithms
/// * `hash_size`: Size of the negotiated base hash
/// * `old_cert_chain`: Pointer to the current certificate chain
/// * `old_cert_chain_size`: Size of the current certificate chain
/// * `cert_chain`: The new certificate chain, or NULL to erase
/// * `cert_chain_size`: Size of the new certificate chain, updated with the
///                      final size for the ALIAS_CERT model
/// * `cert_model`: The certificate model (one of
///                 SPDM_CERTIFICATE_INFO_CERT_MODEL_*)
/// * `need_reset`: Indicates whether the device needs to be reset to
///                 complete, on input CERT_INSTALL_RESET_CAP
/// * `is_busy`: Set to true if the chain can not be written now, but may
///              succeed later
///
/// # Returns
///
/// True if the certificate chain was successfully written to non-volatile
/// memory and set in libspdm, otherwise false
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_update_local_cert_chain(
    spdm_context: *mut c_void,
    _session_id: *const u32,
    slot_id: u8,
    _key_pair_id: u8,
    base_hash_algo: u32,
    _base_asym_algo: u32,
    _pqc_asym_algo: u32,
    hash_size: usize,
    old_cert_chain: *const c_void,
    old_cert_chain_size: usize,
    cert_chain: *const c_void,
    cert_chain_size: *mut usize,
    cert_model: u8,
    _need_reset: *mut bool,
    _is_busy: *mut bool,
) -> bool {
    if slot_id as u32 >= SPDM_MAX_SLOT_COUNT {
        return false;
    }

    let header_size = core::mem::size_of::<spdm_cert_chain_t>() + hash_size;
    let chain_size = unsafe { *cert_chain_size };

    if !cert_chain.is_null() && chain_size != 0 {
        if chain_size < header_size {
            return false;
        }

        // Store the certificates (without the `spdm_cert_chain_t` header
        // and the root certificate hash) to non-volatile memory
        let chain = unsafe { (cert_chain as *const u8).add(header_size) as *const c_void };
        let slice = unsafe { from_raw_parts(chain as *const u8, chain_size - header_size) };

        if libspdm_write_certificate_to_nvm(slot_id, slice, cert_model).is_err() {
            return false;
        }
    } else {
        // Erasing the chain
        if libspdm_write_certificate_to_nvm(slot_id, &[], cert_model).is_err() {
            return false;
        }
    }

    let new_buffer: Option<Box<[u8]>> = if cert_chain.is_null() || chain_size == 0 {
        None
    } else {
        let new_chain = unsafe { from_raw_parts(cert_chain as *const u8, chain_size) };

        match cert_model as u32 {
            // Device/generic certificate model: replace the entire local
            // chain
            SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT
            | SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT => {
                Some(new_chain.to_vec().into_boxed_slice())
            }
            SPDM_CERTIFICATE_INFO_CERT_MODEL_ALIAS_CERT => {
                // Alias Cert Model: the new `cert_chain` contains a partial
                // certificate chain from the root CA to the Device
                // Certificate CA. Replace the old certificates up to the
                // Device Certificate CA and keep the rest. Then update the
                // hash and the size.
                let new_certs = &new_chain[header_size..];

                let mut old_certs: &[u8] = &[];
                let mut mutable_cert_offset = 0;

                if !old_cert_chain.is_null() && old_cert_chain_size >= header_size {
                    old_certs = unsafe {
                        from_raw_parts(
                            (old_cert_chain as *const u8).add(header_size),
                            old_cert_chain_size - header_size,
                        )
                    };

                    // First, find the offset of the Device Certificate CA
                    // in the old certs. This should contain the Hardware
                    // identity OID.
                    let mut cert_index = 0;
                    loop {
                        let mut cert: *const u8 = ptr::null();
                        let mut cert_size: usize = 0;

                        if !unsafe {
                            libspdm_rs::libspdm_x509_get_cert_from_cert_chain(
                                old_certs.as_ptr(),
                                old_certs.len(),
                                cert_index,
                                &mut cert,
                                &mut cert_size,
                            )
                        } {
                            return false;
                        }

                        mutable_cert_offset += cert_size;

                        if unsafe { libspdm_rs::libspdm_contains_hardware_id_oid(cert, cert_size) }
                        {
                            // We found the Device Certificate CA
                            break;
                        }

                        cert_index += 1;
                    }
                }

                // The new chain is made up of the new immutable certificates
                // followed by the old mutable certificates
                let new_chain_size = (old_certs.len() - mutable_cert_offset) + chain_size;
                let mut buffer = alloc::vec![0u8; new_chain_size];

                // Copy the new immutable certificates
                buffer[header_size..header_size + new_certs.len()].copy_from_slice(new_certs);
                // Copy the old mutable certificates
                buffer[header_size + new_certs.len()..]
                    .copy_from_slice(&old_certs[mutable_cert_offset..]);

                // Update the size
                unsafe { *cert_chain_size = new_chain_size };

                // Update the length field of the chain header
                buffer[0..core::mem::size_of::<spdm_cert_chain_t>()]
                    .copy_from_slice(&(new_chain_size as u32).to_le_bytes());

                // Update the root certificate hash
                let mut root_cert: *const u8 = ptr::null();
                let mut root_cert_len: usize = 0;
                if !unsafe {
                    libspdm_rs::libspdm_x509_get_cert_from_cert_chain(
                        buffer[header_size..].as_ptr(),
                        new_chain_size - header_size,
                        0,
                        &mut root_cert,
                        &mut root_cert_len,
                    )
                } {
                    return false;
                }
                if !unsafe {
                    libspdm_rs::libspdm_hash_all(
                        base_hash_algo,
                        root_cert as *const c_void,
                        root_cert_len,
                        buffer[core::mem::size_of::<spdm_cert_chain_t>()..].as_mut_ptr(),
                    )
                } {
                    return false;
                }

                Some(buffer.into_boxed_slice())
            }
            _ => return false,
        }
    };

    // libspdm stores the raw pointer (no copy) for the lifetime of the
    // context, so leak the buffer intentionally. The old certificate chain
    // can be freed at this point, as we can't free() the previous buffer
    // stored in libspdm, implementations need to keep track of the buffer
    // separately.
    let (chain_ptr, chain_len) = match new_buffer {
        Some(chain) => {
            let chain: &'static mut [u8] = Box::leak(chain);
            (chain.as_mut_ptr() as *const c_void, chain.len())
        }
        None => (ptr::null(), 0),
    };

    let parameter = libspdm_rs::libspdm_data_parameter_t::new_local(slot_id);
    let status = unsafe {
        libspdm_rs::libspdm_set_data(
            spdm_context,
            libspdm_data_type_t_LIBSPDM_DATA_LOCAL_PUBLIC_CERT_CHAIN,
            &parameter as *const libspdm_rs::libspdm_data_parameter_t,
            chain_ptr,
            chain_len,
        )
    };

    !LibspdmReturnStatus::libspdm_status_is_error(status)
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        *const u32,
        u8,
        u8,
        u32,
        u32,
        u32,
        usize,
        *const c_void,
        usize,
        *const c_void,
        *mut usize,
        u8,
        *mut bool,
        *mut bool,
    ) -> bool,
    libspdm_update_local_cert_chain
);

/// # Summary
///
/// HAL callback queried by the responder inside `CHALLENGE_AUTH` to decide
/// whether basic mutual authentication should be initiated for this challenge.
///
/// # Parameter
///
/// * `spdm_context`: The SPDM context
/// * `spdm_version`: The SPDM version
/// * `slot_id`: Slot ID of the responder's certificate being challenged
/// * `request_context_size`: Size in bytes of the request context
/// * `request_context`: A pointer to the request context, if any
///
/// # Returns
///
/// True if `MUT_AUTH_CAP` is set in the local capability flags, false otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_challenge_start_mut_auth(
    spdm_context: *mut c_void,
    _spdm_version: libspdm_rs::spdm_version_number_t,
    _slot_id: u8,
    _request_context_size: usize,
    _request_context: *const c_void,
) -> bool {
    let parameter = libspdm_rs::libspdm_data_parameter_t::new_local(0);
    let mut flags: u32 = 0;
    let mut data_size = core::mem::size_of::<u32>();

    let ret = unsafe {
        libspdm_rs::libspdm_get_data(
            spdm_context,
            libspdm_data_type_t_LIBSPDM_DATA_CAPABILITY_FLAGS,
            &parameter as *const libspdm_rs::libspdm_data_parameter_t,
            &mut flags as *mut _ as *mut c_void,
            &mut data_size,
        )
    };

    if LibspdmReturnStatus::libspdm_status_is_error(ret) {
        return false;
    }
    flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP != 0
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        libspdm_rs::spdm_version_number_t,
        u8,
        usize,
        *const c_void,
    ) -> bool,
    libspdm_challenge_start_mut_auth
);

/// # Summary
///
/// HAL callback queried by the responder inside `KEY_EXCHANGE_RSP` to decide
/// whether session-based mutual authentication should be initiated for the
/// new session.
///
/// # Parameter
///
/// * `spdm_context`: The SPDM context
/// * `session_id`: The session ID being established
/// * `spdm_version`: The SPDM version
/// * `slot_id`: Slot ID of the responder's certificate
/// * `req_slot_id`: On output, the slot ID the requester should use for
///                  mutual authentication
/// * `session_policy`: Session policy bits
/// * `opaque_data_length`: Size in bytes of the opaque data
/// * `opaque_data`: A pointer to the opaque data, if any
/// * `mandatory_mut_auth`: On output, whether mutual authentication is
///                         required for the session to establish
///
/// # Returns
///
/// `SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST` if
/// `MUT_AUTH_CAP` is set in the local capability flags, 0 otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_key_exchange_start_mut_auth(
    spdm_context: *mut c_void,
    _session_id: u32,
    _spdm_version: libspdm_rs::spdm_version_number_t,
    _slot_id: u8,
    _req_slot_id: *mut u8,
    _session_policy: u8,
    _opaque_data_length: usize,
    _opaque_data: *const c_void,
    mandatory_mut_auth: *mut bool,
) -> u8 {
    let parameter = libspdm_rs::libspdm_data_parameter_t::new_local(0);
    let mut flags: u32 = 0;
    let mut data_size = core::mem::size_of::<u32>();

    if !mandatory_mut_auth.is_null() {
        unsafe { *mandatory_mut_auth = true };
    }

    let ret = unsafe {
        libspdm_rs::libspdm_get_data(
            spdm_context,
            libspdm_data_type_t_LIBSPDM_DATA_CAPABILITY_FLAGS,
            &parameter as *const libspdm_rs::libspdm_data_parameter_t,
            &mut flags as *mut _ as *mut c_void,
            &mut data_size,
        )
    };

    if LibspdmReturnStatus::libspdm_status_is_error(ret) {
        return 0;
    }

    if flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP != 0 {
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST as u8
    } else {
        0
    }
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        u32,
        libspdm_rs::spdm_version_number_t,
        u8,
        *mut u8,
        u8,
        usize,
        *const c_void,
        *mut bool,
    ) -> u8,
    libspdm_key_exchange_start_mut_auth
);
