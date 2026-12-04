// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! Requester and responder asynchronous data signing callbacks and
//! certificate signing request (CSR) generation.

use super::*;
use crate::libspdm_rs::*;

/// Returns the `certs/bank-*/` directory name for the given PQC algorithm bitmask.
#[cfg(not(feature = "no_std"))]
pub fn pqc_bank_dir(pqc_asym_algo: u32) -> &'static str {
    match pqc_asym_algo {
        libspdm_rs::SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44 => "bank-mldsa44",
        libspdm_rs::SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65 => "bank-mldsa65",
        libspdm_rs::SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87 => "bank-mldsa87",
        _ => panic!("unsupported pqc_asym_algo: 0x{:x}", pqc_asym_algo),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_requester_data_sign(
    _spdm_context: *mut c_void,
    spdm_version: libspdm_rs::spdm_version_number_t,
    _key_pair_id: u8,
    op_code: u8,
    req_base_asym_alg: u16,
    req_pqc_asym_alg: u32,
    base_hash_algo: u32,
    is_data_hash: bool,
    message: *const u8,
    message_size: usize,
    signature: *mut u8,
    sig_size: *mut usize,
) -> bool {
    let mut context: *mut c_void = ptr::null_mut();

    #[cfg(not(feature = "no_std"))]
    if req_pqc_asym_alg != 0 {
        let bank = pqc_bank_dir(req_pqc_asym_alg);
        let key_path = format!("certs/{}/slot0/end_requester.key", bank);

        let path = Path::new(&key_path);
        let buffer = fs::read(path).expect("couldn't open PQC requester key");
        let buffer_len = buffer.len();
        let key_buffer_layout = Layout::from_size_align(buffer_len, 8).unwrap();
        let key_buffer = unsafe { alloc(key_buffer_layout) };
        unsafe { key_buffer.copy_from(buffer.as_ptr(), buffer_len) };

        let result = unsafe {
            libspdm_req_pqc_asym_get_private_key_from_pem(
                req_pqc_asym_alg,
                key_buffer,
                buffer_len,
                ptr::null_mut(),
                &mut context,
            )
        };
        if !result {
            unsafe { key_buffer.write_bytes(0, buffer_len) };
            unsafe { dealloc(key_buffer, key_buffer_layout) };
            return false;
        }

        let result = if is_data_hash {
            unsafe {
                libspdm_req_pqc_asym_sign_hash(
                    spdm_version,
                    op_code,
                    req_pqc_asym_alg,
                    base_hash_algo,
                    context,
                    message,
                    message_size,
                    signature,
                    sig_size,
                )
            }
        } else {
            unsafe {
                libspdm_req_pqc_asym_sign(
                    spdm_version,
                    op_code,
                    req_pqc_asym_alg,
                    base_hash_algo,
                    context,
                    message,
                    message_size,
                    signature,
                    sig_size,
                )
            }
        };

        unsafe { libspdm_req_pqc_asym_free(req_pqc_asym_alg, context) };
        unsafe { key_buffer.write_bytes(0, buffer_len) };
        unsafe { dealloc(key_buffer, key_buffer_layout) };

        return result;
    }

    let buffer;

    #[cfg(feature = "no_std")]
    {
        buffer = include_bytes!("../../../certs/bank-ecc384/slot0/end_requester.key");
    }
    #[cfg(not(feature = "no_std"))]
    let file_data;
    #[cfg(not(feature = "no_std"))]
    {
        let path = Path::new("certs/bank-ecc384/slot0/end_requester.key");
        file_data = fs::read(path).expect("couldn't open end_requester.key");
        buffer = file_data.as_slice();
    }

    let buffer_len = buffer.len();
    let key_buffer_layout = Layout::from_size_align(buffer_len, 8).unwrap();
    let key_buffer = unsafe { alloc(key_buffer_layout) };
    unsafe { key_buffer.copy_from(buffer.as_ptr(), buffer_len) };

    let result = unsafe {
        libspdm_req_asym_get_private_key_from_pem(
            req_base_asym_alg,
            key_buffer,
            buffer_len,
            ptr::null_mut(),
            &mut context,
        )
    };
    if !result {
        unsafe { key_buffer.write_bytes(0, buffer_len) };
        unsafe { dealloc(key_buffer, key_buffer_layout) };
        return false;
    }

    let result = if is_data_hash {
        unsafe {
            libspdm_req_asym_sign_hash(
                spdm_version,
                op_code,
                req_base_asym_alg,
                base_hash_algo,
                context,
                message,
                message_size,
                signature,
                sig_size,
            )
        }
    } else {
        unsafe {
            libspdm_req_asym_sign(
                spdm_version,
                op_code,
                req_base_asym_alg,
                base_hash_algo,
                context,
                message,
                message_size,
                signature,
                sig_size,
            )
        }
    };
    unsafe { libspdm_req_asym_free(req_base_asym_alg, context) };
    unsafe { key_buffer.write_bytes(0, buffer_len) };
    unsafe { dealloc(key_buffer, key_buffer_layout) };

    result
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        libspdm_rs::spdm_version_number_t,
        u8,
        u8,
        u16,
        u32,
        u32,
        bool,
        *const u8,
        usize,
        *mut u8,
        *mut usize,
    ) -> bool,
    libspdm_requester_data_sign
);

/// # Summary
///
/// Sign an SPDM message data
///
/// # Parameter
///
/// * `spdm_version`: The SPDM version
/// * `op_code`: Operation code
/// * `base_asym_algo`: Indicates the signing algorithm
/// * `base_hash_algo`: Indicates the hash algorithm
/// * `is_data_hash`: Indicate the message type. true: raw message before hash,
///                   false: message hash
///
/// * `message`: A pointer to a message to be signed
/// * `message_size`: The size in bytes of the message to be signed
/// * `signature`: A pointer to a destination buffer to store the signature
/// * `sig_size`: On input, indicates the size in bytes of the destination
///                 buffer to store the signature
///               On output, indicates the size in bytes of the signature in
///                 the buffer
///
/// # Returns
///
/// True  signing success, false otherwise
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_responder_data_sign(
    _spdm_context: *mut c_void,
    spdm_version: libspdm_rs::spdm_version_number_t,
    _key_pair_id: u8,
    op_code: u8,
    base_asym_algo: u32,
    pqc_asym_algo: u32,
    base_hash_algo: u32,
    is_data_hash: bool,
    message: *const u8,
    message_size: usize,
    signature: *mut u8,
    sig_size: *mut usize,
) -> bool {
    let mut context: *mut c_void = ptr::null_mut();

    #[cfg(not(feature = "no_std"))]
    if pqc_asym_algo != 0 {
        let key_path = match pqc_asym_algo {
            libspdm_rs::SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87 => {
                "certs/bank-mldsa87/slot0/end_responder.key"
            }
            _ => panic!("unsupported pqc_asym_algo: 0x{:x}", pqc_asym_algo),
        };

        let path = Path::new(key_path);
        let buffer = fs::read(path).expect("couldn't open PQC responder key");
        let buffer_len = buffer.len();
        let key_buffer_layout = Layout::from_size_align(buffer_len, 8).unwrap();
        let key_buffer = unsafe { alloc(key_buffer_layout) };
        unsafe { key_buffer.copy_from(buffer.as_ptr(), buffer_len) };

        let result = unsafe {
            libspdm_pqc_asym_get_private_key_from_pem(
                pqc_asym_algo,
                key_buffer,
                buffer_len,
                ptr::null_mut(),
                &mut context,
            )
        };
        if !result {
            unsafe { key_buffer.write_bytes(0, buffer_len) };
            unsafe { dealloc(key_buffer, key_buffer_layout) };
            return false;
        }

        let result = if is_data_hash {
            unsafe {
                libspdm_pqc_asym_sign_hash(
                    spdm_version,
                    op_code,
                    pqc_asym_algo,
                    base_hash_algo,
                    context,
                    message,
                    message_size,
                    signature,
                    sig_size,
                )
            }
        } else {
            unsafe {
                libspdm_pqc_asym_sign(
                    spdm_version,
                    op_code,
                    pqc_asym_algo,
                    base_hash_algo,
                    context,
                    message,
                    message_size,
                    signature,
                    sig_size,
                )
            }
        };

        unsafe { libspdm_pqc_asym_free(pqc_asym_algo, context) };
        unsafe { key_buffer.write_bytes(0, buffer_len) };
        unsafe { dealloc(key_buffer, key_buffer_layout) };

        return result;
    }

    let buffer;

    #[cfg(feature = "no_std")]
    {
        buffer = include_bytes!("../../../certs/bank-ecc384/slot0/end_responder.key");
    }
    #[cfg(not(feature = "no_std"))]
    let file_data;
    #[cfg(not(feature = "no_std"))]
    {
        let path = Path::new("certs/bank-ecc384/slot0/end_responder.key");
        file_data = fs::read(path).expect("couldn't open end_responder.key");
        buffer = file_data.as_slice();
    }

    let buffer_len = buffer.len();

    let key_buffer_layout = Layout::from_size_align(buffer_len, 8).unwrap();
    let key_buffer = unsafe { alloc(key_buffer_layout) };

    unsafe { key_buffer.copy_from(buffer.as_ptr(), buffer_len) };

    let result = unsafe {
        libspdm_asym_get_private_key_from_pem(
            base_asym_algo,
            key_buffer,
            buffer_len,
            ptr::null_mut(),
            &mut context,
        )
    };
    if !result {
        unsafe { key_buffer.write_bytes(0, buffer_len) };
        unsafe { dealloc(key_buffer, key_buffer_layout) };
        return false;
    }

    let result = if is_data_hash {
        unsafe {
            libspdm_asym_sign_hash(
                spdm_version,
                op_code,
                base_asym_algo,
                base_hash_algo,
                context,
                message,
                message_size,
                signature,
                sig_size,
            )
        }
    } else {
        unsafe {
            libspdm_asym_sign(
                spdm_version,
                op_code,
                base_asym_algo,
                base_hash_algo,
                context,
                message,
                message_size,
                signature,
                sig_size,
            )
        }
    };
    unsafe { libspdm_asym_free(base_asym_algo, context) };
    unsafe { key_buffer.write_bytes(0, buffer_len) };
    unsafe { dealloc(key_buffer, key_buffer_layout) };

    result
}

#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        libspdm_rs::spdm_version_number_t,
        u8,
        u8,
        u32,
        u32,
        u32,
        bool,
        *const u8,
        usize,
        *mut u8,
        *mut usize,
    ) -> bool,
    libspdm_responder_data_sign
);

/// # Summary
///
/// Saves a certificate pointed to by `cert_chain` to device non-volatile memory
/// into the respective `slot_id`.
///
/// True if certificate saved to NV successfully, otherwise, false
#[cfg(not(feature = "no_std"))]
type WriteCertError = std::io::Error;
#[cfg(feature = "no_std")]
type WriteCertError = ();

pub(crate) fn libspdm_write_certificate_to_nvm(
    slot_id: u8,
    cert_chain: &[u8],
    cert_model: u8,
) -> Result<(), WriteCertError> {
    #[cfg(feature = "no_std")]
    {
        todo!("implement: non-volatile storage");
    }
    #[cfg(not(feature = "no_std"))]
    {
        let dir_name;
        match cert_model as u32 {
            SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT
            | SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT => {
                dir_name = format!("certs/bank-ecc384/device/slot{}", slot_id);
            }
            SPDM_CERTIFICATE_INFO_CERT_MODEL_ALIAS_CERT => {
                dir_name = format!("certs/bank-ecc384/alias/slot{}", slot_id);
            }
            _ => unreachable!(),
        }

        let file_name = format!("{}/immutable.der", dir_name);
        let path = Path::new(&file_name);

        std::fs::create_dir_all(dir_name)?;

        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
        {
            Err(why) => panic!("couldn't open {}: {}", path.display(), why),
            Ok(file) => file,
        };

        let mut writer = BufWriter::new(file);

        writer.write_all(cert_chain)?;

        Ok(())
    }
}

/// # Summary
///
/// Generates a CSR to device non-volatile memory into the respective
/// `slot_id`. Once saved, import the file and use it as the certificate
///
/// # Parameter
///
/// * `base_hash_algo`: Indicates the hash algo for signing
/// * `base_asym_algo`: The asymmetric public key to set
/// * `need_reset`: The device needs reset to generate a CSR
/// * `requester_info`: Requester information to generate a CSR
/// * `requester_info_length`: The length of `requester_info`
/// * `csr_len`: For input, csr_len is the size of store CSR buffer.
///              For output, csr_len is CSR len for DER format
///
/// * `csr_pointer`: For input, csr_pointer is buffer address to store CSR.
///                  For output, csr_pointer is address for stored CSR.
///                  The csr_pointer address will be changed.
///
/// * `req_cert_model`:     libspdm Certificate model
/// * `req_csr_tracking_tag`: Responder provided CsrTrackingTag (>=SPDM1.3)
/// * `overwrite`:        If set, the Responder shall stop processing any existing GET_CSR
///                       request and overwrite it with this request.
///
/// # Returns
///
/// True if CSR generation was a success, false otherwise
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_gen_csr(
    _spdm_context: *mut c_void,
    _session_id: *const u32,
    base_hash_algo: u32,
    base_asym_algo: u32,
    _pqc_asym_algo: u32,
    need_reset: *mut bool,
    _request: *const c_void,
    _request_size: usize,
    requester_info: *mut u8,
    requester_info_length: usize,
    _opaque_data: *mut u8,
    _opaque_data_length: u16,
    csr_len: *mut usize,
    csr_pointer: *mut u8,
    req_cert_model: u8,
    req_csr_tracking_tag: *mut u8,
    _req_key_pair_id: u8,
    overwrite: bool,
    _is_busy: *mut bool,
    _unexpected_request: *mut bool,
) -> bool {
    let mut ec_context: *mut c_void = ptr::null_mut();
    let csr_buffer_size: usize = unsafe { *csr_len };
    let key_buffer;

    // TODO: The CSR generation supported by spdm-utils based responder does
    //       not currently support CSR caching, i.e in a situation where the
    //       responder needs a reset to process a GET_CSR request.
    //       So an spdm-utils requester should never request to see a cached
    //       CSR using a csr_tracking_tag value of [1, 7].
    if !req_csr_tracking_tag.is_null() && unsafe { *req_csr_tracking_tag } != 0 {
        error!("GET_CSR: CSR tracking tags are not supported");
        return false;
    }

    // TODO: Overwrite is not supported
    if overwrite {
        error!("GET_CSR: Overwrite is not supported");
        return false;
    }

    let is_device_cert_model = req_cert_model == SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT as u8;

    unsafe { *need_reset = false };

    #[cfg(feature = "no_std")]
    {
        if is_device_cert_model {
            panic!("DeviceCert Model is unsupported");
        } else {
            key_buffer = include_bytes!("../../../certs/bank-ecc384/alias/slot0/device.key");
        }
    }
    #[cfg(not(feature = "no_std"))]
    let key_file_data;
    #[cfg(not(feature = "no_std"))]
    {
        let key_path = if is_device_cert_model {
            Path::new("certs/bank-ecc384/device/slot0/device.key")
        } else {
            Path::new("certs/bank-ecc384/alias/slot0/device.key")
        };
        key_file_data = fs::read(key_path).expect("couldn't open device.key");
        key_buffer = key_file_data.as_slice();
    }

    let key_buffer_len = key_buffer.len();

    let key_buffer_layout = Layout::from_size_align(key_buffer_len, 8).unwrap();
    let alloc_key_buffer = unsafe { alloc(key_buffer_layout) };

    unsafe { alloc_key_buffer.copy_from(key_buffer.as_ptr(), key_buffer_len) };

    let result = unsafe {
        libspdm_asym_get_private_key_from_pem(
            base_asym_algo,
            alloc_key_buffer,
            key_buffer_len,
            ptr::null_mut(),
            &mut ec_context,
        )
    };
    if !result {
        unsafe { alloc_key_buffer.write_bytes(0, key_buffer_len) };
        unsafe { dealloc(alloc_key_buffer, key_buffer_layout) };
        return false;
    }

    let cert_buffer;

    #[cfg(feature = "no_std")]
    {
        if is_device_cert_model {
            panic!("DeviceCert Model is unsupported");
        } else {
            cert_buffer = include_bytes!("../../../certs/bank-ecc384/alias/slot0/device.cert.der");
        }
    }
    #[cfg(not(feature = "no_std"))]
    let cert_file_data;
    #[cfg(not(feature = "no_std"))]
    {
        let cert_path = if is_device_cert_model {
            Path::new("certs/bank-ecc384/device/slot0/device.cert.der")
        } else {
            Path::new("certs/bank-ecc384/alias/slot0/device.cert.der")
        };
        cert_file_data = fs::read(cert_path).expect("couldn't open device.cert.der");
        cert_buffer = cert_file_data.as_slice();
    }

    let cert_buffer_len = cert_buffer.len();

    let cert_buffer_layout = Layout::from_size_align(cert_buffer_len, 8).unwrap();
    let mut alloc_cert_buffer = unsafe { alloc(cert_buffer_layout) };

    unsafe {
        libspdm_x509_construct_certificate(
            cert_buffer.as_ptr(),
            cert_buffer_len,
            &mut alloc_cert_buffer,
        )
    };

    let hash_nid = unsafe { libspdm_get_hash_nid(base_hash_algo) };
    let asym_nid = unsafe { libspdm_get_aysm_nid(base_asym_algo) };

    let subject_name =
        CString::new("C=AU,O=Western Digital Test,CN=Western Digital AN300 Test CSR").unwrap();

    let result = unsafe {
        // TODO: Support pqc_asym_nid
        libspdm_gen_x509_csr(
            hash_nid,
            asym_nid,
            0,
            requester_info,
            requester_info_length,
            !is_device_cert_model,
            ec_context,
            subject_name.into_raw(),
            csr_len,
            csr_pointer,
            alloc_cert_buffer as *mut c_void,
        )
    };

    unsafe { libspdm_asym_free(base_asym_algo, ec_context) };
    unsafe { alloc_key_buffer.write_bytes(0, key_buffer_len) };
    unsafe { dealloc(alloc_key_buffer, key_buffer_layout) };

    if csr_buffer_size < unsafe { *csr_len } {
        return false;
    }

    result
}

#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        *const u32,
        u32,
        u32,
        u32,
        *mut bool,
        *const c_void,
        usize,
        *mut u8,
        usize,
        *mut u8,
        u16,
        *mut usize,
        *mut u8,
        u8,
        *mut u8,
        u8,
        bool,
        *mut bool,
        *mut bool,
    ) -> bool,
    libspdm_gen_csr
);
