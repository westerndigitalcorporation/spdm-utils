// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! Contains all of the handlers for creating SPDM requests.

use crate::tcg_concise_evidence_binding::check_tcg_dice_evidence_binding;
use crate::*;
use libspdm::libspdm_rs::libspdm_data_parameter_t;
use libspdm::spdm::{LibspdmReturnStatus, SpdmContext, SpdmSessionInfo, get_local_certchain};
use libspdm::{libspdm_status_code, libspdm_status_construct, libspdm_status_source};
use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::path::Path;

const LIBSPDM_MAX_CSR_SIZE: usize = 0x1000;
const LIBSPDM_STATUS_INVALID_STATE_LOCAL: u32 = 0x80010003;
const LIBSPDM_STATUS_VERIF_FAIL: u32 = 0x80020001;
const LIBSPDM_STATUS_VERIF_NO_AUTHORITY: u32 = 0x80020003;
const LIBSPDM_STATUS_INVALID_CERT: u32 = 0x80030000;
/// # Summary
/// Setup the capabilities of the requester
///
/// Setup the capabilities of the requester. This matches the minimum required
/// by the CMA spec, see PCIe spec section 6.31.3 CMA/SPDM Rules
///
/// # Parameter
///
/// * `context`: The SPDM context
/// * `slot_id`: slot id for this session
/// * `asym_algo`: Asymmetric algorithm used
/// * `pqc_asym_algo`: PQC asymmetric algorithm bitmask (SPDM 1.4); 0 means none
/// * `hash_algo`: Hashing algorithm used
///
/// # Returns
///
/// Ok(()) on success
///
/// # Panics
///
/// Panics on any errors returned by `libspdm`
/// Panics on unsupported/invalid `slot_id`
/// Panics on invalid `context`
pub fn setup_capabilities(
    cntx: &SpdmContext,
    slot_id: u8,
    asym_algo: u32,
    pqc_asym_algo: u32,
    hash_algo: u32,
    dhe_groups: u16,
    aead_cipher_suites: u16,
) -> Result<(), ()> {
    {
        if slot_id >= 8 {
            return Err(());
        }

        let parameter = libspdm_data_parameter_t::new_local(slot_id);

        let data: u32 = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP
            | SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP
            | SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP
            | SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP
            | SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP
            | SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP
            | SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HBEAT_CAP
            | SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_UPD_CAP
            | SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP
            | SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP_REQUESTER;
        let _ = cntx.set_data(
            libspdm_data_type_t_LIBSPDM_DATA_CAPABILITY_FLAGS,
            &parameter,
            &data,
        );

        let data: u8 = 0x00;
        let _ = cntx.set_data(
            libspdm_data_type_t_LIBSPDM_DATA_CAPABILITY_CT_EXPONENT,
            &parameter,
            &data,
        );

        let data: u64 = 0x00;
        let _ = cntx.set_data(
            libspdm_data_type_t_LIBSPDM_DATA_CAPABILITY_RTT_US,
            &parameter,
            &data,
        );

        let data: u8 = 0x00;
        let _ = cntx.set_data(
            libspdm_data_type_t_LIBSPDM_DATA_MEASUREMENT_SPEC,
            &parameter,
            &data,
        );

        let data: u32 = asym_algo;
        let _ = cntx.set_data(
            libspdm_data_type_t_LIBSPDM_DATA_BASE_ASYM_ALGO,
            &parameter,
            &data,
        );

        let data: u32 = hash_algo;
        let _ = cntx.set_data(
            libspdm_data_type_t_LIBSPDM_DATA_BASE_HASH_ALGO,
            &parameter,
            &data,
        );

        if pqc_asym_algo != 0 {
            let data: u32 = pqc_asym_algo;
            if cntx
                .set_data(
                    libspdm_data_type_t_LIBSPDM_DATA_PQC_ASYM_ALGO,
                    &parameter,
                    &data,
                )
                .is_err()
            {
                error!("Failed to set [LIBSPDM_DATA_PQC_ASYM_ALGO]");
                return Err(());
            }

            let data: u32 = pqc_asym_algo;
            if cntx
                .set_data(
                    libspdm_data_type_t_LIBSPDM_DATA_REQ_PQC_ASYM_ALG,
                    &parameter,
                    &data,
                )
                .is_err()
            {
                error!("Failed to set [LIBSPDM_DATA_PQC_ASYM_ALGO]");
                return Err(());
            }

            // If PQC was set, default to using PQC if we can
            let data: bool = true;
            if cntx
                .set_data(
                    libspdm_data_type_t_LIBSPDM_DATA_ALGO_PRIORITY_PQC_FIRST,
                    &parameter,
                    &data,
                )
                .is_err()
            {
                error!("Failed to set [LIBSPDM_DATA_ALGO_PRIORITY_PQC_FIRST]");
                return Err(());
            }
        }

        let data: u16 = dhe_groups;
        if cntx
            .set_data(
                libspdm_data_type_t_LIBSPDM_DATA_DHE_NAME_GROUP,
                &parameter,
                &data,
            )
            .is_err()
        {
            error!("Failed to set [LIBSPDM_DATA_DHE_NAME_GROUP]");
            return Err(());
        }

        let data: u16 = aead_cipher_suites;
        let _ = cntx.set_data(
            libspdm_data_type_t_LIBSPDM_DATA_AEAD_CIPHER_SUITE,
            &parameter,
            &data,
        );

        let data: u16 = asym_algo as u16;
        let _ = cntx.set_data(
            libspdm_data_type_t_LIBSPDM_DATA_REQ_BASE_ASYM_ALG,
            &parameter,
            &data,
        );

        let data: u16 = SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM as u16;
        let _ = cntx.set_data(
            libspdm_data_type_t_LIBSPDM_DATA_KEY_SCHEDULE,
            &parameter,
            &data,
        );

        let data: u8 = SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1 as u8;
        let _ = cntx.set_data(
            libspdm_data_type_t_LIBSPDM_DATA_OTHER_PARAMS_SUPPORT,
            &parameter,
            &data,
        );

        let data: u8 = SPDM_MEASUREMENT_SPECIFICATION_DMTF as u8;
        if cntx
            .set_data(
                libspdm_data_type_t_LIBSPDM_DATA_MEASUREMENT_SPEC,
                &parameter,
                &data,
            )
            .is_err()
        {
            error!("Failed to set [LIBSPDM_DATA_MEASUREMENT_SPEC]");
            return Err(());
        }

        let data: u8 = LIBSPDM_MAX_CT_EXPONENT as u8;
        if cntx
            .set_data(
                libspdm_data_type_t_LIBSPDM_DATA_CAPABILITY_CT_EXPONENT,
                &parameter,
                &data,
            )
            .is_err()
        {
            error!("Failed to set [LIBSPDM_DATA_CAPABILITY_CT_EXPONENT]");
            return Err(());
        }

        let data: u32 = SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384
            | SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_512;
        if cntx
            .set_data(
                libspdm_data_type_t_LIBSPDM_DATA_MEASUREMENT_HASH_ALGO,
                &parameter,
                &data,
            )
            .is_err()
        {
            error!("Failed to set [LIBSPDM_DATA_MEASUREMENT_HASH_ALGO]");
            return Err(());
        }

        // Always provision the classical (ECC) requester cert chain up-front.
        // If PQC is later negotiated, [`update_certificate_chain`] swaps in
        // the matching PQC chain (banked architecture).
        let cert_path: std::path::PathBuf =
            format!("certs/bank-ecc384/alias/slot{slot_id}/end_requester.cert.der").into();
        let path = cert_path.as_path();

        let buffer_vec = match std::fs::read(path) {
            Err(why) => {
                error!("couldn't open {}: {}", path.display(), why);
                return Err(());
            }
            Ok(data) => data,
        };
        let buffer = buffer_vec.as_slice();

        let cert_chain = libspdm::spdm::get_local_certchain(buffer, asym_algo, hash_algo, true);
        if cntx.set_local_cert_chain(slot_id, cert_chain).is_err() {
            error!("Failed to set [LIBSPDM_DATA_LOCAL_PUBLIC_CERT_CHAIN]");
            return Err(());
        }

        let data: u8 = if slot_id < 8 {
            slot_id.saturating_add(1)
        } else {
            1
        };
        if cntx
            .set_data(
                libspdm_data_type_t_LIBSPDM_DATA_LOCAL_SUPPORTED_SLOT_MASK,
                &parameter,
                &data,
            )
            .is_err()
        {
            error!("Failed to set [LIBSPDM_DATA_LOCAL_SUPPORTED_SLOT_MASK]");
            return Err(());
        }
    }

    Ok(())
}

/// # Summary
///
/// Setup the capabilities of the requester. This matches the minimum required
/// by the CMA spec, see PCIe spec section 6.31.3 CMA/SPDM Rules
///
/// # Parameter
///
/// * `cntx_ptr`: The SPDM context
/// * `code`: Request code as specified by CLI arguments
/// * `session_info`: Struct containing current session information
///
/// # Returns
///
/// Ok(()) on success
/// Err(error_code) on `libspdm` failures
///
/// # Panics
///
/// Panics on any errors related to failed file I/Os
/// Panics on any unsupported `cert_slot_id`
/// Panics on invalid `cntx_ptr`
pub fn prepare_request(
    cntx: &SpdmContext,
    code: RequestCode,
    cert_slot_id: u8,
    cert_path: Option<String>,
    session_info: &mut SpdmSessionInfo,
) -> Result<(), u32> {
    let session = if session_info.session_id == 0 {
        None
    } else {
        Some(session_info.session_id)
    };

    match code {
        RequestCode::GetDigests {} => {
            let mut total_digest_buffer: [u8; 64 * 8] = [0; 64 * 8];
            let mut slot_mask = 0;

            cntx.get_digest(session, &mut slot_mask, &mut total_digest_buffer)?;

            info!("Device digest: {total_digest_buffer:x?}");
        }
        RequestCode::GetCertificate {
            tcg_dice_evidence_binding_checks,
        } => {
            if cert_slot_id >= 8 {
                error!(
                    "Requested slot-id({}) exceeds supported slots (0-7)",
                    cert_slot_id
                );
                return Err(1);
            }
            let mut cert_chain: [u8; LIBSPDM_MAX_CERT_CHAIN_SIZE as usize] =
                [0; LIBSPDM_MAX_CERT_CHAIN_SIZE as usize];
            let mut cert_chain_size = LIBSPDM_MAX_CERT_CHAIN_SIZE as usize;

            let ret = cntx
                .get_certificate(session, cert_slot_id, &mut cert_chain_size, &mut cert_chain)
                .err()
                .unwrap_or(0);

            // sizeof(spdm_cert_chain_t) + libspdm_get_hash_size(base_hash_algo)
            let hash_algo = cntx.get_base_hash_algo(cert_slot_id).unwrap().0;
            let cert_offset = SpdmContext::hash_size(hash_algo) as usize + 4;

            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                match ret {
                    LIBSPDM_STATUS_VERIF_FAIL
                    | LIBSPDM_STATUS_VERIF_NO_AUTHORITY
                    | LIBSPDM_STATUS_INVALID_CERT => {
                        // libspdm failed to verify the cert. We continue
                        // ahead to allow SPDM-Utils to dump the cert for
                        // debug and a second error check up ahead will
                        // report the failure to the user
                    }
                    _ => return Err(ret),
                }
            }
            // Write the cert_chain to a file, this can be used to compare against the original
            let file_name = format!("retrieved_slot_id{}", cert_slot_id);
            let path = Path::new(&file_name);

            let file = match OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)
            {
                Err(why) => {
                    error!("couldn't open {}: {}", path.display(), why);
                    return Err(1);
                }
                Ok(file) => file,
            };

            let mut writer = BufWriter::new(file);
            writer
                .write_all(&cert_chain[cert_offset..cert_chain_size])
                .unwrap();
            writer.flush().unwrap();

            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                match ret {
                    LIBSPDM_STATUS_VERIF_FAIL
                    | LIBSPDM_STATUS_VERIF_NO_AUTHORITY
                    | LIBSPDM_STATUS_INVALID_CERT => {
                        // This is the errors we skipped earlier
                        return Err(ret);
                    }
                    _ => unreachable!(),
                }
            }

            if tcg_dice_evidence_binding_checks {
                match check_tcg_dice_evidence_binding(cert_slot_id) {
                    Ok(_usage) => {}
                    Err(_e) => return Err(0),
                }
            }
        }
        RequestCode::Challenge { challenge_request } => {
            let mut measurement_hash: [u8; LIBSPDM_MAX_HASH_SIZE as usize] =
                [0; LIBSPDM_MAX_HASH_SIZE as usize];

            if let Some(c_req) = challenge_request {
                let libspdm_request_type = match c_req.as_str() {
                    "NO_MEASUREMENT_SUMMARY_HASH" => {
                        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH as u8
                    }
                    "TCB_COMPONENT_MEASUREMENT_HASH" => {
                        SPDM_CHALLENGE_REQUEST_TCB_COMPONENT_MEASUREMENT_HASH as u8
                    }
                    "ALL_MEASUREMENTS_HASH" => SPDM_CHALLENGE_REQUEST_ALL_MEASUREMENTS_HASH as u8,
                    _ => {
                        error!("Unsupported challenge request type ({})", c_req);
                        return Err(1);
                    }
                };
                if let Err(ret) = cntx.challenge(
                    session_info.slot_id,
                    libspdm_request_type,
                    &mut measurement_hash,
                ) {
                    println!(
                        "Failed to authenticate endpoint through the challenge-response protocol. libspdm error: 0x{:x}",
                        ret
                    );
                    return Err(ret);
                }
            } else {
                panic!("Challenge request not specified");
            }
        }
        RequestCode::GetVersion {} => {
            if let Err(ret) = cntx.get_version() {
                error!("Failed to issue GetVersion request: {ret:x?}");
                return Err(ret);
            }

            let parameter = libspdm_data_parameter_t::new_connection(session_info.slot_id);
            let mut spdm_version = spdm::SpdmVersionNumber(0);

            cntx.get_data(
                libspdm_data_type_t_LIBSPDM_DATA_SPDM_VERSION,
                &parameter,
                &mut spdm_version,
            )?;
            info!("Responder {}", spdm_version);
        }
        RequestCode::GetMeasurement {
            index,
            raw_bitstream,
        } => {
            let mut measurement_record: [u8; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize] =
                [0; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize];
            info!("Fetching measurement Index: 0x{:X}", index);

            if index as u32 == libspdm::libspdm_rs::SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS {
                let num_meas_block = cntx
                    .get_num_meas_blocks(session_info.slot_id, &mut measurement_record)?;
                info!(
                    "Device has {} measurement block(s) available",
                    num_meas_block
                );
            } else if index as u32 == libspdm::libspdm_rs::SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS {
                error!("Use `get-measurements` to fetch all measurement blocks");
                return Err(1);
            } else {
                let (_, measurement_record_length) = cntx.get_measurement(
                    session_info.slot_id,
                    raw_bitstream,
                    index as u32,
                    &mut measurement_record,
                )?;

                info!("Measurement index: 0x{:X}", index);
                info!("Measurement: {:x?}", &measurement_record[..measurement_record_length as usize]);
            }
        }
        RequestCode::GetMeasurements {} => {
            cntx.get_measurements(session_info.slot_id)?;
        }
        RequestCode::GetCapabilities {} => {
            let ret = cntx.get_capabilities().err().unwrap_or(0);
            if ret == LIBSPDM_STATUS_INVALID_STATE_LOCAL {
                warn!("GET_CAPABILITES was already issued");
            } else if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                error!("Failed to issue GetCapabilities request: {ret:x?}");
                return Err(ret);
            }
            get_responder_capabilities(cntx);
        }
        RequestCode::NegotiateAlgorithms {} => {
            let ret = cntx.negotiate_algorithms().err().unwrap_or(0);
            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                error!("Failed to issue NegotiateAlgorithms request: {ret:x?}");
                return Err(ret);
            }
            cntx.get_negotiated_algos(session_info.slot_id).unwrap();
        }
        RequestCode::Heartbeat {} => {
            let ret = cntx.heartbeat(session_info.session_id).err().unwrap_or(0);
            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                if libspdm_status_source!(ret) == LIBSPDM_SOURCE_CORE
                    && libspdm_status_code!(ret) == spdm::LIBSPDM_STATUS_UNSUPPORTED_CAP
                {
                    // Don't need to error here since it's the responder
                    // that does not support this feature.
                    error!("Responder does not support heartbeat capability");
                } else {
                    return Err(ret);
                }
            }
        }
        RequestCode::KeyUpdate { single_direction } => {
            let ret = cntx
                .key_update(session_info.session_id, single_direction)
                .err()
                .unwrap_or(0);

            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                if libspdm_status_source!(ret) == LIBSPDM_SOURCE_CORE
                    && libspdm_status_code!(ret) == spdm::LIBSPDM_STATUS_UNSUPPORTED_CAP
                {
                    // Don't need to error here since it's the responder
                    // that does not support this feature.
                    error!("Responder does not support key update capability");
                } else {
                    return Err(ret);
                }
            }
        }
        RequestCode::EncapsulatedSendReceive { secure_msg } => {
            if secure_msg && session_info.session_id == 0 {
                error!("Cannot do secure messsages with no session id established");
                return Err(LIBSPDM_STATUS_INVALID_STATE_LOCAL);
            }

            let ret = cntx.send_receive_encap_request(session).err().unwrap_or(0);

            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                if libspdm_status_source!(ret) == LIBSPDM_SOURCE_CORE
                    && libspdm_status_code!(ret) == spdm::LIBSPDM_STATUS_UNSUPPORTED_CAP
                {
                    // Don't need to error here since it's the responder
                    // that does not support this feature.
                    if secure_msg {
                        error!(
                            "Responder does not support Encapsulated Request capability with secure messages"
                        );
                    } else {
                        error!(
                            "Responder does not support Encapsulated Request capability with non-secure messages"
                        );
                    }
                } else {
                    return Err(ret);
                }
            }
        }
        RequestCode::EndSession {} => {
            let end_session_attributes = 0;
            cntx.stop_session(session_info.session_id, end_session_attributes)?;

            // END_SESSION is sent and the END_SESSION_ACK is received
            info!("SPDM session successfully ended");
        }
        RequestCode::GetCsr {} => {
            let mut csr_form_get_buffer: [u8; LIBSPDM_MAX_CSR_SIZE] = [0; LIBSPDM_MAX_CSR_SIZE];
            let csr_form_len = cntx.get_csr(&mut csr_form_get_buffer)?;

            let path = Path::new("csr_response.der");

            let file = match OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)
            {
                Err(why) => {
                    error!("couldn't open {}: {}", path.display(), why);
                    return Err(1);
                }
                Ok(file) => file,
            };

            let mut writer = BufWriter::new(file);
            writer
                .write_all(&csr_form_get_buffer[0..csr_form_len])
                .unwrap();

            info!("CSR Response: {:x?}", &csr_form_get_buffer[0..csr_form_len]);
        }
        RequestCode::SetCertificate {} => {
            if cert_slot_id >= 8 {
                error!(
                    "Requested slot-id({}) exceeds supported slots (0-7)",
                    cert_slot_id
                );
                return Err(1);
            }
            let asym_algo = cntx.get_base_asym_algo(cert_slot_id).unwrap().0;
            let hash_algo = cntx.get_base_hash_algo(cert_slot_id).unwrap().0;
            let file_path =
                cert_path.expect("Certificate path was not specified for SetCertificate");
            let path = Path::new(&file_path);

            let buffer_vec = match std::fs::read(path) {
                Err(why) => panic!("couldn't open {}: {}", path.display(), why),
                Ok(data) => data,
            };
            let buffer = buffer_vec.as_slice();

            let mut cert_chain = get_local_certchain(buffer, asym_algo, hash_algo, true);

            // For Slot 0 provisioning, the Requester should issue
            // SET_CERTIFICATE only in a trusted environment (such as a
            // secure manufacturing environment). For slots 1-7, if the
            // provisioning happens in a trusted environment, the
            // Requester should issue SET_CERTIFICATE inside a secure session.
            if cert_slot_id > 0 && session_info.session_id == 0 {
                error!("SET_CERTIFICATE for slots 1-7 inclusive requires a sescured session");
            }

            if session.is_none() {
                info!("Issuing SET_CERTIFICATE for slot {}", cert_slot_id);
            } else {
                info!(
                    "Issuing SET_CERTIFICATE for slot {} with a sescured session",
                    cert_slot_id
                );
            }

            let ret = cntx
                .set_certificate(session, cert_slot_id, &mut cert_chain)
                .err()
                .unwrap_or(0);

            // Check if the device responded with ResetRequired
            // If it did, let's respond with an Ok()
            if libspdm_status_code!(ret) == 0x12 {
                info!("Certificate has been set, device requires a restart");
                return Ok(());
            }

            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                return Err(ret);
            }

            info!(
                "Certificate has been set for slot-id (zero-based): {}",
                cert_slot_id
            );
        }
        RequestCode::VendorDefinedRequest {} => {
            unimplemented!()
        }
        RequestCode::RespondIfReady {} => {
            let ret = cntx
                .requester_respond_if_ready(session_info, 0)
                .err()
                .unwrap_or(0);

            const LIBSPDM_STATUS_ERROR_PEER: u32 =
                libspdm_status_construct!(LIBSPDM_SEVERITY_ERROR, LIBSPDM_SOURCE_CORE, 0x000a);

            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                if libspdm_status_source!(ret) == LIBSPDM_SOURCE_CORE
                    && (libspdm_status_code!(ret) == spdm::LIBSPDM_STATUS_UNSUPPORTED_CAP
                        || ret == LIBSPDM_STATUS_ERROR_PEER)
                {
                    error!("Responder does not support respond-if-ready capability");
                    return Ok(());
                }
                return Err(ret);
            }
        }
        RequestCode::Custom { value: _ } => {
            unimplemented!()
        }
        RequestCode::Raw { message } => {
            let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
            // Machine readable lines, used by test harnesses to check how
            // the responder handled the message.
            debug!("RAW_REQUEST {}", hex(&message));
            match cntx.send_receive_raw(session, &message) {
                Ok(response) => {
                    debug!("RAW_RESPONSE {}", hex(&response));
                    match response.get(1) {
                        Some(&code) if code == SPDM_ERROR as u8 => info!(
                            "Responder returned ERROR (ErrorCode 0x{:02x}, ErrorData 0x{:02x})",
                            response.get(2).unwrap_or(&0),
                            response.get(3).unwrap_or(&0)
                        ),
                        Some(code) => info!("Responder returned response code 0x{code:02x}"),
                        None => warn!("Responder returned a truncated response"),
                    }
                }
                Err(ret) => {
                    error!("Failed to send/receive the raw message: 0x{ret:x}");
                    return Err(ret);
                }
            }
        }
    }

    Ok(())
}

/// # Summary
///
/// If both requester and responder support `MUT_AUTH_CAP` and `ENCAP_CAP`,
/// send `GET_ENCAPSULATED_REQUEST` to initiate mutual authentication.
///
/// # Parameter
///
/// * `cntx_ptr`: The SPDM context
/// * `session_info`: Struct containing current session information
///
/// # Returns
///
/// Ok(()) on success or if mutual auth is not supported by both sides
/// Err(error_code) on `libspdm` failures
pub fn try_encapsulated_mut_auth(
    cntx: &SpdmContext,
    session_info: &SpdmSessionInfo,
) -> Result<(), u32> {
    let both_support_mut_auth = cntx.is_capabilities_flag_supported(
        true,
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP
            | SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP
            | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP,
    );

    if !both_support_mut_auth {
        info!("Mutual authentication via encapsulated request not supported by both sides");
        return Ok(());
    }

    debug!(
        "Requester and Responder supports support MUT_AUTH_CAP + ENCAP_CAP, sending GET_ENCAPSULATED_REQUEST"
    );

    let session = if session_info.session_id == 0 {
        None
    } else {
        Some(session_info.session_id)
    };

    if let Err(ret) = cntx.send_receive_encap_request(session) {
        error!(
            "Failed to complete encapsulated mutual authentication: 0x{:x}",
            ret
        );
        return Err(ret);
    }

    info!("Encapsulated mutual authentication completed successfully");

    Ok(())
}

/// # Summary
///
/// Using the established SPDM context (`cntx_ptr`), probe all responder
/// capabilities and print only the supported capabilities.
///
/// # Parameter
///
/// * `cntx_ptr`: The SPDM context
///
/// # Panics
///
/// Panics on invalid `cntx_ptr`
pub fn get_responder_capabilities(cntx: &SpdmContext) {
    info!("The responder supports the following capabilities:");

    if cntx.is_capabilities_flag_supported(true, 0, SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CACHE_CAP)
    {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CACHE_CAP");
    }
    if cntx.is_capabilities_flag_supported(true, 0, SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP");
    }
    if cntx.is_capabilities_flag_supported(true, 0, SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP");
    }
    if cntx.is_capabilities_flag_supported(true, 0, SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_NO_SIG,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_NO_SIG");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_FRESH_CAP,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_FRESH_CAP");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP");
    }
    if cntx.is_capabilities_flag_supported(true, 0, SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP");
    }
    if cntx.is_capabilities_flag_supported(true, 0, SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP)
    {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP");
    }
    if cntx.is_capabilities_flag_supported(true, 0, SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER_WITH_CONTEXT,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER_WITH_CONTEXT");
    }
    if cntx.is_capabilities_flag_supported(true, 0, SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP)
    {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP");
    }
    if cntx.is_capabilities_flag_supported(true, 0, SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HBEAT_CAP)
    {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HBEAT_CAP");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_UPD_CAP,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_UPD_CAP");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PUB_KEY_ID_CAP,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PUB_KEY_ID_CAP");
    }
    if cntx.is_capabilities_flag_supported(true, 0, SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP)
    {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ALIAS_CERT_CAP,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ALIAS_CERT_CAP");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP");
    }
    if cntx.is_capabilities_flag_supported(true, 0, SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CSR_CAP) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CSR_CAP");
    }
    if cntx.is_capabilities_flag_supported(
        true,
        0,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP,
    ) {
        info!(" -SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP");
    }
}

/// # Summary
///
/// Provisions slot 0 with the PQC requester cert chain from the matching
/// `certs/bank-<algo>/alias/slot0/bundle_requester.certchain.der`. This is the
/// requester counterpart to `responder::setup_pqc_cert_bank` and is used by
/// [`update_certificate_chain`] to switch the requester's
/// `LOCAL_PUBLIC_CERT_CHAIN` to PQC after a PQC algorithm is negotiated.
///
/// # Parameter
///
/// * `context`: The SPDM context
/// * `slot_id`: Slot to provision (only slot 0 is currently supported)
/// * `pqc_asym_algo`: Negotiated PQC algorithm bitmask
/// * `hash_algo`: Negotiated base hash algorithm
///
/// # Returns
///
/// `Ok(())` on success, `Err(())` otherwise.
pub fn setup_pqc_requester_cert_chain(
    cntx: &SpdmContext,
    slot_id: u8,
    pqc_asym_algo: u32,
    hash_algo: u32,
) -> Result<(), ()> {
    let bank = libspdm::spdm::pqc_bank_dir(pqc_asym_algo);
    let file_path = format!(
        "certs/{}/alias/slot{}/bundle_requester.certchain.der",
        bank, slot_id
    );
    let path = Path::new(&file_path);
    let buffer = match std::fs::read(path) {
        Err(why) => {
            error!("couldn't open {}: {}", path.display(), why);
            return Err(());
        }
        Ok(data) => data,
    };

    // This replaces (and frees) the previous chain of the slot
    let cert_chain = get_local_certchain(&buffer, 0, hash_algo, true);
    if cntx.set_local_cert_chain(slot_id, cert_chain).is_err() {
        error!(
            "Failed to set PQC requester [LIBSPDM_DATA_LOCAL_PUBLIC_CERT_CHAIN] for slot {}",
            slot_id
        );
        return Err(());
    }

    Ok(())
}

/// # Summary
///
/// Refresh the requester's `LOCAL_PUBLIC_CERT_CHAIN` to match the algorithm
/// negotiated during `GET_CAPABILITIES`/`NEGOTIATE_ALGORITHMS`.
///
/// `setup_capabilities` provisions the classical (ECC) requester cert chain
/// up-front, before negotiation has happened. Once negotiation completes,
/// this function inspects the negotiated requester signing algorithm and, if
/// a PQC algorithm (SPDM 1.4+) was selected, swaps slot 0's cert chain to the
/// matching PQC bundle from `certs/bank-<algo>/alias/slot0/`. This emulates
/// the SPDM banked architecture on the requester side and ensures the
/// encapsulated mutual-authentication flow's leaf-cert verification sees a
/// cert whose public-key algorithm matches the negotiated
/// `req_pqc_asym_alg`.
///
/// If a classical algorithm was negotiated (or the version is < 1.4) the
/// existing ECC chain is left in place and the function is a no-op.
///
/// This function must be invoked after `libspdm_init_connection` has
/// returned successfully - i.e. once the connection has reached
/// `LIBSPDM_CONNECTION_STATE_NEGOTIATED`. libspdm only auto-fires its
/// connection-state callback on the responder side (see
/// `libspdm_set_connection_state` in `spdm_responder_lib`), so on the
/// requester this is called explicitly from `main.rs` and `test_suite.rs`.
///
/// # Parameter
///
/// * `cntx`: The SPDM context, must already be in the
///   `LIBSPDM_CONNECTION_STATE_NEGOTIATED` state.
#[cfg(feature = "std")]
pub fn update_certificate_chain(cntx: &SpdmContext) {
    let conn = libspdm_data_parameter_t {
        location: 1, // LIBSPDM_DATA_LOCATION_CONNECTION
        additional_data: [0; 4],
    };

    // PQC algorithms are only available in SPDM 1.4+.
    let mut spdm_version: u16 = 0;
    let _ = cntx.get_data(
        libspdm_data_type_t_LIBSPDM_DATA_SPDM_VERSION,
        &conn,
        &mut spdm_version,
    );
    spdm_version >>= 8;

    if spdm_version < SPDM_MESSAGE_VERSION_14 as u16 {
        debug!(
            "update_certificate_chain: SPDM 0x{:04x} < 1.4, skipping PQC",
            spdm_version
        );
        return;
    }

    // Read negotiated requester PQC asymmetric algorithm.
    let mut req_pqc_asym_alg: u32 = 0;
    let _ = cntx.get_data(
        libspdm_data_type_t_LIBSPDM_DATA_REQ_PQC_ASYM_ALG,
        &conn,
        &mut req_pqc_asym_alg,
    );
    if req_pqc_asym_alg == 0 {
        debug!("update_certificate_chain: ECC negotiated for requester, nothing to do");
        return;
    }

    // Read negotiated base hash algorithm.
    let mut hash_algo: u32 = 0;
    let _ = cntx.get_data(
        libspdm_data_type_t_LIBSPDM_DATA_BASE_HASH_ALGO,
        &conn,
        &mut hash_algo,
    );

    if let Err(()) = setup_pqc_requester_cert_chain(cntx, 0, req_pqc_asym_alg, hash_algo) {
        error!("update_certificate_chain: failed to load PQC requester cert chain");
    }
}
