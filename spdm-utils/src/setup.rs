// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2026, Western Digital Corporation or its affiliates.

//! Requester and responder setup shared by the `spdm_utils` binary and the
//! fuzzing harnesses.

use crate::*;
use libspdm::responder::{self, CertModel};
use libspdm::spdm::{SpdmContext, SpdmSessionInfo};
use std::path::Path;

/// Default requester asymmetric algorithms, see `--asym-algos`.
pub const DEFAULT_ASYM_ALGOS: &str = "ECDSA_ECC_NIST_P384";
/// Default requester hash algorithms, see `--hash-algos`.
pub const DEFAULT_HASH_ALGOS: &str = "SHA_384";
/// Default requester DHE named groups, see `--dhe-named-groups`.
pub const DEFAULT_DHE_NAMED_GROUPS: &str = "SECP_384_R1,SECP_521_R1";
/// Default requester AEAD cipher suites, see `--aead-cipher-suites`.
pub const DEFAULT_AEAD_CIPHER_SUITES: &str = "AES_256_GCM";

/// # Summary
///
/// Parse a `--certificate-model` argument.
pub fn parse_cert_model(certificate_model: &str) -> Result<CertModel, ()> {
    match certificate_model {
        "alias" => Ok(CertModel::Alias),
        "device" => Ok(CertModel::Device),
        _ => {
            error!("Unsupported certificate model");
            Err(())
        }
    }
}

/// # Summary
///
/// Setup the requester capabilities and algorithms from the CLI style
/// algorithm lists. `None` selects the defaults.
pub fn setup_requester_capabilities(
    cntx: &SpdmContext,
    slot_id: u8,
    asym_algos: Option<String>,
    pqc_asym_algo: Option<String>,
    hash_algos: Option<String>,
    dhe_named_groups: Option<String>,
    aead_cipher_suites: Option<String>,
) -> Result<(), ()> {
    request::setup_capabilities(
        cntx,
        slot_id,
        cli_helpers::parse_asym_algos(asym_algos.or_else(|| Some(DEFAULT_ASYM_ALGOS.to_string())))?,
        cli_helpers::parse_pqc_asym_algos(pqc_asym_algo)?,
        cli_helpers::parse_hash_algos(hash_algos.or_else(|| Some(DEFAULT_HASH_ALGOS.to_string())))?,
        cli_helpers::parse_dhe_named_groups(
            dhe_named_groups.or_else(|| Some(DEFAULT_DHE_NAMED_GROUPS.to_string())),
        )?,
        cli_helpers::parse_aead_cipher_suite(
            aead_cipher_suites.or_else(|| Some(DEFAULT_AEAD_CIPHER_SUITES.to_string())),
        )?,
    )
}

/// # Summary
///
/// Establish the SPDM connection (and unless `no_session` is set a secure
/// session) with the responder, as done by `spdm_utils request`.
///
/// # Returns
///
/// The session information on success
pub fn connect_requester(
    cntx: &SpdmContext,
    slot_id: u8,
    no_session: bool,
    use_psk_exchange: bool,
) -> Result<SpdmSessionInfo, ()> {
    if no_session {
        return Ok(SpdmSessionInfo {
            use_psk: use_psk_exchange,
            measurement_hash_type: SPDM_CHALLENGE_REQUEST_TCB_COMPONENT_MEASUREMENT_HASH as u8,
            slot_id,
            session_policy: 0,
            session_id: 0,
            heartbeat_period: 0,
        });
    }

    cntx.initialise_connection(slot_id).map_err(|e| {
        error!("Failed to initialise an SPDM connection: 0x{:x}", e);
    })?;
    request::update_certificate_chain(cntx);
    let session_info = cntx.start_session(slot_id, use_psk_exchange).map_err(|e| {
        error!("Failed to start session: 0x{:x}", e);
    })?;

    // Print out the negotiated algorithms
    cntx.get_negotiated_algos(slot_id).map_err(|e| {
        error!("Failed to negotiate algorithms: 0x{:x}", e);
    })?;

    // If both sides support MUT_AUTH + ENCAP, send GET_ENCAPSULATED_REQUEST
    request::try_encapsulated_mut_auth(cntx, &session_info).map_err(|e| {
        error!("Encapsulated mutual authentication failed: 0x{:x}", e);
    })?;

    Ok(session_info)
}

/// # Summary
///
/// Setup the responder capabilities, certificate slots and callbacks, as
/// done by `spdm_utils response`. After this the responder is ready to
/// dispatch messages.
///
/// # Parameter
///
/// * `cntx`: The SPDM context
/// * `spdm_ver`: The supported SPDM versions
/// * `model`: The certificate model to use
pub fn setup_responder(
    cntx: &SpdmContext,
    spdm_ver: &Vec<u16>,
    model: CertModel,
) -> Result<(), ()> {
    let mut num_provisioned_slots = 0;

    for slot_id in 1..8 {
        let file_name = match model {
            CertModel::Alias => format!("certs/bank-ecc384/alias/slot{}/immutable.der", slot_id),
            CertModel::Device => format!(
                "certs/bank-ecc384/device/slot{}/bundle_responder.certchain.der",
                slot_id
            ),
        };

        if Path::new(&file_name).is_file() {
            responder::setup_capabilities(
                cntx,
                slot_id,
                None,
                SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384,
                SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87,
                SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384,
                model,
                1,
            )?;
            num_provisioned_slots += 1;
        }
    }

    responder::setup_capabilities(
        cntx,
        0,
        Some(spdm_ver),
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384,
        SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384,
        model,
        1,
    )?;
    num_provisioned_slots += 1;

    responder::set_supported_slots_mask(num_provisioned_slots, spdm_ver, cntx).map_err(|_| {
        error!("failed to set supported slot mask");
    })?;

    responder::register_algs_negotiated_callback(cntx, model);
    responder::register_session_state_callback(cntx);
    responder::register_encap_flow_handler(cntx);

    Ok(())
}
