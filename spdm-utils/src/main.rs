// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! The starting point for SPDM-Utils.
//!
//! For more details see the help information printed by the binary
//! (which is generated from here) or the README
//!

// All unsafe FFI operations are confined to the `libspdm` and
// `spdm-transports` crates.
#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use futures::future::join_all;
use libspdm::libspdm_rs::*;
#[cfg(any(feature = "nvme", feature = "scsi"))]
use nix::errno::Errno;
use nix::unistd::geteuid;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::fs::File;
use std::fs::OpenOptions;
use std::io::copy;
use std::path::Path;
use tokio::task;
#[macro_use]
extern crate log;
use env_logger::Env;
use libspdm::{responder, responder::CertModel, spdm};
use once_cell::sync::Lazy;

pub static SOCKET_PATH: &str = "SPDM-Utils-loopback-socket";

mod cli_helpers;
mod request;
mod tcg_concise_evidence_binding;
mod test_suite;

#[cfg(feature = "pci")]
use spdm_transports::doe_pci_cfg;
#[cfg(feature = "nvme")]
use spdm_transports::nvme;
#[cfg(feature = "scsi")]
use spdm_transports::scsi;
use spdm_transports::{qemu_server, tcp_client, tcp_server, usb_i2c};

use const_format::formatcp;

#[cfg(not(feature = "nvme"))]
const NVME_MSG: &str = "  - NVMe support (compile with --features nvme)\n";
#[cfg(feature = "nvme")]
const NVME_MSG: &str = "";

#[cfg(not(feature = "scsi"))]
const SCSI_MSG: &str = "  - SCSI support (compile with --features scsi)\n";
#[cfg(feature = "scsi")]
const SCSI_MSG: &str = "";

#[cfg(not(feature = "pci"))]
const PCI_MSG: &str = "  - PCI/DOE support (compile with --features pci)\n";
#[cfg(feature = "pci")]
const PCI_MSG: &str = "";

const DISABLED_FEATURES: &str = formatcp!(
    "{}{}{}{}",
    if cfg!(all(feature = "nvme", feature = "pci", feature = "scsi")) {
        ""
    } else {
        "DISABLED FEATURES:\n"
    },
    NVME_MSG,
    SCSI_MSG,
    PCI_MSG
);

#[derive(Parser)]
#[command(
    author,
    version,
    about,
    long_about = None,
    after_help = DISABLED_FEATURES
)]
struct Args {
    #[command(subcommand)]
    command: Commands,

    /// Use NVMe commands for the target device
    #[cfg(feature = "nvme")]
    #[arg(short, long, requires_ifs([("true", "blk_dev_path")]))]
    nvme: bool,

    /// NVME NameSpace Identifier
    #[cfg(feature = "nvme")]
    #[arg(long, default_value_t = 1)]
    nsid: u32,

    /// Use SCSI commands for the target device
    #[cfg(feature = "scsi")]
    #[arg(short, long, requires_ifs([("true", "blk_dev_path")]))]
    scsi: bool,

    /// Path to the block device (SCSI/NVMe)
    #[cfg(any(feature = "nvme", feature = "scsi"))]
    #[arg(long)]
    blk_dev_path: Option<String>,

    /// Use the Linux PCIe extended configuration backend
    /// This is generally run on the Linux host machine
    #[cfg(feature = "pci")]
    #[arg(short, long)]
    doe_pci_cfg: bool,

    /// PCIe Identifier, Vendor ID of the SPDM supported device
    #[cfg(feature = "pci")]
    #[arg(long, default_value = "")]
    pcie_vid: String,

    /// PCIe Identifier, Device ID of the SPDM supported device
    #[cfg(feature = "pci")]
    #[arg(long, default_value = "")]
    pcie_devid: String,

    /// If the client drops, keep the server alive
    #[arg(long)]
    server_persist: bool,

    /// Use the usb-i2c transport layer (for mctp)
    #[arg(long)]
    usb_i2c: bool,

    /// Path to the USB/UART device
    #[arg(long, default_value = "/dev/ttyUSB0")]
    usb_i2c_dev: Option<String>,

    /// Baud-rate for the USB/UART device
    #[arg(long, default_value_t = 115200)]
    usb_i2c_baud: u32,

    /// The transport layer used for communication, by default it will
    /// be dependent on the transport layer used.
    #[arg(long)]
    spdm_transport_protocol: Option<spdm::TransportLayer>,

    /// Use the TCP client, this could be used to connect to a local or a
    /// remote TCP server.
    #[arg(long)]
    tcp_client: bool,

    /// Use the TCP server, reachable by a local or a remote TCP client.
    #[arg(long)]
    tcp_server: bool,

    /// Port used for SPDM TCP as defined by the IANA [DSP0287 - Section 5]
    #[arg(long, default_value_t = 4194)]
    port: u16,

    /// IP address of the server to connect to. If not specified, localhost is
    /// used.
    #[arg(long, default_value = "127.0.0.1")]
    ip: Option<String>,

    /// Allow QEMU to connect to SPDM-Utils SPDM server (Responder only)
    #[arg(long)]
    qemu_server: bool,

    /// Port on which to create a server for QEMU.
    /// option is not specified.
    #[arg(long, default_value_t = 2323)]
    qemu_port: u16,

    /// Do not initialize an SPDM session with the responder, instead, only
    /// send the requests specified
    #[arg(long, default_value_t = false)]
    no_session: bool,
}

#[derive(Subcommand, PartialEq)]
enum Commands {
    /// initiate a SPDM request
    Request {
        /// The type of SPDM request(s). A list can be specified in the following
        /// format. The following SPDM requests are supported:
        ///
        /// The following requests can be issued.
        ///
        ///  - [GET_DIGESTS or get-digest]
        ///
        ///  - [GET_CERTIFICATE or get-certificate]
        ///
        ///  - [CHALLENGE or challenge]
        ///
        ///  - [GET_VERSION or get-version]
        ///
        ///  - [GET_MEASUREMENT or get-measurement]
        ///     `get-measurement[index=<measurement-index>,raw-bitstream]`
        ///
        ///     This request takes an index argument to specify
        ///     the measurement index. `raw-bitstream` can also be specified
        ///     to request the raw-bitstream of the measurement.
        ///
        ///  - [GET_MEASUREMENTS or get-measurements]
        ///
        ///  - [GET_CAPABILITIES or get-capabilities]
        ///
        ///  - [NEGOTIATE_ALGORITHMS or negotiate-algorithms]
        ///
        ///  - [HEARTBEAT or heartbeat]
        ///
        ///  - [KEY_UPDATE or key-update]
        ///     `key-update[single-direction]`
        ///
        ///     single direction can be specified  such that the key update
        ///     operation is `UPDATE_KEY` (single) only. Default means that
        ///     UPDATE_ALL_KEYS is used where all keys are updated and verified.
        ///
        ///  - [ENCAPSULATED_SEND_RECEIVE or encapsulated-send-receive]
        ///     `encapsulated-send-receive[secure-msg]`
        ///
        ///     Setting this flag ensures that the encapsulated request is a
        ///     secured message. By default it sends a 'normal' (non-secure)
        ///     message.
        ///
        ///  - [END_SESSION or end-session],
        ///
        ///  - [GET_CSR or get-csr]
        ///
        ///  - [RESPOND_IF_READY or respond-if-ready]
        ///
        ///  - [CUSTOM or custom]
        ///     `custom[1234]`
        ///
        ///     Sub-argument is a user specified u32 value. This feature is
        ///     currently unsupported.
        ///
        ///  A list of request maybe specified in the following format:
        ///
        ///     - get-version,get-capabilities,negotiate-algorithms
        ///
        ///     - get-version,get-measurements[index=2,raw-bitstream]
        ///
        ///     - get-version,get-capabilities,get-measurement[index=4]
        #[clap(value_parser = parse_request_codes)]
        requests: std::vec::Vec<RequestCode>,

        /// the slot ID to use
        #[arg(long, default_value_t = 0)]
        slot_id: u8,

        /// the slot ID in which to set/get a certificate.
        /// this is only used in set-certificate/get-certificate commands.
        /// defaults to slot-0 and is ignored for all other commands.
        #[arg(long, default_value_t = 0)]
        cert_slot_id: u8,

        /// path to the certificate to set (default = None),
        /// required when setting a certificate with
        /// the `set-certificate` command.
        /// this is ignored for all other commands.
        #[arg(long)]
        cert_path: Option<String>,

        /// Supported asymmetric algorithms
        ///
        /// Multiple algorithms may be specified in this form
        /// [RSASSA_2048,SM2_ECC_SM2_P256,RSASSA_3072]
        ///
        /// RSASSA_2048
        /// RSAPSS_2048
        /// RSASSA_3072
        /// RSAPSS_3072
        /// ECDSA_ECC_NIST_P256
        /// RSASSA_4096
        /// RSAPSS_4096
        /// ECDSA_ECC_NIST_P384
        /// ECDSA_ECC_NIST_P521
        /// SM2_ECC_SM2_P256
        /// EDDSA_ED25519
        /// EDDSA_ED448
        #[arg(long, default_value = "ECDSA_ECC_NIST_P384")]
        asym_algos: Option<String>,

        /// Supported PQC asymmetric algorithm
        ///
        /// Multiple algorithms may be specified in this form
        /// [ML_DSA_44,ML_DSA_65,ML_DSA_87]
        ///
        /// The default is enabled all, PQC can be disabled
        /// with an empty string.
        ///
        /// ML_DSA_44
        /// ML_DSA_65
        /// ML_DSA_87
        #[arg(long)]
        pqc_asym_algo: Option<String>,

        /// Supported hashing algorithms
        ///
        /// Multiple algorithms may be specified in this form
        /// [SHA_256,SHA_384,SM3_512]
        ///
        /// SHA_256
        /// SHA_384
        /// SHA_512
        /// SHA3_256
        /// SHA3_384
        /// SHA3_512
        /// SM3_256
        #[arg(long, default_value = "SHA_384")]
        hash_algos: Option<String>,

        /// Supported DHE Named Group
        ///
        /// Multiple algorithms may be specified in this form
        /// [FFDHE_2048,FFDHE_4096,SM2_P256]
        ///
        ///  FFDHE_2048
        ///  FFDHE_3072
        ///  FFDHE_4096
        ///  SECP_256_R1
        ///  SECP_384_R1
        ///  SECP_521_R1
        ///  SM2_P256
        #[arg(long, default_value = "SECP_384_R1,SECP_521_R1")]
        dhe_named_groups: Option<String>,

        /// Supported AEAD Cipher Suites
        ///
        /// Multiple algorithms may be specified in this form
        /// [AES_128_GCM,CHACHA20_POLY1305]
        ///
        ///  AES_128_GCM
        ///  AES_256_GCM
        ///  CHACHA20_POLY1305
        ///  AEAD_SM4_GCM
        #[arg(long, default_value = "AES_256_GCM")]
        aead_cipher_suites: Option<String>,

        /// Setting this flag allows starting a libspdm session by using
        /// PSK_EXCHANGE/PSK_FINISH instead of the default KEY_EXCHANGE/FINISH.
        #[clap(long, default_value_t = false)]
        use_psk_exchange: bool,
    },
    /// initiate a SPDM response
    Response {
        /// The SPDM (DSP0274) version(s) (1.0, 1.1, 1.2, 1.3 or 1.4) of an endpoint.
        /// These are communicated through the `GET_VERSION / VERSION` messages.
        #[arg(long, default_value = "1.3")]
        #[clap(value_parser = parse_spdm_versions)]
        spdm_ver: std::vec::Vec<u16>,

        /// The SPDM certificate model to use. See `Figure 1 — SPDM certificate chain models`
        /// in SPDM (DSP0274) version 1.3 for details.
        /// Supports:
        ///     - device: DeviceCert Model
        ///     - alias: AliasCert Model (the default)
        #[arg(long, default_value = "alias")]
        certificate_model: String,

        /// By default the responder will use hardcoded values for the image
        /// measurements (index 1 and 2). Setting this to true will instead
        /// generate hashes dynamically for these measurements.
        ///
        /// The default option is a simpler model, that is useful for testing.
        /// Setting this to true is more realistic of a real device. SPDM-Utils
        /// will generate hashes at startup and use those for the image
        /// mesaurements. In this case raw bitstreams aren't supported as we
        /// are modelling a responder that is protecting it's firmware blobs
        #[clap(long, default_value_t = false)]
        dynamic_image_measurements: bool,
    },
    Tests,
}

/// SPDM commands available for an SPDM Requestor
#[derive(Subcommand, PartialEq, Clone, Debug)]
pub enum RequestCode {
    GetDigests {},
    GetCertificate {
        /// Setting this flag enables extra checks based on the
        /// "TCG DICE Concise Evidence Binding for SPDM" spec
        #[clap(long, default_value_t = false)]
        tcg_dice_evidence_binding_checks: bool,
    },
    Challenge {
        /// Supported Challenge request types
        ///
        /// NO_MEASUREMENT_SUMMARY_HASH,
        /// TCB_COMPONENT_MEASUREMENT_HASH,
        /// ALL_MEASUREMENTS_HASH
        #[clap(default_value = "ALL_MEASUREMENTS_HASH")]
        challenge_request: Option<String>,
    },
    GetVersion {},
    GetMeasurement {
        index: u8,
        #[clap(long, default_value_t = false)]
        raw_bitstream: bool,
    },
    GetMeasurements {},
    GetCapabilities {},
    NegotiateAlgorithms {},
    Heartbeat {},
    KeyUpdate {
        /// Setting this flag means that the key update operation is
        /// `UPDATE_KEY` (single) only. Default means that UPDATE_ALL_KEYS is used where
        /// all keys are updated and verified.
        #[clap(long, default_value_t = false)]
        single_direction: bool,
    },
    EncapsulatedSendReceive {
        /// Setting this flag ensures that the encapsulated request is a secured
        /// message. By default it sends a 'normal' (non-secure) message.
        #[clap(long, default_value_t = false)]
        secure_msg: bool,
    },
    EndSession {},
    GetCsr {},
    SetCertificate {},
    VendorDefinedRequest {},
    RespondIfReady {},
    Custom {
        value: u32,
    },
}

impl std::str::FromStr for RequestCode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Support only the requests that can either function with default
        // options, or does not require any arguments.
        let (request_code, subargs) = if s.find('[').is_some() && s.find(']').is_some() {
            // This request has sub-arguments specified
            let (req_code, subarg) =
                s.split_at(s.find('[').ok_or(format!("Invalid argument: {}", s))?);
            let subarg_len = subarg.len();
            (req_code, Some(&subarg[1..subarg_len - 1]))
        } else {
            (s, None)
        };

        match request_code {
            "GET_DIGESTS" | "get-digests" => {
                if subargs.is_some() {
                    error!("Unexpected subargument");
                    return Err(s.to_string());
                }
                Ok(RequestCode::GetDigests {})
            }
            "GET_CERTIFICATE" | "get-certificate" => {
                if let Some(args) = subargs {
                    if args.contains("tcg-dice-evidence-binding-checks") {
                        Ok(RequestCode::GetCertificate {
                            tcg_dice_evidence_binding_checks: true,
                        })
                    } else {
                        error!("Invalid request option : {args}");
                        Err(s.to_string())
                    }
                } else {
                    Ok(RequestCode::GetCertificate {
                        tcg_dice_evidence_binding_checks: false,
                    })
                }
            }
            "CHALLENGE" | "challenge" => {
                if let Some(arg) = subargs {
                    Ok(RequestCode::Challenge {
                        challenge_request: Some(arg.to_string()),
                    })
                } else {
                    Ok(RequestCode::Challenge {
                        challenge_request: Some("ALL_MEASUREMENTS_HASH".to_string()),
                    })
                }
            }
            "GET_VERSION" | "get-version" => {
                if subargs.is_some() {
                    error!("Unexpected subargument");
                    return Err(s.to_string());
                }
                Ok(RequestCode::GetVersion {})
            }
            "GET_MEASUREMENT" | "get-measurement" => {
                if let Some(args) = subargs {
                    if !args.contains("index=") {
                        error!("Index not specified for {request_code}");
                        return Err(s.to_string());
                    }

                    let meas_index: u8 = args
                        .split(',')
                        .find(|t: &&str| t.starts_with("index="))
                        .and_then(|t| t.split('=').nth(1))
                        .and_then(|index_str| index_str.parse().ok())
                        .ok_or_else(|| {
                            error!("Failed to parse index");
                            s.to_string()
                        })?;

                    let raw_bitstream = args.contains("raw-bitstream");
                    Ok(RequestCode::GetMeasurement {
                        index: meas_index,
                        raw_bitstream,
                    })
                } else {
                    error!("Index not specified for {request_code}");
                    Err(s.to_string())
                }
            }
            "GET_MEASUREMENTS" | "get-measurements" => {
                if subargs.is_some() {
                    error!("Unexpected subargument");
                    return Err(s.to_string());
                }
                Ok(RequestCode::GetMeasurements {})
            }
            "GET_CAPABILITIES" | "get-capabilities" => {
                if subargs.is_some() {
                    error!("Unexpected subargument");
                    return Err(s.to_string());
                }
                Ok(RequestCode::GetCapabilities {})
            }
            "NEGOTIATE_ALGORITHMS" | "negotiate-algorithms" => {
                if subargs.is_some() {
                    error!("Unexpected subargument");
                    return Err(s.to_string());
                }
                Ok(RequestCode::NegotiateAlgorithms {})
            }
            "HEARTBEAT" | "heartbeat" => {
                if subargs.is_some() {
                    error!("Unexpected subargument");
                    return Err(s.to_string());
                }
                Ok(RequestCode::Heartbeat {})
            }
            "KEY_UPDATE" | "key-update" => {
                if let Some(args) = subargs {
                    if args.contains("single-direction") {
                        Ok(RequestCode::KeyUpdate {
                            single_direction: true,
                        })
                    } else {
                        error!("Invalid sub-argument specified");
                        Err(s.to_string())
                    }
                } else {
                    Ok(RequestCode::KeyUpdate {
                        single_direction: true,
                    })
                }
            }
            "ENCAPSULATED_SEND_RECEIVE" | "encapsulated-send-receive" => {
                if let Some(args) = subargs {
                    if args.contains("secure-msg") {
                        return Ok(RequestCode::EncapsulatedSendReceive { secure_msg: true });
                    } else {
                        error!("Invalid sub-argument specified");
                        return Err(s.to_string());
                    }
                }
                Ok(RequestCode::EncapsulatedSendReceive { secure_msg: false })
            }
            "END_SESSION" | "end-session" => {
                if subargs.is_some() {
                    error!("Unexpected subargument");
                    return Err(s.to_string());
                }
                Ok(RequestCode::EndSession {})
            }
            "GET_CSR" | "get-csr" => {
                if subargs.is_some() {
                    error!("Unexpected subargument");
                    return Err(s.to_string());
                }
                Ok(RequestCode::GetCsr {})
            }
            "SET_CERTIFICATE" | "set-certificate" => {
                if subargs.is_some() {
                    error!("Unexpected subargument");
                    return Err(s.to_string());
                }
                Ok(RequestCode::SetCertificate {})
            }
            "RESPOND_IF_READY" | "respond-if-ready" => {
                if subargs.is_some() {
                    error!("Unexpected subargument");
                    return Err(s.to_string());
                }
                Ok(RequestCode::RespondIfReady {})
            }
            "CUSTOM" | "custom" => {
                if let Some(args) = subargs {
                    let val: u32 = args
                        .parse()
                        .map_err(|e| format!("Failed to parse '{args}' to u32, {e:?}"))?;
                    Ok(RequestCode::Custom { value: val })
                } else {
                    error!("Invalid sub-argument specified");
                    Err(s.to_string())
                }
            }
            _ => {
                error!("Unsupported request code: {}", s);
                Err(s.to_string())
            }
        }
    }
}

fn parse_spdm_versions(s: &str) -> Result<Vec<u16>, String> {
    let versions: Vec<&str> = s.split(",").collect();
    let mut supported_versions: Vec<u16> = Vec::new();
    let version_type = |v: &str| -> Option<u16> {
        match v {
            "1.0" => u16::try_from(libspdm::libspdm_rs::SPDM_MESSAGE_VERSION_10).ok(),
            "1.1" => u16::try_from(libspdm::libspdm_rs::SPDM_MESSAGE_VERSION_11).ok(),
            "1.2" => u16::try_from(libspdm::libspdm_rs::SPDM_MESSAGE_VERSION_12).ok(),
            "1.3" => u16::try_from(libspdm::libspdm_rs::SPDM_MESSAGE_VERSION_13).ok(),
            "1.4" => u16::try_from(libspdm::libspdm_rs::SPDM_MESSAGE_VERSION_14).ok(),
            _ => None,
        }
    };

    for ver in versions {
        let v = version_type(ver).ok_or_else(|| "Unsupported/Invalid SPDM version".to_string())?;
        supported_versions.push(v);
    }
    assert!(!supported_versions.is_empty());
    Ok(supported_versions)
}

fn parse_request_codes(s: &str) -> Result<Vec<RequestCode>, String> {
    let mut prev_req_start_at = 0;
    let mut subarg_start = false;
    let mut purse: Vec<RequestCode> = Vec::new();
    let mut skip_next_delim = false;
    let input_len = s.len();

    for (i, c) in s.char_indices() {
        if c == '[' && !subarg_start {
            subarg_start = true;
            continue;
        } else if c == '[' && subarg_start {
            error!(
                "Invalid request argument formatting, unexpected {c} at {:?}X",
                &s[..i]
            );

            return Err("Failed to parse requests".to_string());
        } else if c != ']' && subarg_start {
            continue;
        }

        // End of the sub arguments for the request
        if c == ']' && subarg_start {
            let request_parsed = &s[prev_req_start_at..=i]
                .trim()
                .parse::<RequestCode>()
                .map_err(|e| format!("Failed to parse request: {e}"))?;
            subarg_start = false;
            purse.push(request_parsed.clone());
            if let Some(delim) = s.chars().nth(i + 1) {
                if delim != ',' {
                    error!("Expected ',' after ']'");
                    return Err("Failed to parse requests".to_string());
                }
                if s.chars().nth(i + 2).is_some() {
                    prev_req_start_at = i + 2;
                    // We want to ignore the next ',' because it denotes the
                    // beginning of a new request and not the end of one.
                    skip_next_delim = true;
                } else {
                    error!("Request expected after ','");
                    return Err("Failed to parse requests".to_string());
                }
            }

            continue;
        }

        if c == ',' || i == input_len - 1 {
            if skip_next_delim {
                skip_next_delim = false;
                continue;
            }
            subarg_start = false;
            // i is at the ','
            let last_index = if i == input_len - 1 {
                i
            } else {
                match i.checked_sub(1) {
                    Some(idx) => idx,
                    None => {
                        error!("Unexpected '{c}' at position {i:?}");
                        return Err("Failed to parse requests".into());
                    }
                }
            };
            let request_parsed = &s[prev_req_start_at..=last_index]
                .trim()
                .parse::<RequestCode>()
                .map_err(|e| format!("Failed to parse request: {e}"))?;
            // Track the index after the ','
            prev_req_start_at = i + 1;
            purse.push(request_parsed.clone());
        }
    }

    Ok(purse)
}

/// # Summary
///
/// Initialize the logger.
/// Default to trace log level if LOG_LEVEL environment variable is not set
/// Default to always log style if LOG_STYLE environment variable is not set
fn init_logger() {
    let env = Env::default()
        .filter_or("LOG_LEVEL", "debug")
        .write_style_or("LOG_STYLE", "always");

    env_logger::init_from_env(env);

    debug!("Logger initialisation [OK]")
}

/// # Summary
///
/// Entry point to SPDM-Utils.
///
/// Parses the CLI commands and initialises an SPDM context. Then registers this
/// SPDM context to the specified backend (for example pcie_doe).
///
/// Once registered, if we are a requestor:
/// Initialize an SPDM session with the target and process the request as
/// specified by CLI.
///
/// If we a responder:
/// Setup supported capabilities then begin the response loop, this will
/// wait indefinitely for a request.
///
/// If we are running tests:
/// Setup test cases for SPDM-Responder-Validator and run them.
#[tokio::main]
async fn main() -> Result<(), ()> {
    init_logger();
    let cli = Args::parse();
    let mut trans_proto = cli.spdm_transport_protocol;

    let mut cntx = spdm::SpdmContext::new();

    let mut count = 0;

    #[cfg(feature = "nvme")]
    cli.nvme.then(|| {
        count += 1;
    });
    #[cfg(feature = "scsi")]
    cli.scsi.then(|| {
        count += 1;
    });
    #[cfg(feature = "pci")]
    cli.doe_pci_cfg.then(|| {
        count += 1;
    });
    cli.tcp_server.then(|| {
        count += 1;
    });
    cli.usb_i2c.then(|| {
        count += 1;
    });
    cli.tcp_client.then(|| {
        count += 1;
    });
    cli.qemu_server.then(|| {
        count += 1;
    });

    if count > 1 {
        error!("Only a single backend can be used");
        return Err(());
    }

    if u32::from(geteuid()) != 0 {
        let mut need_root = false;
        #[cfg(feature = "pci")]
        if cli.doe_pci_cfg {
            need_root = true;
        }
        #[cfg(feature = "nvme")]
        if cli.nvme {
            need_root = true;
        }
        #[cfg(feature = "scsi")]
        if cli.scsi {
            need_root = true;
        }

        if cli.usb_i2c {
            need_root = true;
        }

        if need_root {
            error!("This transport operation requires root privileges");
            return Err(());
        }
    }

    if trans_proto.is_none() && (cli.tcp_server || cli.tcp_client) {
        let role = if cli.tcp_server { "server" } else { "client" };

        info!("Transport unspecified for TCP {role}, defaulting to SPDM TCP");
        trans_proto = Some(spdm::TransportLayer::Tcp);
    }

    if cli.tcp_server {
        info!("TCP Server: transport: {:?}", trans_proto.as_ref().unwrap());
        tcp_server::register_device(&cntx, cli.port, cli.server_persist, trans_proto.unwrap())?;
    } else if cli.tcp_client {
        info!("TCP Client: transport: {:?}", trans_proto.as_ref().unwrap());
        tcp_client::register_device(&cntx, cli.port, cli.ip, trans_proto.unwrap())?;
    } else if cli.usb_i2c {
        if let Some(proto) = trans_proto
            && proto != spdm::TransportLayer::Mctp
        {
            error!("Only MCTP supported over USB I2C");
            return Err(());
        }
        usb_i2c::register_device(&cntx, cli.usb_i2c_dev, cli.usb_i2c_baud)?;
    } else if cli.qemu_server {
        if let Commands::Request { .. } = cli.command {
            error!("QEMU Server does not support running an SPDM requester");
            return Err(());
        }
        if let Some(proto) = trans_proto {
            info!("Using {:?} transport for QEMU", proto);
            qemu_server::register_device(&cntx, cli.qemu_port, proto)?;
        } else {
            qemu_server::register_device(&cntx, cli.qemu_port, spdm::TransportLayer::Doe)?;
        }
    } else {
        #[cfg(feature = "pci")]
        if cli.doe_pci_cfg {
            let (vid, dev_id) = if cli.pcie_vid.is_empty() && cli.pcie_devid.is_empty() {
                // Try to detect and list devices with DoE support.
                let doe_support_devs = doe_pci_cfg::get_doe_supported_devs();
                if doe_support_devs.is_none() {
                    error!("No DoE supported PCIe devices found");
                    return Err(());
                }
                let doe_support_devs = doe_support_devs.unwrap();
                let selected_dev_index = cli_helpers::pcie_devices_user_select(&doe_support_devs)?;
                (
                    doe_support_devs[selected_dev_index].vendor_id,
                    doe_support_devs[selected_dev_index].device_id,
                )
            } else {
                let (vid, dev_id) =
                    cli_helpers::parse_pcie_identifiers(cli.pcie_vid, cli.pcie_devid)?;
                doe_pci_cfg::probe_doe_pci_dev(vid, dev_id)?;
                (vid, dev_id)
            };
            doe_pci_cfg::register_device(&cntx, vid, dev_id)?;
        }

        #[cfg(feature = "nvme")]
        if cli.nvme {
            if let Err(e) = nvme::nvme_get_sec_info(&cli.blk_dev_path.clone().unwrap(), cli.nsid) {
                if e == Errno::ENOTSUP {
                    error!("SPDM is not supported by this NVMe device");
                }
                return Err(());
            }
            nvme::register_device(&cntx, &cli.blk_dev_path.clone().unwrap(), cli.nsid).unwrap();
        }

        #[cfg(feature = "scsi")]
        if cli.scsi {
            scsi::cmd_scsi_get_info(&cli.blk_dev_path.clone().unwrap()).unwrap();
            if let Err(e) = scsi::cmd_scsi_get_sec_info(&cli.blk_dev_path.clone().unwrap()) {
                if e == Errno::ENOTSUP {
                    error!("SPDM is not supported by this device");
                }
                return Err(());
            }
            if let Err(e) = scsi::cmd_scsi_get_spdm_discovery(&cli.blk_dev_path.clone().unwrap()) {
                if e == Errno::ENOTSUP {
                    error!("SPDM Storage Discovery is not supported by this device");
                }
                return Err(());
            }
            scsi::register_device(&cntx, &cli.blk_dev_path.clone().unwrap())?;
        }

        #[cfg(not(any(feature = "nvme", feature = "pci", feature = "scsi")))]
        {
            error!("No supported backend specified");
            return Err(());
        }
    }

    {
        if let Some(proto) = trans_proto {
            cntx.setup_transport_layer(proto, spdm::LIBSPDM_MAX_SPDM_MSG_SIZE)?;
        } else if cli.usb_i2c {
            cntx.setup_transport_layer(
                spdm::TransportLayer::Mctp,
                spdm::LIBSPDM_MAX_SPDM_MSG_SIZE,
            )?;
        } else {
            #[allow(unused_mut)]
            let mut trans_set = false;

            #[cfg(feature = "nvme")]
            if cli.nvme {
                trans_set = true;
                cntx.setup_transport_layer(
                    spdm::TransportLayer::Storage,
                    spdm::LIBSPDM_MAX_SPDM_MSG_SIZE,
                )?;
            }

            #[cfg(feature = "scsi")]
            if cli.scsi {
                trans_set = true;
                cntx.setup_transport_layer(
                    spdm::TransportLayer::Storage,
                    spdm::LIBSPDM_MAX_SPDM_MSG_SIZE,
                )?;
            }

            #[cfg(feature = "pci")]
            if cli.doe_pci_cfg {
                trans_set = true;
                cntx.setup_transport_layer(
                    spdm::TransportLayer::Doe,
                    spdm::LIBSPDM_MAX_SPDM_MSG_SIZE,
                )?;
            }

            // If we are QEMU response server, we could be here
            if trans_set == false {
                warn!("Transport unspecified, defaulting to PCIe Data Object Exchange");
                cntx.setup_transport_layer(
                    spdm::TransportLayer::Doe,
                    spdm::LIBSPDM_MAX_SPDM_MSG_SIZE,
                )?;
            }
        }
    }

    match cli.command {
        Commands::Request {
            requests,
            slot_id,
            cert_slot_id,
            cert_path,
            asym_algos,
            pqc_asym_algo,
            hash_algos,
            dhe_named_groups,
            aead_cipher_suites,
            use_psk_exchange,
        } => {
            if slot_id >= 8 {
                error!("Invalid slot_id, must be less then 8");
                return Err(());
            }

            request::setup_capabilities(
                &cntx,
                slot_id,
                cli_helpers::parse_asym_algos(asym_algos)?,
                cli_helpers::parse_pqc_asym_algos(pqc_asym_algo)?,
                cli_helpers::parse_hash_algos(hash_algos)?,
                cli_helpers::parse_dhe_named_groups(dhe_named_groups)?,
                cli_helpers::parse_aead_cipher_suite(aead_cipher_suites)?,
            )?;

            let mut session_info = if cli.no_session {
                spdm::SpdmSessionInfo {
                    use_psk: use_psk_exchange,
                    measurement_hash_type: SPDM_CHALLENGE_REQUEST_TCB_COMPONENT_MEASUREMENT_HASH
                        as u8,
                    slot_id,
                    session_policy: 0,
                    session_id: 0,
                    heartbeat_period: 0,
                }
            } else {
                {
                    cntx.initialise_connection(slot_id).map_err(|e| {
                        error!("Failed to initialise an SPDM connection: 0x{:x}", e);
                    })?;
                    request::update_certificate_chain(&cntx);
                    cntx.start_session(slot_id, use_psk_exchange).map_err(|e| {
                        error!("Failed to start session: 0x{:x}", e);
                    })?
                }
            };

            // Print out the negotiated algorithms
            if !cli.no_session {
                cntx.get_negotiated_algos(slot_id).map_err(|e| {
                    error!("Failed to negotiate algorithms: 0x{:x}", e);
                })?
            };

            // If both sides support MUT_AUTH + ENCAP, send GET_ENCAPSULATED_REQUEST
            if !cli.no_session {
                request::try_encapsulated_mut_auth(&cntx, &session_info).map_err(|e| {
                    error!("Encapsulated mutual authentication failed: 0x{:x}", e);
                })?;
            }

            // Process one or more requests specified
            for req in requests {
                request::prepare_request(
                    &cntx,
                    req.clone(),
                    cert_slot_id,
                    cert_path.clone(),
                    &mut session_info,
                )
                .map_err(|e| {
                    error!("Failed to do {:?} - 0x{e:x}", req);
                })?;
            }
        }
        Commands::Response {
            spdm_ver,
            certificate_model,
            dynamic_image_measurements,
        } => {
            let mut num_provisioned_slots = 0;

            let tasks = if dynamic_image_measurements {
                Some([
                    task::spawn(generate_kernel_hash()),
                    task::spawn(generate_app_hash()),
                ])
            } else {
                None
            };

            let model = if certificate_model == "alias" {
                CertModel::Alias
            } else if certificate_model == "device" {
                CertModel::Device
            } else {
                error!("Unsupported certificate model");
                return Err(());
            };

            for slot_id in 1..8 {
                let file_name = if certificate_model == "alias" {
                    format!("certs/bank-ecc384/alias/slot{}/immutable.der", slot_id)
                } else if certificate_model == "device" {
                    format!(
                        "certs/bank-ecc384/device/slot{}/bundle_responder.certchain.der",
                        slot_id
                    )
                } else {
                    error!("Unsupported certificate model");
                    return Err(());
                };
                let path = Path::new(&file_name);

                if OpenOptions::new()
                    .read(true)
                    .write(false)
                    .open(path)
                    .is_ok()
                {
                    responder::setup_capabilities(
                        &cntx,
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
                &cntx,
                0,
                Some(&spdm_ver),
                SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384,
                SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87,
                SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384,
                model,
                1,
            )?;
            num_provisioned_slots += 1;

            responder::set_supported_slots_mask(num_provisioned_slots, &spdm_ver, &cntx).map_err(
                |_| {
                    error!("failed to set supported slot mask");
                },
            )?;

            if certificate_model == "alias" {
                responder::register_algs_negotiated_callback(&cntx, CertModel::Alias);
            } else {
                responder::register_algs_negotiated_callback(&cntx, CertModel::Device);
            }

            responder::register_encap_flow_handler(&cntx);

            // We need to make sure the hashes are generated before starting the
            // response loop
            if let Some(t) = tasks {
                let results = join_all(t).await;

                if results.iter().any(|res| res.is_err()) {
                    error!("Error generating image measurements");
                    return Err(());
                }
            }

            responder::response_loop(&cntx);
        }
        Commands::Tests => {
            if cli.tcp_server || cli.tcp_client {
                test_suite::start_tests(&cntx, test_suite::TestBackend::SocketBackend);
            } else {
                #[cfg(feature = "pci")]
                if cli.doe_pci_cfg {
                    test_suite::start_tests(&cntx, test_suite::TestBackend::DoeBackend);
                }

                #[cfg(not(feature = "pci"))]
                {
                    error!("Testing not supported for this backend");
                    return Err(());
                }
            }
        }
    }
    spdm_transports::io_buffers::drop_io_buffers();
    Ok(())
}

/// Generate a hash of the "kernel"
/// We try to generate a hash of "/boot/Image", if that doesn't
/// work we fall back to "/etc/hostname". Hashes are generated on startup
/// and not re-calculated.
async fn generate_kernel_hash() -> Result<(), std::io::Error> {
    let supported_hashes = [
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384,
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_512,
    ];

    let kernel_path = if Path::new("/boot/Image").exists() {
        Path::new("/boot/Image")
    } else {
        Path::new("/etc/hostname")
    };
    let mut file = File::open(kernel_path)?;

    let mut dyn_image_measure = match spdm::DYN_IMAGE_MEASURE.write() {
        Ok(val) => val,
        Err(_) => {
            return Err(std::io::Error::other("RwLock error"));
        }
    };

    for (i, measurement_hash_algo) in supported_hashes.iter().enumerate() {
        match *measurement_hash_algo {
            SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256 => {
                let mut hasher = Sha256::new();

                copy(&mut file, &mut hasher)?;
                let hash_bytes = hasher.finalize();
                let slice_len = hash_bytes.len();

                Lazy::force_mut(&mut dyn_image_measure).kernel_hashes[i][0..slice_len]
                    .copy_from_slice(hash_bytes.as_ref());
            }
            SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384 => {
                let mut hasher = Sha384::new();

                copy(&mut file, &mut hasher)?;
                let hash_bytes = hasher.finalize();
                let slice_len = hash_bytes.len();

                Lazy::force_mut(&mut dyn_image_measure).kernel_hashes[i][0..slice_len]
                    .copy_from_slice(hash_bytes.as_ref());
            }
            SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_512 => {
                let mut hasher = Sha512::new();

                copy(&mut file, &mut hasher)?;
                let hash_bytes = hasher.finalize();
                let slice_len = hash_bytes.len();

                Lazy::force_mut(&mut dyn_image_measure).kernel_hashes[i][0..slice_len]
                    .copy_from_slice(hash_bytes.as_ref());
            }
            _ => continue,
        };
    }

    Lazy::force_mut(&mut dyn_image_measure).kernel_hashes_populated = true;

    Ok(())
}

/// Generate a hash of the app
/// Hashes are generated on startup and not re-calculated.
async fn generate_app_hash() -> Result<(), std::io::Error> {
    let supported_hashes = [
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384,
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_512,
    ];

    // Get the current running file.
    // NOTE: This is NOT secure or guaranteed, the file could be changed
    // behind our back, see https://doc.rust-lang.org/std/env/fn.current_exe.html
    // For a PoC this is fine though
    let current_exe_path = std::env::current_exe()?;
    let mut file = File::open(current_exe_path)?;

    let mut dyn_image_measure = match spdm::DYN_IMAGE_MEASURE.write() {
        Ok(val) => val,
        Err(_) => {
            return Err(std::io::Error::other("RwLock error"));
        }
    };

    for (i, measurement_hash_algo) in supported_hashes.iter().enumerate() {
        match *measurement_hash_algo {
            SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256 => {
                let mut hasher = Sha256::new();

                copy(&mut file, &mut hasher)?;
                let hash_bytes = hasher.finalize();
                let slice_len = hash_bytes.len();

                Lazy::force_mut(&mut dyn_image_measure).app_hashes[i][0..slice_len]
                    .copy_from_slice(hash_bytes.as_ref());
            }
            SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384 => {
                let mut hasher = Sha384::new();

                copy(&mut file, &mut hasher)?;
                let hash_bytes = hasher.finalize();
                let slice_len = hash_bytes.len();

                Lazy::force_mut(&mut dyn_image_measure).app_hashes[i][0..slice_len]
                    .copy_from_slice(hash_bytes.as_ref());
            }
            SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_512 => {
                let mut hasher = Sha512::new();

                copy(&mut file, &mut hasher)?;
                let hash_bytes = hasher.finalize();
                let slice_len = hash_bytes.len();

                Lazy::force_mut(&mut dyn_image_measure).app_hashes[i][0..slice_len]
                    .copy_from_slice(hash_bytes.as_ref());
            }
            _ => continue,
        };
    }

    Lazy::force_mut(&mut dyn_image_measure).app_hashes_populated = true;

    Ok(())
}

#[test]
fn test_parse_request_codes_valid() {
    assert_eq!(
        parse_request_codes("get-version").unwrap(),
        vec![RequestCode::GetVersion {}]
    );
    assert_eq!(
        parse_request_codes("get-version,get-capabilities,negotiate-algorithms").unwrap(),
        vec![
            RequestCode::GetVersion {},
            RequestCode::GetCapabilities {},
            RequestCode::NegotiateAlgorithms {}
        ]
    );
    assert_eq!(
        parse_request_codes("get-version,get-measurement[index=255,raw-bitstream]").unwrap(),
        vec![
            RequestCode::GetVersion {},
            RequestCode::GetMeasurement {
                index: 255,
                raw_bitstream: true
            }
        ]
    );
    assert_eq!(
        parse_request_codes("get-version,get-measurement[index=32]").unwrap(),
        vec![
            RequestCode::GetVersion {},
            RequestCode::GetMeasurement {
                index: 32,
                raw_bitstream: false
            }
        ]
    );
    // Test all valid sub arguments
    assert_eq!(
        parse_request_codes(
            "get-certificate[tcg-dice-evidence-binding-checks],
             challenge[MEAS_HASH_TYPE],key-update[single-direction],
             encapsulated-send-receive[secure-msg],
             custom[1234]"
        )
        .unwrap(),
        vec![
            RequestCode::GetCertificate {
                tcg_dice_evidence_binding_checks: true
            },
            RequestCode::Challenge {
                challenge_request: Some("MEAS_HASH_TYPE".to_string())
            },
            RequestCode::KeyUpdate {
                single_direction: true
            },
            RequestCode::EncapsulatedSendReceive { secure_msg: true },
            RequestCode::Custom { value: 1234 }
        ]
    );
}

#[test]
fn test_parse_request_codes_invalid() {
    // Negative test for invalid user inputs
    // Unexpected ',' at the end
    assert!(parse_request_codes("get-version,").is_err());
    // Missing ',' delimeter
    assert!(parse_request_codes("get-versionget-capabilities").is_err());
    // Missing required "index=<measurement_index>"
    assert!(parse_request_codes("get-measurement[raw-bitsream]").is_err());
    // Missing required subargument
    assert!(parse_request_codes("get-measurement").is_err());
    // Invalid measurement index specified
    assert!(parse_request_codes("get-measurement[index=wompwomp,raw-bitstream]").is_err());
    // Invalid subarguments
    assert!(parse_request_codes("get-certificate[tcg-blah...]").is_err());
    assert!(parse_request_codes("key-update[double-direction]").is_err());
    assert!(parse_request_codes("encapsulated-send-receive[blah]").is_err());
    assert!(parse_request_codes("custom[decaf]").is_err());
    // Unexpected subarguments
    assert!(parse_request_codes("get-digests[]").is_err());
    assert!(parse_request_codes("get-version[deadpool]").is_err());
    // Total Nonsense
    assert!(parse_request_codes(",get-version.cpp").is_err());
    assert!(parse_request_codes("[]").is_err());
}
