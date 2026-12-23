// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2026, Western Digital Corporation or its affiliates.

//! The SPDM-Utils requester and responder logic.
//!
//! This is used by the `spdm_utils` binary and by the fuzzing harnesses
//! (see `fuzz/`), so that the fuzzers exercise the same code paths as
//! the binary.

// All unsafe FFI operations are confined to the `libspdm` and
// `spdm-transports` crates.
#![forbid(unsafe_code)]

#[macro_use]
extern crate log;

use clap::Subcommand;
use libspdm::libspdm_rs::*;
use libspdm::spdm;

pub mod cli_helpers;
pub mod request;
pub mod setup;
pub mod tcg_concise_evidence_binding;
pub mod test_suite;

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
    Raw {
        #[clap(value_parser = parse_hex_message)]
        message: ::std::vec::Vec<u8>,
    },
}

/// # Summary
///
/// Parse a hex encoded SPDM message, e.g. `10840000`, for the `raw` request.
/// Whitespace, `:`, `_` and `-` separators are ignored. The message must
/// contain at least the `SPDMVersion` and `RequestResponseCode` bytes.
pub fn parse_hex_message(s: &str) -> Result<Vec<u8>, String> {
    let hex: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, ':' | '_' | '-'))
        .collect();

    if !hex.len().is_multiple_of(2) {
        return Err(format!("Odd number of hex digits in '{s}'"));
    }

    let message = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|e| format!("Invalid hex message '{s}': {e}"))?;

    if message.len() < 2 {
        return Err(
            "A raw message should have at least the SPDMVersion and RequestResponseCode".into(),
        );
    }

    Ok(message)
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
            "RAW" | "raw" => match subargs {
                Some(hex) => Ok(RequestCode::Raw {
                    message: parse_hex_message(hex)?,
                }),
                None => {
                    error!("raw requires the message, e.g. raw[10840000]");
                    Err(s.to_string())
                }
            },
            _ => {
                error!("Unsupported request code: {}", s);
                Err(s.to_string())
            }
        }
    }
}

pub fn parse_spdm_versions(s: &str) -> Result<Vec<u16>, String> {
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

pub fn parse_request_codes(s: &str) -> Result<Vec<RequestCode>, String> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn test_parse_raw_request() {
        assert_eq!(
            parse_request_codes("get-version,raw[13e00100],raw[14:83:00:ff]").unwrap(),
            vec![
                RequestCode::GetVersion {},
                RequestCode::Raw {
                    message: vec![0x13, 0xe0, 0x01, 0x00]
                },
                RequestCode::Raw {
                    message: vec![0x14, 0x83, 0x00, 0xff]
                },
            ]
        );
        // Missing message, odd length, non-hex, too short
        assert!(parse_request_codes("raw").is_err());
        assert!(parse_request_codes("raw[138]").is_err());
        assert!(parse_request_codes("raw[13zz]").is_err());
        assert!(parse_request_codes("raw[13]").is_err());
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
}
