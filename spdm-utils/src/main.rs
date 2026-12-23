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
use std::io::copy;
use std::path::Path;
use tokio::task;
#[macro_use]
extern crate log;
use env_logger::Env;
use libspdm::{responder, spdm};
use once_cell::sync::Lazy;
#[cfg(feature = "pci")]
use spdm_utils::cli_helpers;
use spdm_utils::{
    RequestCode, parse_request_codes, parse_spdm_versions, request, setup, test_suite,
};

pub static SOCKET_PATH: &str = "SPDM-Utils-loopback-socket";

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
        ///  - [RAW or raw]
        ///
        ///     Send an arbitrary SPDM message provided as a hex string and
        ///     print the response. No libspdm state or capability checks are
        ///     applied, so this can be used to send out-of-order or malformed
        ///     messages.
        ///
        ///     For example: `get-version,raw[13e00100],raw[14:83:00:ff]`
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
        #[arg(long, default_value = setup::DEFAULT_ASYM_ALGOS)]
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
        #[arg(long, default_value = setup::DEFAULT_HASH_ALGOS)]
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
        #[arg(long, default_value = setup::DEFAULT_DHE_NAMED_GROUPS)]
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
        #[arg(long, default_value = setup::DEFAULT_AEAD_CIPHER_SUITES)]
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
            warn!("This transport operation generally requires root privileges");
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

            setup::setup_requester_capabilities(
                &cntx,
                slot_id,
                asym_algos,
                pqc_asym_algo,
                hash_algos,
                dhe_named_groups,
                aead_cipher_suites,
            )?;

            let mut session_info =
                setup::connect_requester(&cntx, slot_id, cli.no_session, use_psk_exchange)?;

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
            let model = setup::parse_cert_model(&certificate_model)?;

            let tasks = if dynamic_image_measurements {
                Some([
                    task::spawn(generate_kernel_hash()),
                    task::spawn(generate_app_hash()),
                ])
            } else {
                None
            };

            setup::setup_responder(&cntx, &spdm_ver, model)?;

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
