// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! SPDM transport backends for SPDM-Utils.
//!
//! Each backend registers device IO callbacks with libspdm and is
//! enabled with `spdm-utils` CLI arguments. The PCIe DOE, NVMe and SCSI
//! backends are enabled with crate features.

#[macro_use]
extern crate log;

/// Raw bindgen bindings to the hardware/system libraries used by the
/// transport backends (libpci, libnvme, SCSI sg).
#[allow(non_upper_case_globals)]
#[allow(non_camel_case_types)]
#[allow(non_snake_case)]
#[allow(unnecessary_transmutes)]
pub mod raw {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

pub mod io_buffers;
pub mod memory;
pub mod qemu_server;
pub mod storage_standards;
pub mod tcp_client;
pub mod tcp_common;
pub mod tcp_server;
pub mod usb_i2c;

#[cfg(feature = "pci")]
pub mod doe_pci_cfg;
#[cfg(feature = "nvme")]
pub mod nvme;
#[cfg(feature = "scsi")]
pub mod scsi;
