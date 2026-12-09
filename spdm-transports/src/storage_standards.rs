// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2024, Western Digital Corporation or its affiliates.

//! Contains all of the handlers for creating SPDM requests.

/// SCSI SPDM Related ADDITIONAL SENSE CODE (ASQ)
#[derive(Debug)]
pub enum ScsiAsc {
    InvalidFieldInCdb = 0x24, // ASCQ = 0x00
}

/// Defines the SPDM return status (upper byte) and error (lower byte)
/// for ATA as defined in DSP0284.
#[derive(Debug)]
pub enum AtaStatusErr {
    Success = 0x5000,
    InvalidCommand = 0x5104,
}

/// NVME Completion Queue Command Completion Status
#[derive(Debug)]
pub enum NvmeCmdStatus {
    Success = 0x0000,
    InvalidFieldInCmd = 0x0002,
    DoNotRetry = 0x4000,
}

/// Spdm Storage Operations as defined in DMTF DSP0286
#[derive(Debug, PartialEq)]
pub enum SpdmStorageOperationCodes {
    Discovery = 0x01,
    PendingInfo = 0x02,
    Message = 0x05,
    SecMessage = 0x06,
}

impl TryFrom<u8> for SpdmStorageOperationCodes {
    type Error = ();
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(SpdmStorageOperationCodes::Discovery),
            0x02 => Ok(SpdmStorageOperationCodes::PendingInfo),
            0x05 => Ok(SpdmStorageOperationCodes::Message),
            0x06 => Ok(SpdmStorageOperationCodes::SecMessage),
            _ => Err(()),
        }
    }
}

impl From<SpdmStorageOperationCodes> for u8 {
    fn from(op: SpdmStorageOperationCodes) -> Self {
        match op {
            SpdmStorageOperationCodes::Discovery => 0x01,
            SpdmStorageOperationCodes::PendingInfo => 0x02,
            SpdmStorageOperationCodes::Message => 0x05,
            SpdmStorageOperationCodes::SecMessage => 0x06,
        }
    }
}

/// Relevant Security Protocols as specified in Working Draft SCSI Primary
/// Commands - 6 (SPC-6)
#[derive(Debug, PartialEq)]
pub enum SpcSecurityProtocols {
    SecurityProtocolInformation,
    DmtfSpdm,
}

impl From<SpcSecurityProtocols> for u8 {
    fn from(c: SpcSecurityProtocols) -> Self {
        match c {
            SpcSecurityProtocols::SecurityProtocolInformation => 0x00,
            SpcSecurityProtocols::DmtfSpdm => 0xE8,
        }
    }
}

impl TryFrom<u8> for SpcSecurityProtocols {
    type Error = ();
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x00 => Ok(SpcSecurityProtocols::SecurityProtocolInformation),
            0xE8 => Ok(SpcSecurityProtocols::DmtfSpdm),
            _ => Err(()),
        }
    }
}

use nix::errno::Errno;

/// Read the SPDM storage transport virtual header (DSP0286) from `buf`.
///
/// Returns (`security_protocol`, `security_protocol_specific`), the
/// fields are little endian on the wire.
pub fn storage_transport_virtual_header(buf: &[u8]) -> (u8, u16) {
    assert!(buf.len() >= 3);
    (buf[0], u16::from_le_bytes([buf[1], buf[2]]))
}

/// # Summary
///
/// Pretty prints available SPDM features from an SPDM Storage Discovery response
/// (DSP0286).
///
/// # Parameter
///
/// * `dptr`: Buffer containing the Discovery response
///
/// # Returns
///
/// Ok(()) on success, or Err(Errno::ENOTSUP) if mandatory features are missing
pub fn print_spdm_storage_discovery(dptr: &[u8]) -> Result<(), Errno> {
    if dptr.len() < 32 {
        error!("SPDM Storage Discovery response buffer too small");
        return Err(Errno::EINVAL);
    }

    info!("--- SPDM Storage Discovery Start ---");

    let data_len = u16::from_be_bytes(dptr[..2].try_into().unwrap());
    let storage_binding_version = u16::from_be_bytes(dptr[2..4].try_into().unwrap());
    let max_connection_id = dptr[4] & 0b11;
    let supported_operations = dptr[8];

    info!(" Available bytes in SPDM Storage Data: {:}", data_len);
    info!(" Storage Binding Version: 0x{:x}", storage_binding_version);
    info!(" Max num connections: {:}", max_connection_id);
    if max_connection_id == 0 {
        info!("     - A value of 0 indicates 1 connection");
    }
    info!(" Supported Operations:");

    if supported_operations & (1 << SpdmStorageOperationCodes::Discovery as u8) != 0 {
        info!("     StorageDiscovery - Supported");
    } else {
        error!("    Device does not support mandatory StorageDiscovery");
        return Err(Errno::ENOTSUP);
    }

    if supported_operations & (1 << SpdmStorageOperationCodes::Message as u8) != 0 {
        info!("     StorageMessage - Supported");
    } else {
        error!("    Device does not support mandatory StorageMessage");
        return Err(Errno::ENOTSUP);
    }

    if supported_operations & (1 << SpdmStorageOperationCodes::PendingInfo as u8) != 0 {
        info!("     StoragePendingInfo - Supported");
    }
    if supported_operations & (1 << SpdmStorageOperationCodes::SecMessage as u8) != 0 {
        info!("     StorageSecMessage - Supported");
    }

    info!("--- SPDM Storage Discovery Response End ---");

    Ok(())
}
