// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! SPDM context setup: allocation, transport layer registration and
//! connection state types shared by the requester and responder.

use super::*;
use crate::libspdm_rs::*;

#[cfg_attr(not(feature = "no_std"), derive(ValueEnum))]
#[derive(Debug, Clone, PartialEq, Copy)]
pub enum TransportLayer {
    /// PCIe Data Object Exchange
    Doe,
    /// DMTF Management Component Transport Protocol
    Mctp,
    /// SCSI Security Protocol In/Out commands
    Storage,
    /// TCP/IP over networking
    Tcp,
}

/// Contains the information used to setup the current
/// SPDM session.
#[derive(Default)]
pub struct SpdmSessionInfo {
    // False means to use KEY_EXCHANGE/FINISH to start a session.
    // True means to use PSK_EXCHANGE/PSK_FINISH to start a session.
    pub use_psk: bool,
    // The type of the measurement hash.
    pub measurement_hash_type: u8,
    //  The number of slot for the certificate chain.
    pub slot_id: u8,
    // The policy for the session.
    pub session_policy: u8,
    // The session ID of the session.
    pub session_id: u32,
    // The heartbeat period for the session.
    pub heartbeat_period: u8,
}

impl fmt::Display for SpdmSessionInfo {
    /// A debug print format for the SpdmSessionInfo struct
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "\nCreated an SPDMSession with the following config:")?;

        let psk = match self.use_psk {
            true => String::from("PSK_EXCHANGE/PSK_FINISH to start a session"),
            _ => String::from("KEY_EXCHANGE/FINISH to start a session"),
        };
        writeln!(
            f,
            "use_psk: {}, measurement_hash_type: {}, slot_id: {},
        session_policy: {}, session_id: {}, heartbeat_period: {}",
            psk,
            self.measurement_hash_type,
            self.slot_id,
            self.session_policy,
            self.session_id,
            self.heartbeat_period
        )
    }
}

/* Maximum size of a large SPDM message.
 * If chunk is unsupported, it must be same as DATA_TRANSFER_SIZE.
 * If chunk is supported, it must be larger than DATA_TRANSFER_SIZE.
 * It matches MaxSPDMmsgSize in SPDM specification. */
pub const LIBSPDM_MAX_SPDM_MSG_SIZE: u32 = 0x2000;

/// # Summary
///
/// 1.1: Allocate buffer for the spdm_context, initialize it, and setup
/// scratch_buffer.
///
/// # Returns
///
/// `cntx_ptr` pointing to the initialised SPDM context.
///
/// # Panics
///
/// Panics if failed to allocate for the SPDM or the scratch buffer.
pub fn initialise_spdm_context() -> *mut c_void {
    unsafe {
        let libspdm_cntx_size = libspdm_get_context_size();
        let libspdm_cntx_layout = Layout::from_size_align(libspdm_cntx_size, 8).unwrap();
        let libspdm_cntx = alloc(libspdm_cntx_layout);

        if libspdm_cntx.is_null() {
            panic!("Unable to allocate libspdm context");
        }

        let cntx_ptr: *mut c_void = libspdm_cntx as *mut _ as *mut c_void;

        libspdm_init_context(cntx_ptr);

        cntx_ptr
    }
}

/// # Summary
///
/// 1.3: Set capabilities and choose algorithms, based upon need
///
/// # Parameter
///
/// * `context`: The SPDM context
///
/// # Returns
///
/// Ok(()) on success
pub unsafe fn setup_transport_layer(
    context: *mut c_void,
    trans: TransportLayer,
    libspdm_max_spdm_msg_size: u32,
) -> Result<(), ()> {
    match trans {
        TransportLayer::Doe => {
            unsafe {
                libspdm_register_transport_layer_func(
                    context,
                    libspdm_max_spdm_msg_size
                        - (LIBSPDM_PCI_DOE_TRANSPORT_HEADER_SIZE
                            + LIBSPDM_PCI_DOE_TRANSPORT_TAIL_SIZE),
                    LIBSPDM_PCI_DOE_TRANSPORT_HEADER_SIZE,
                    LIBSPDM_PCI_DOE_TRANSPORT_TAIL_SIZE,
                    Some(libspdm_transport_pci_doe_encode_message),
                    Some(libspdm_transport_pci_doe_decode_message),
                )
            };
        }
        TransportLayer::Mctp => {
            unsafe {
                libspdm_register_transport_layer_func(
                    context,
                    libspdm_max_spdm_msg_size
                        - (LIBSPDM_MCTP_TRANSPORT_HEADER_SIZE + LIBSPDM_MCTP_TRANSPORT_TAIL_SIZE),
                    LIBSPDM_MCTP_TRANSPORT_HEADER_SIZE,
                    LIBSPDM_MCTP_TRANSPORT_TAIL_SIZE,
                    Some(libspdm_transport_mctp_encode_message),
                    Some(libspdm_transport_mctp_decode_message),
                )
            };
        }
        TransportLayer::Storage => {
            unsafe {
                libspdm_register_transport_layer_func(
                    context,
                    libspdm_max_spdm_msg_size,
                    LIBSPDM_STORAGE_TRANSPORT_HEADER_SIZE,
                    LIBSPDM_STORAGE_TRANSPORT_TAIL_SIZE,
                    Some(libspdm_transport_storage_encode_message),
                    Some(libspdm_transport_storage_decode_message),
                )
            };
        }
        TransportLayer::Tcp => {
            unsafe {
                libspdm_register_transport_layer_func(
                    context,
                    libspdm_max_spdm_msg_size,
                    LIBSPDM_TCP_TRANSPORT_HEADER_SIZE,
                    LIBSPDM_TCP_TRANSPORT_TAIL_SIZE,
                    Some(libspdm_transport_tcp_encode_message),
                    Some(libspdm_transport_tcp_decode_message),
                )
            };
        }
    }

    let libspdm_scratch_buffer_size =
        unsafe { libspdm_get_sizeof_required_scratch_buffer(context) };
    let libspdm_scratch_buffer_layout =
        match Layout::from_size_align(libspdm_scratch_buffer_size, 8) {
            Ok(layout) => layout,
            Err(e) => {
                error!("Failed to generate layout: {:?}", e);
                return Err(());
            }
        };
    let libspdm_scratch_buffer = unsafe { alloc(libspdm_scratch_buffer_layout) };

    if libspdm_scratch_buffer.is_null() {
        error!("Unable to allocate libspdm scratch buffer");
        return Err(());
    }

    let libspdm_scratch_buffer_ptr: *mut c_void = libspdm_scratch_buffer as *mut _ as *mut c_void;

    unsafe {
        libspdm_set_scratch_buffer(
            context,
            libspdm_scratch_buffer_ptr,
            libspdm_scratch_buffer_size,
        )
    };

    Ok(())
}
