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
    // The scratch buffer allocated here is intentionally not tracked for
    // this transitional API, mirroring the historic leak-on-exit
    // behaviour. Use `SpdmContext::setup_transport_layer` instead, which
    // frees the scratch buffer on drop.
    setup_transport_layer_impl(context, trans, libspdm_max_spdm_msg_size, &mut None)
}

fn setup_transport_layer_impl(
    context: *mut c_void,
    trans: TransportLayer,
    libspdm_max_spdm_msg_size: u32,
    scratch_record: &mut Option<(*mut c_void, Layout)>,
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

    *scratch_record = Some((libspdm_scratch_buffer_ptr, libspdm_scratch_buffer_layout));

    Ok(())
}

/// An owned libspdm SPDM context.
///
/// This owns the memory backing the `libspdm_context_t` and the libspdm
/// scratch buffer and frees them on drop.
///
/// Note that the context is shared mutable state: libspdm mutates it
/// through C calls and the registered device IO callbacks, so all methods
/// take `&self` (handle semantics) rather than `&mut self`.
///
/// While the codebase is migrated to this type the raw context pointer can
/// be accessed with [`SpdmContext::as_ptr`]. New code should not use it.
pub struct SpdmContext {
    context: *mut c_void,
    context_layout: Layout,
    scratch: Option<(*mut c_void, Layout)>,
}

impl SpdmContext {
    /// Allocate and initialise a new SPDM context.
    pub fn new() -> Self {
        unsafe {
            let libspdm_cntx_size = libspdm_get_context_size();
            let context_layout = Layout::from_size_align(libspdm_cntx_size, 8).unwrap();
            let libspdm_cntx = alloc(context_layout);

            let context: *mut c_void = libspdm_cntx as *mut _ as *mut c_void;
            libspdm_init_context(context);

            SpdmContext {
                context,
                context_layout,
                scratch: None,
            }
        }
    }

    /// The raw `libspdm_context_t` pointer.
    ///
    /// Escape hatch for the transports and other FFI users that have not
    /// been migrated to the safe API yet. Don't use this in new code.
    #[doc(hidden)]
    pub fn as_ptr(&self) -> *mut c_void {
        self.context
    }

    /// Register the transport layer encode/decode functions for `trans`
    /// and allocate the libspdm scratch buffer.
    ///
    /// Set capabilities and choose algorithms, based upon need
    pub fn setup_transport_layer(
        &mut self,
        trans: TransportLayer,
        libspdm_max_spdm_msg_size: u32,
    ) -> Result<(), ()> {
        let mut scratch: Option<(*mut c_void, Layout)> = None;
        let ret = setup_transport_layer_impl(
            self.context,
            trans,
            libspdm_max_spdm_msg_size,
            &mut scratch,
        );
        self.scratch = scratch;
        ret
    }

    /// Register the device send and receive message callbacks libspdm
    /// uses to exchange messages over the transport.
    pub fn register_device_io(
        &self,
        send: libspdm_device_send_message_func,
        receive: libspdm_device_receive_message_func,
    ) {
        unsafe { libspdm_register_device_io_func(self.context, send, receive) }
    }

    /// Register the device buffer acquire/release callbacks libspdm uses
    /// to obtain message buffers.
    pub fn register_device_buffer(
        &self,
        sender_buffer_size: u32,
        receiver_buffer_size: u32,
        acquire_sender_buffer: libspdm_device_acquire_sender_buffer_func,
        release_sender_buffer: libspdm_device_release_sender_buffer_func,
        acquire_receiver_buffer: libspdm_device_acquire_receiver_buffer_func,
        release_receiver_buffer: libspdm_device_release_receiver_buffer_func,
    ) {
        unsafe {
            libspdm_register_device_buffer_func(
                self.context,
                sender_buffer_size,
                receiver_buffer_size,
                acquire_sender_buffer,
                release_sender_buffer,
                acquire_receiver_buffer,
                release_receiver_buffer,
            )
        }
    }

    /// Create connection with the responder.
    ///
    /// Returns Err(ret), where ret is a libspdm return status indicating
    /// an error.
    pub fn initialise_connection(&self, slot_id: u8) -> Result<(), u32> {
        unsafe { initialise_connection(self.context, slot_id) }
    }

    /// Manage/start an SPDM session.
    ///
    /// Returns the resulting session information or a libspdm return
    /// status indicating an error.
    pub fn start_session(&self, slot_id: u8, use_psk: bool) -> Result<SpdmSessionInfo, u32> {
        unsafe { start_session(self.context, slot_id, use_psk) }
    }

    /// Get the negotiated SPDM version, capabilities and algorithms and
    /// print them.
    pub fn get_negotiated_algos(&self, slot_id: u8) -> Result<(), u32> {
        unsafe { get_negotiated_algos(self.context, slot_id) }
    }

    /// Get all of the measurements from the responder.
    #[cfg(not(feature = "no_std"))]
    pub fn get_measurements(&self, slot_id: u8) -> Result<(), u32> {
        unsafe { get_measurements(self.context, slot_id) }
    }

    /// Get the number of measurement blocks supported by the responder.
    pub fn get_num_meas_blocks(
        &self,
        slot_id: u8,
        measurement_record: &mut [u8; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize],
    ) -> Result<u8, u32> {
        unsafe { get_num_meas_blocks(self.context, slot_id, measurement_record) }
    }

    /// Get a single measurement from the responder into `measurement_record`.
    ///
    /// Returns (dmtf_spec_measure_type, measurement_record_length) on
    /// success.
    #[cfg(not(feature = "no_std"))]
    pub fn get_measurement(
        &self,
        slot_id: u8,
        raw_bitstream: bool,
        measurement_index: u32,
        measurement_record: &mut [u8; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize],
    ) -> Result<(u8, u32), u32> {
        unsafe {
            get_measurement(
                self.context,
                slot_id,
                raw_bitstream,
                measurement_index,
                measurement_record,
            )
        }
    }

    /// Send a RESPOND_IF_READY request for a pending response.
    pub fn requester_respond_if_ready(
        &self,
        session_info: &mut SpdmSessionInfo,
        expected_response_code: u8,
    ) -> Result<(), u32> {
        unsafe { requester_respond_if_ready(self.context, session_info, expected_response_code) }
    }

    /// Returns true if the given requester and responder capability flags
    /// are supported by this context.
    pub fn is_capabilities_flag_supported(
        &self,
        is_requester: bool,
        requester_capabilities_flag: u32,
        responder_capabilities_flag: u32,
    ) -> bool {
        unsafe {
            libspdm_is_capabilities_flag_supported(
                self.context as *const libspdm_context_t,
                is_requester,
                requester_capabilities_flag,
                responder_capabilities_flag,
            )
        }
    }

    /// The negotiated base asymmetric algorithm for `slot_id`.
    pub fn get_base_asym_algo(&self, slot_id: u8) -> Result<SpdmAlgoBaseAsym, u32> {
        unsafe { get_base_asym_algo(self.context, slot_id) }
    }

    /// The negotiated base hash algorithm for `slot_id`.
    pub fn get_base_hash_algo(&self, slot_id: u8) -> Result<SpdmAlgoBaseHash, u32> {
        unsafe { get_base_hash_algo(self.context, slot_id) }
    }

    /// Attach an application state object to the context, taking
    /// ownership of it.
    ///
    /// The state can be retrieved with [`SpdmContext::app_state_mut`].
    /// Only a single application state can be attached to a context.
    ///
    /// # Panics
    ///
    /// Panics if the state could not be attached to the context.
    pub fn attach_app_state<T>(&self, state: Box<T>) {
        let parameter = libspdm_data_parameter_t::new_local(0);
        let state_ptr = Box::into_raw(state) as *mut c_void;

        let ret = unsafe {
            libspdm_set_data(
                self.context,
                libspdm_data_type_t_LIBSPDM_DATA_APP_CONTEXT_DATA,
                &parameter as *const libspdm_data_parameter_t,
                &state_ptr as *const *mut c_void as *const c_void,
                core::mem::size_of::<*mut c_void>(),
            )
        };

        assert!(
            !LibspdmReturnStatus::libspdm_status_is_error(ret),
            "Failed to attach application state to the SPDM context"
        );
    }

    /// Get the application state attached to the context with
    /// [`SpdmContext::attach_app_state`].
    ///
    /// Returns None if no application state is attached.
    ///
    /// # Safety
    ///
    /// `T` must be the same type that was attached. The caller must
    /// ensure that access through the returned reference does not alias
    /// any other live reference; in practice this is guaranteed by
    /// libspdm calling the device IO callbacks serially.
    pub unsafe fn app_state_mut<T>(&self) -> Option<&'static mut T> {
        let parameter = libspdm_data_parameter_t::new_local(0);
        let mut state_ptr: *mut c_void = ptr::null_mut();
        let mut data_size = core::mem::size_of::<*mut c_void>();

        let ret = unsafe {
            libspdm_get_data(
                self.context,
                libspdm_data_type_t_LIBSPDM_DATA_APP_CONTEXT_DATA,
                &parameter as *const libspdm_data_parameter_t,
                &mut state_ptr as *mut *mut c_void as *mut c_void,
                &mut data_size,
            )
        };

        assert!(
            !LibspdmReturnStatus::libspdm_status_is_error(ret),
            "Failed to get application state from the SPDM context"
        );

        if state_ptr.is_null() {
            None
        } else {
            Some(unsafe { &mut *(state_ptr as *mut T) })
        }
    }
}

impl Drop for SpdmContext {
    fn drop(&mut self) {
        unsafe {
            libspdm_deinit_context(self.context);
            if let Some((scratch, layout)) = self.scratch.take() {
                dealloc(scratch as *mut u8, layout);
            }
            dealloc(self.context as *mut u8, self.context_layout);
        }
    }
}

impl Default for SpdmContext {
    fn default() -> Self {
        Self::new()
    }
}
