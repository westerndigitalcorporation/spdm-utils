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

/// `LIBSPDM_STATUS_INVALID_MSG_SIZE` as a full libspdm status.
const STATUS_INVALID_MSG_SIZE: u32 = 0x8001_0000 | LIBSPDM_STATUS_INVALID_MSG_SIZE;

unsafe extern "C" fn pci_doe_decode_message(
    spdm_context: *mut c_void,
    session_id: *mut *mut u32,
    is_app_message: *mut bool,
    is_request_message: bool,
    transport_message_size: usize,
    transport_message: *mut c_void,
    message_size: *mut usize,
    message: *mut *mut c_void,
) -> libspdm_return_t {
    if transport_message_size < core::mem::size_of::<pci_doe_data_object_header_t>() + 1 {
        return STATUS_INVALID_MSG_SIZE;
    }
    unsafe {
        libspdm_transport_pci_doe_decode_message(
            spdm_context,
            session_id,
            is_app_message,
            is_request_message,
            transport_message_size,
            transport_message,
            message_size,
            message,
        )
    }
}

unsafe extern "C" fn mctp_decode_message(
    spdm_context: *mut c_void,
    session_id: *mut *mut u32,
    is_app_message: *mut bool,
    is_request_message: bool,
    transport_message_size: usize,
    transport_message: *mut c_void,
    message_size: *mut usize,
    message: *mut *mut c_void,
) -> libspdm_return_t {
    if transport_message_size < core::mem::size_of::<mctp_message_header_t>() + 1 {
        return STATUS_INVALID_MSG_SIZE;
    }
    unsafe {
        libspdm_transport_mctp_decode_message(
            spdm_context,
            session_id,
            is_app_message,
            is_request_message,
            transport_message_size,
            transport_message,
            message_size,
            message,
        )
    }
}

unsafe extern "C" fn storage_decode_message(
    spdm_context: *mut c_void,
    session_id: *mut *mut u32,
    is_app_message: *mut bool,
    is_request_message: bool,
    transport_message_size: usize,
    transport_message: *mut c_void,
    message_size: *mut usize,
    message: *mut *mut c_void,
) -> libspdm_return_t {
    if transport_message_size
        < core::mem::size_of::<libspdm_storage_transport_virtual_header_t>() + 1
    {
        return STATUS_INVALID_MSG_SIZE;
    }
    unsafe {
        libspdm_transport_storage_decode_message(
            spdm_context,
            session_id,
            is_app_message,
            is_request_message,
            transport_message_size,
            transport_message,
            message_size,
            message,
        )
    }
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
                    Some(pci_doe_decode_message),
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
                    Some(mctp_decode_message),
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
                    Some(storage_decode_message),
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
    /// The state attached with [`SpdmContext::attach_app_state`].
    app_state: core::cell::Cell<Option<AppState>>,
}

/// An attached application state and the function to free it.
type AppState = (*mut c_void, unsafe fn(*mut c_void));

/// Free an application state attached with [`SpdmContext::attach_app_state`].
unsafe fn drop_app_state<T>(state: *mut c_void) {
    drop(unsafe { Box::from_raw(state as *mut T) });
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
                app_state: core::cell::Cell::new(None),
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

    /// Create a temporary, non-owning view over an existing libspdm
    /// context.
    ///
    /// This is for use from libspdm device IO and buffer callbacks,
    /// which receive the raw context pointer from libspdm. The context
    /// is wrapped in `ManuallyDrop` so it is not freed when the view
    /// goes out of scope; the owned `SpdmContext` alive elsewhere
    /// retains ownership.
    ///
    /// # Safety
    ///
    /// `context` must point to a valid, initialised libspdm context that
    /// outlives the returned view.
    pub unsafe fn borrowed(context: *mut c_void) -> core::mem::ManuallyDrop<SpdmContext> {
        core::mem::ManuallyDrop::new(SpdmContext {
            context,
            context_layout: Layout::from_size_align(0, 8).unwrap(),
            scratch: None,
            app_state: core::cell::Cell::new(None),
        })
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

    /// Clear all information about the current connection (negotiated
    /// state, sessions and transcripts). The local configuration, such as
    /// capabilities, algorithms, certificates and the registered
    /// callbacks, is preserved.
    pub fn reset(&self) {
        unsafe { libspdm_reset_context(self.context) }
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

    /// Set the libspdm data item `data_type` to `data`.
    ///
    /// `parameter` selects the location (local/connection) and slot, see
    /// [`libspdm_data_parameter_t::new_local()`] and
    /// [`libspdm_data_parameter_t::new_connection()`].
    ///
    /// Returns Err(ret), where ret is a libspdm return status indicating
    /// an error.
    pub fn set_data<T>(
        &self,
        data_type: u32,
        parameter: &libspdm_data_parameter_t,
        data: &T,
    ) -> Result<(), u32> {
        let ret = unsafe {
            libspdm_set_data(
                self.context,
                data_type,
                parameter as *const libspdm_data_parameter_t,
                data as *const T as *const c_void,
                core::mem::size_of::<T>(),
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            error!("Failed to set data (type: {})", data_type);
            return Err(ret);
        }
        Ok(())
    }

    /// Set the libspdm data item `data_type` to the byte slice `data`.
    ///
    /// As with [`SpdmContext::set_data`], except the data is a byte slice,
    /// used for certificate chains and similar large items.
    pub fn set_data_slice(
        &self,
        data_type: u32,
        parameter: &libspdm_data_parameter_t,
        data: &[u8],
    ) -> Result<(), u32> {
        let ret = unsafe {
            libspdm_set_data(
                self.context,
                data_type,
                parameter as *const libspdm_data_parameter_t,
                data.as_ptr() as *mut c_void,
                data.len(),
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            error!("Failed to set data (type: {})", data_type);
            return Err(ret);
        }
        Ok(())
    }

    /// Set the local certificate chain of `slot_id`, see
    /// [`set_local_cert_chain`].
    pub fn set_local_cert_chain(&self, slot_id: u8, chain: Vec<u8>) -> Result<(), u32> {
        set_local_cert_chain(self.context, slot_id, chain)
    }

    /// Get the libspdm data item `data_type` into `data`.
    ///
    /// Returns Err(ret), where ret is a libspdm return status indicating
    /// an error.
    pub fn get_data<T>(
        &self,
        data_type: u32,
        parameter: &libspdm_data_parameter_t,
        data: &mut T,
    ) -> Result<(), u32> {
        let mut data_size = core::mem::size_of::<T>();
        let ret = unsafe {
            libspdm_get_data(
                self.context,
                data_type,
                parameter as *const libspdm_data_parameter_t,
                data as *mut T as *mut c_void,
                &mut data_size,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            error!("Failed to get data (type: {})", data_type);
            return Err(ret);
        }
        Ok(())
    }

    /// Attach an application state object to the context, taking
    /// ownership of it.
    ///
    /// The state can be retrieved with [`SpdmContext::app_state_mut`].
    /// Only a single application state can be attached to a context. The
    /// state is dropped when the context is dropped.
    ///
    /// # Panics
    ///
    /// Panics if the state could not be attached to the context, or if a
    /// state is already attached.
    pub fn attach_app_state<T>(&self, state: Box<T>) {
        assert!(
            self.app_state.get().is_none(),
            "An application state is already attached to the SPDM context"
        );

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

        self.app_state.set(Some((
            state_ptr,
            drop_app_state::<T> as unsafe fn(*mut c_void),
        )));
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
            free_context_certs(self.context);
            if let Some((scratch, layout)) = self.scratch.take() {
                dealloc(scratch as *mut u8, layout);
            }
            dealloc(self.context as *mut u8, self.context_layout);
            if let Some((state, drop_state)) = self.app_state.take() {
                drop_state(state);
            }
        }
    }
}

impl Default for SpdmContext {
    fn default() -> Self {
        Self::new()
    }
}
