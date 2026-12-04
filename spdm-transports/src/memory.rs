// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2026, Western Digital Corporation or its affiliates.

//! An in-memory transport backend.
//!
//! Instead of talking to a device, messages received by libspdm are taken
//! from a queue filled by the caller, and messages sent by libspdm are
//! recorded (or handed to a callback). This allows running the SPDM
//! requester and responder logic in-process, which is used by the fuzzing
//! harnesses and to connect a requester and responder back to back.
//!
//! Messages are transport layer messages, that is they include the
//! transport header for the transport layer configured with
//! `SpdmContext::setup_transport_layer()`.
//!
//! Unlike the other backends the IO buffers are owned by the per context
//! state, so multiple contexts can use this backend at the same time.

use core::ffi::c_void;
use libspdm::spdm::{
    LIBSPDM_MAX_SPDM_MSG_SIZE, LIBSPDM_STATUS_RECEIVE_FAIL, LIBSPDM_STATUS_SEND_FAIL, SpdmContext,
};
use std::collections::VecDeque;
use std::slice::{from_raw_parts, from_raw_parts_mut};

/// The size of the send and receive buffers.
pub const MEMORY_BUFFER_LEN: usize = LIBSPDM_MAX_SPDM_MSG_SIZE as usize;

/// Called with every message libspdm sends. Returns the messages that
/// should be queued to be received, or Err(()) if the send should fail.
pub type SendHook = Box<dyn FnMut(&[u8]) -> Result<Vec<Vec<u8>>, ()>>;

/// State of the memory device, attached to the SPDM context.
struct MemoryDeviceState {
    /// Messages that will be returned to libspdm, in order.
    incoming: VecDeque<Vec<u8>>,
    /// Messages libspdm has sent (if no `send_hook` is set).
    outgoing: Vec<Vec<u8>>,
    /// Optional handler for sent messages, see `set_send_hook()`.
    send_hook: Option<SendHook>,
    send_buffer: Vec<u8>,
    receive_buffer: Vec<u8>,
}

fn state(context: &SpdmContext) -> &'static mut MemoryDeviceState {
    unsafe {
        context
            .app_state_mut::<MemoryDeviceState>()
            .expect("No memory device state in SPDM context")
    }
}

fn state_from_ptr(context: *mut c_void) -> &'static mut MemoryDeviceState {
    let context = unsafe { SpdmContext::borrowed(context) };
    state(&context)
}

unsafe extern "C" fn memory_send_message(
    context: *mut c_void,
    message_size: usize,
    message_ptr: *const c_void,
    _timeout: u64,
) -> u32 {
    let state = state_from_ptr(context);
    let msg = unsafe { from_raw_parts(message_ptr as *const u8, message_size) };

    match state.send_hook.as_mut() {
        Some(hook) => match hook(msg) {
            Ok(responses) => state.incoming.extend(responses),
            Err(()) => return LIBSPDM_STATUS_SEND_FAIL,
        },
        None => state.outgoing.push(msg.to_vec()),
    }
    0
}

unsafe extern "C" fn memory_receive_message(
    context: *mut c_void,
    message_size: *mut usize,
    msg_buf_ptr: *mut *mut c_void,
    _timeout: u64,
) -> u32 {
    let state = state_from_ptr(context);

    let Some(msg) = state.incoming.pop_front() else {
        return LIBSPDM_STATUS_RECEIVE_FAIL;
    };

    // SAFETY: `message_size` is a valid usize pointer passed
    // to us by libspdm.
    if unsafe { *message_size } > MEMORY_BUFFER_LEN {
        return LIBSPDM_STATUS_RECEIVE_FAIL;
    }

    // `msg_buf_ptr` points to our receive buffer, see
    // `memory_acquire_receiver_buffer()`
    let buf = unsafe { from_raw_parts_mut(*msg_buf_ptr as *mut u8, MEMORY_BUFFER_LEN) };
    let len = msg.len().min(buf.len());
    buf[..len].copy_from_slice(&msg[..len]);
    unsafe { *message_size = len };
    0
}

unsafe extern "C" fn memory_acquire_sender_buffer(
    context: *mut c_void,
    msg_buf_ptr: *mut *mut c_void,
) -> u32 {
    let state = state_from_ptr(context);
    unsafe { *msg_buf_ptr = state.send_buffer.as_mut_ptr() as *mut c_void };
    0
}

unsafe extern "C" fn memory_acquire_receiver_buffer(
    context: *mut c_void,
    msg_buf_ptr: *mut *mut c_void,
) -> u32 {
    let state = state_from_ptr(context);
    unsafe { *msg_buf_ptr = state.receive_buffer.as_mut_ptr() as *mut c_void };
    0
}

/// The buffers are owned by the state, no-op required
unsafe extern "C" fn memory_release_buffer(_context: *mut c_void, _msg_buf_ptr: *const c_void) {}

/// # Summary
///
/// Registers the SPDM `context` for the in-memory backend.
///
/// The transport layer still needs to be setup with
/// `SpdmContext::setup_transport_layer()`.
///
/// # Panics
///
/// Panics if the state could not be attached to the SPDM context.
pub fn register_device(context: &SpdmContext) {
    let state = Box::new(MemoryDeviceState {
        incoming: VecDeque::new(),
        outgoing: Vec::new(),
        send_hook: None,
        send_buffer: vec![0; MEMORY_BUFFER_LEN],
        receive_buffer: vec![0; MEMORY_BUFFER_LEN],
    });
    context.attach_app_state(state);

    context.register_device_io(Some(memory_send_message), Some(memory_receive_message));
    context.register_device_buffer(
        MEMORY_BUFFER_LEN as u32,
        MEMORY_BUFFER_LEN as u32,
        Some(memory_acquire_sender_buffer),
        Some(memory_release_buffer),
        Some(memory_acquire_receiver_buffer),
        Some(memory_release_buffer),
    );
}

/// # Summary
///
/// Queue `msg` to be received by libspdm. Messages larger than
/// `MEMORY_BUFFER_LEN` are truncated when received.
pub fn push_incoming(context: &SpdmContext, msg: &[u8]) {
    state(context).incoming.push_back(msg.to_vec());
}

/// # Summary
///
/// The number of queued messages that have not been received yet.
pub fn pending_incoming(context: &SpdmContext) -> usize {
    state(context).incoming.len()
}

/// # Summary
///
/// Take the messages libspdm has sent since the last call.
pub fn take_outgoing(context: &SpdmContext) -> Vec<Vec<u8>> {
    std::mem::take(&mut state(context).outgoing)
}

/// # Summary
///
/// Drop all queued incoming and recorded outgoing messages.
pub fn clear(context: &SpdmContext) {
    let state = state(context);
    state.incoming.clear();
    state.outgoing.clear();
}

/// # Summary
///
/// Set (or with `None` remove) a hook that is called with every message
/// libspdm sends, instead of recording it. The messages the hook returns
/// are queued to be received.
///
/// This can be used to connect a requester to an in-process responder,
/// see `spdm_utils::fuzzing::Loopback`.
pub fn set_send_hook(context: &SpdmContext, hook: Option<SendHook>) {
    state(context).send_hook = hook;
}
