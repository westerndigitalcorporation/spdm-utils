// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! SPDM requester operations: connection setup, sessions and
//! measurement fetching.

use super::psk::{PSK_HINT, PSK_LEN};
use super::*;
use crate::libspdm_rs::*;

impl SpdmContext {
    /// # Summary
    ///
    /// 2: Create connection with the responder
    ///
    /// # Parameter
    ///
    /// * `context`: The SPDM context
    /// * `slot_id`: Session slot-id
    ///
    /// # Returns
    ///
    /// Ok(()) on success
    /// Err(ret), where ret is a libspdm return status indicating an error.
    pub fn initialise_connection(&self, slot_id: u8) -> Result<(), u32> {
        let context = self.as_ptr();

        let ret = unsafe { libspdm_init_connection(context, false) };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            error!("libspdm_init_connection: failed with {:x?}", ret);
            return Err(ret);
        }

        let mut slot_mask: u8 = 0;
        let mut total_digest_buffer: [u8; (LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT) as usize] =
            [0; (LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT) as usize];
        let total_digest_buffer_ptr: *mut c_void =
            &mut total_digest_buffer as *mut _ as *mut c_void;

        let ret = unsafe {
            libspdm_get_digest(
                context,
                ptr::null_mut(),
                &mut slot_mask,
                total_digest_buffer_ptr,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            error!("libspdm_get_digest(): failed with {:x?}", ret);
            return Err(ret);
        }

        let mut cert_chain_size: usize = LIBSPDM_MAX_CERT_CHAIN_SIZE as usize;
        let mut cert_chain: [u8; LIBSPDM_MAX_CERT_CHAIN_SIZE as usize] =
            [0; LIBSPDM_MAX_CERT_CHAIN_SIZE as usize];
        let cert_chain_ptr: *mut c_void = &mut cert_chain as *mut _ as *mut c_void;

        let ret = unsafe {
            libspdm_get_certificate(
                context,
                ptr::null_mut(),
                slot_id,
                &mut cert_chain_size,
                cert_chain_ptr,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            error!("libspdm_get_certificate(): failed with {:x?}", ret);
            return Err(ret);
        }

        let mut measurement_hash: [u8; LIBSPDM_MAX_HASH_SIZE as usize] =
            [0; LIBSPDM_MAX_HASH_SIZE as usize];
        let measurement_hash_ptr: *mut c_void = &mut measurement_hash as *mut _ as *mut c_void;

        let ret = unsafe {
            libspdm_challenge(
                context,
                ptr::null_mut(),
                slot_id,
                SPDM_CHALLENGE_REQUEST_TCB_COMPONENT_MEASUREMENT_HASH as u8,
                measurement_hash_ptr,
                ptr::null_mut(),
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            error!("libspdm_challenge(): failed with {:x?}", ret);
            return Err(ret);
        }

        Ok(())
    }
}

impl SpdmContext {
    /// # Summary
    ///
    /// 4: Get all of the measurements from the Responder
    ///
    /// # Parameter
    ///
    /// * `context`: The SPDM context
    /// * `slot_id`: Session slot-id
    ///
    /// # Returns
    ///
    /// Ok(()) on success
    /// Err(ret), where ret is a libspdm return status indicating an error.
    #[cfg(not(feature = "no_std"))]
    pub fn get_measurements(&self, slot_id: u8) -> Result<(), u32> {
        let context = self.as_ptr();

        let mut request_attribute: u8 =
            libspdm_rs::SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE as u8;
        let mut num_measures: u8 = 0;

        // Get the total number of measurements
        let ret = unsafe {
            libspdm_get_measurement(
                context,
                ptr::null_mut(),
                request_attribute,
                SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS
                    as u8,
                slot_id,
                ptr::null_mut(),
                &mut num_measures,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }

        // Probe the measurements one by one
        // This is a waste of time as we can just collect all of the measurements,
        // but it provides a useful test
        for measurement_index in 1..0xFF {
            let mut number_of_blocks: u8 = 0;
            let mut measurement_record_length: u32 = LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE;
            let mut measurement_record: [u8; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize] =
                [0; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize];
            let measurement_record_ptr: *mut c_void =
                &mut measurement_record as *mut _ as *mut c_void;

            if measurement_index == SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_MEASUREMENT_MANIFEST {
                // Request the raw bitstream, so we can decode it for readability.
                request_attribute =
                    libspdm_rs::SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_RAW_BIT_STREAM_REQUESTED
                        as u8;
            } else {
                request_attribute =
                    libspdm_rs::SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE as u8;
            }

            let ret = unsafe {
                libspdm_get_measurement(
                    context,
                    ptr::null_mut(),
                    request_attribute,
                    measurement_index as u8,
                    slot_id,
                    ptr::null_mut(),
                    &mut number_of_blocks,
                    &mut measurement_record_length,
                    measurement_record_ptr,
                )
            };

            if LibspdmReturnStatus::libspdm_status_is_success(ret) {
                // If it was a success, reduce the number of measures
                // we are still looking for
                if num_measures == 0 {
                    // We have found too many measurements
                    return Err(libspdm_status_construct!(
                        LIBSPDM_SEVERITY_ERROR,
                        LIBSPDM_SOURCE_MEAS_COLLECT,
                        0x0001
                    ));
                }

                num_measures -= 1;
            } else if ret
                == libspdm_status_construct!(LIBSPDM_SEVERITY_ERROR, LIBSPDM_SOURCE_CORE, 0x000a)
            {
                // Wrong index, just continue
            } else {
                return Err(ret);
            }

            // Measurement Manifest
            if measurement_index == SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_MEASUREMENT_MANIFEST {
                // Let's attempt to decode this (assuming CBOR encoding),
                // a decoding failure likely implies that this was not CBOR encoded/serialised properly.

                let measurement_manifest = &measurement_record
                    [LIBSPDM_MANIFEST_RAW_BITSTREAM_OFFSET..measurement_record_length as usize];
                if process_cbor_measurement_manifest(self, slot_id, measurement_manifest).is_err() {
                    error!("Failed to process measurement manifest");
                }
            }
        }

        if num_measures != 0 {
            // We somehow didn't find all of the measurements
            return Err(libspdm_status_construct!(
                LIBSPDM_SEVERITY_ERROR,
                LIBSPDM_SOURCE_MEAS_COLLECT,
                0x0001
            ));
        }

        // Collect all of the measurements
        let mut number_of_blocks: u8 = 0;
        let mut measurement_record_length: u32 = LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE;
        let mut measurement_record: [u8; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize] =
            [0; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize];
        let measurement_record_ptr: *mut c_void = &mut measurement_record as *mut _ as *mut c_void;

        for i in 0..2 {
            if i == 0 {
                // Request the raw bitstream, so we can decode it for readability.
                request_attribute =
                    libspdm_rs::SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_RAW_BIT_STREAM_REQUESTED
                        as u8;
            } else {
                request_attribute =
                    libspdm_rs::SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE as u8;
            }

            let ret = unsafe {
                libspdm_get_measurement(
                    context,
                    ptr::null_mut(),
                    request_attribute,
                    SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS as u8,
                    slot_id,
                    ptr::null_mut(),
                    &mut number_of_blocks,
                    &mut measurement_record_length,
                    measurement_record_ptr,
                )
            };

            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                return Err(ret);
            }
        }

        Ok(())
    }
}

impl SpdmContext {
    /// # Summary
    ///
    /// Get the number of measurement blocks supported
    ///
    /// # Parameter
    ///
    /// * `context`: The SPDM context
    /// * `slot_id`: Session slot-id
    /// * `measurement_record`: A buffer to store the data in
    ///
    /// # Returns
    ///
    /// Ok(num_of_blocks) on success
    /// Err(e), where e is a libspdm return status indicating an error.
    pub fn get_num_meas_blocks(
        &self,
        slot_id: u8,
        measurement_record: &mut [u8; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize],
    ) -> Result<u8, u32> {
        let context = self.as_ptr();

        let mut number_of_blocks: u8 = 0;
        let mut measurement_record_length: u32 = measurement_record.len() as u32;
        let measurement_record_ptr: *mut c_void = measurement_record as *mut _ as *mut c_void;

        let request_attribute =
            libspdm_rs::SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE as u8;

        let ret = unsafe {
            libspdm_get_measurement(
                context,
                ptr::null_mut(),
                request_attribute,
                SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS
                    as u8,
                slot_id,
                ptr::null_mut(),
                &mut number_of_blocks,
                &mut measurement_record_length,
                measurement_record_ptr,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }

        Ok(number_of_blocks)
    }
}

impl SpdmContext {
    /// # Summary
    ///
    /// Get a single measurement from a responder
    ///
    /// # Parameter
    ///
    /// * `context`: The SPDM context
    /// * `slot_id`: Session slot-id
    /// * `measurement_index`: The measurement index we want to retrieve
    /// * `measurement_record`: A buffer to store the data in
    ///
    /// # Returns
    ///
    /// Ok((dmtf_spec_measure_type, measurement_record_length)) on success
    /// Err(ret), where ret is a libspdm return status indicating an error.
    #[cfg(not(feature = "no_std"))]
    pub fn get_measurement(
        &self,
        slot_id: u8,
        raw_bitstream: bool,
        measurement_index: u32,
        measurement_record: &mut [u8; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize],
    ) -> Result<(u8, u32), u32> {
        let context = self.as_ptr();

        let mut number_of_blocks: u8 = 0;
        let mut measurement_record_length: u32 = measurement_record.len() as u32;
        let measurement_record_ptr: *mut c_void = measurement_record as *mut _ as *mut c_void;
        let mut decode_measurement_manifest = true;

        if measurement_index == SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_MEASUREMENT_MANIFEST
            && !raw_bitstream
        {
            warn!("The measurement manifest will not be decoded unless fetched as raw-bitstream!");
            decode_measurement_manifest = false;
        }

        let request_attribute = if raw_bitstream {
            libspdm_rs::SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_RAW_BIT_STREAM_REQUESTED as u8
        } else {
            libspdm_rs::SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE as u8
        };

        let ret = unsafe {
            libspdm_get_measurement(
                context,
                ptr::null_mut(),
                request_attribute,
                measurement_index as u8,
                slot_id,
                ptr::null_mut(),
                &mut number_of_blocks,
                &mut measurement_record_length,
                measurement_record_ptr,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }

        // Measurement Manifest
        if measurement_index == SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_MEASUREMENT_MANIFEST
            && decode_measurement_manifest
        {
            // Let's attempt to decode this (assuming CBOR encoding),
            // a decoding failure likely implies that this was not CBOR encoded/serialised properly.

            let measurement_manifest = &measurement_record
                [LIBSPDM_MANIFEST_RAW_BITSTREAM_OFFSET..measurement_record_length as usize];
            if process_cbor_measurement_manifest(self, slot_id, measurement_manifest).is_err() {
                error!("Failed to process measurement manifest");
            }
        }

        let measurement_block_ptr =
            measurement_record_ptr as *mut libspdm_rs::spdm_measurement_block_dmtf_t;

        let measurement_block = unsafe { *measurement_block_ptr };

        if measurement_block.measurement_block_common_header.index != measurement_index as u8 {
            return Err(0);
        }

        if measurement_block
            .measurement_block_common_header
            .measurement_specification
            != libspdm_rs::SPDM_MEASUREMENT_SPECIFICATION_DMTF as u8
        {
            return Err(0);
        }

        let dmtf_spec_measure_type = measurement_block
            .measurement_block_dmtf_header
            .dmtf_spec_measurement_value_type;

        Ok((dmtf_spec_measure_type, measurement_record_length))
    }
}

impl SpdmContext {
    /// # Summary
    ///
    /// 5: Manage/start an SPDM session.
    ///
    /// # Parameter
    ///
    /// * `context`: The SPDM context
    /// * `slot_id`: Session slot-id
    /// * `use_psk`: usk PSK_EXCHANGE/PSK_FINISH if true, else KEY_EXCHANGE/FINISH
    ///
    /// # Returns
    ///
    /// Ok(()) on success
    /// Err(ret), where ret is a libspdm return status indicating an error.
    pub fn start_session(&self, slot_id: u8, use_psk: bool) -> Result<SpdmSessionInfo, u32> {
        let context = self.as_ptr();

        let mut session_info = SpdmSessionInfo {
            use_psk,
            measurement_hash_type: SPDM_CHALLENGE_REQUEST_TCB_COMPONENT_MEASUREMENT_HASH as u8,
            slot_id,
            session_policy: 0,
            session_id: 0,
            heartbeat_period: 0,
        };
        let mut measurement_hash: [u8; LIBSPDM_MAX_HASH_SIZE as usize] =
            [0; LIBSPDM_MAX_HASH_SIZE as usize];
        let measurement_hash_ptr: *mut c_void = &mut measurement_hash as *mut _ as *mut c_void;

        let ret = unsafe {
            libspdm_start_session(
                context,
                session_info.use_psk, // KeyExchange
                &PSK_HINT as *const _ as *const c_void,
                PSK_LEN as u16,
                session_info.measurement_hash_type,
                session_info.slot_id,
                session_info.session_policy,
                &mut session_info.session_id,
                &mut session_info.heartbeat_period,
                measurement_hash_ptr,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            // Gracefully handle an unsupported capability error from a responder
            if libspdm_status_code!(ret) == LIBSPDM_STATUS_UNSUPPORTED_CAP {
                error!("Unsupported capability detected from responder");
            } else {
                return Err(ret);
            }
        }
        Ok(session_info)
    }
}

impl SpdmContext {
    pub fn requester_respond_if_ready(
        &self,
        session_info: &mut SpdmSessionInfo,
        expected_response_code: u8,
    ) -> Result<(), u32> {
        let cntx_ptr = self.as_ptr();

        let context_ptr = cntx_ptr as *mut libspdm_rs::libspdm_context_t;
        let session_id_ptr = &mut session_info.session_id as *mut u32;
        let mut msg_size: usize = 0;
        let mut msg_buf: *mut c_void = core::ptr::null_mut();
        let msg_ptr_ptr = &mut msg_buf as *mut *mut c_void;

        let ret = unsafe {
            libspdm_rs::libspdm_acquire_sender_buffer(
                cntx_ptr as *mut libspdm_rs::libspdm_context_t,
                &mut msg_size,
                msg_ptr_ptr,
            )
        };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }

        // SAFETY: `context_ptr` is provided by libspdm and is `libspdm_context_t`
        let context = unsafe { &*context_ptr };

        let transport_header_size: usize =
            context.local_context.capability.transport_header_size as usize;

        assert!(
            msg_size
                >= (transport_header_size
                    + context.local_context.capability.transport_tail_size as usize)
        );

        let spdm_version: u8 = unsafe { libspdm_rs::libspdm_get_connection_version(context_ptr) };

        unsafe {
            let spdm_req = (msg_buf as *mut u8).add(transport_header_size);
            let spdm_req_ptr = spdm_req as *mut libspdm_rs::spdm_response_if_ready_request_t;
            (*spdm_req_ptr).header.spdm_version = spdm_version;
            (*spdm_req_ptr).header.request_response_code =
                u8::try_from(libspdm_rs::SPDM_RESPOND_IF_READY).unwrap();
            // Since there wasn't an error (NOT_READY), this will
            // default to zero. Spec states that this should be "The original
            // request code that triggered the ResponseNotReady error code
            // response"
            (*spdm_req_ptr).header.param1 = context.error_data.request_code;
            (*spdm_req_ptr).header.param2 = context.error_data.token;

            let spdm_request_size =
                core::mem::size_of::<libspdm_rs::spdm_response_if_ready_request_t>();

            let ret = libspdm_rs::libspdm_send_spdm_request(
                cntx_ptr as *mut libspdm_rs::libspdm_context_t,
                session_id_ptr,
                spdm_request_size,
                spdm_req_ptr as *mut _ as *mut c_void,
            );
            libspdm_rs::libspdm_release_sender_buffer(
                cntx_ptr as *mut libspdm_rs::libspdm_context_t,
            );

            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                return Err(ret);
            }
        }

        let mut response_size: usize = 0;
        let mut response_buf: *mut c_void = core::ptr::null_mut();
        let response_ptr_ptr = &mut response_buf as *mut *mut c_void;

        unsafe {
            let ret = libspdm_rs::libspdm_acquire_receiver_buffer(
                cntx_ptr as *mut libspdm_rs::libspdm_context_t,
                &mut response_size,
                response_ptr_ptr,
            );
            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                return Err(ret);
            }

            assert!(response_size >= transport_header_size);

            libspdm_rs::libspdm_zero_mem(response_buf, response_size);

            let ret = libspdm_rs::libspdm_receive_spdm_response(
                cntx_ptr as *mut libspdm_rs::libspdm_context_t,
                session_id_ptr,
                &mut response_size as *mut usize,
                response_ptr_ptr,
            );
            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                libspdm_rs::libspdm_release_receiver_buffer(
                    cntx_ptr as *mut libspdm_rs::libspdm_context_t,
                );
                return Err(ret);
            }
        }

        let spdm_response_ptr = response_buf as *mut libspdm_rs::spdm_message_header_t;
        // SAFETY: `spdm_response_ptr` is cast from `response_buf` which is an u8 buffer
        let spdm_response = unsafe { *spdm_response_ptr };

        // The response header has been copied, the receiver buffer must be
        // released before libspdm can receive another message.
        unsafe {
            libspdm_rs::libspdm_release_receiver_buffer(
                cntx_ptr as *mut libspdm_rs::libspdm_context_t,
            )
        };

        if response_size < core::mem::size_of::<libspdm_rs::spdm_message_header_t>() {
            return Err(LIBSPDM_STATUS_INVALID_MSG_SIZE);
        }

        if spdm_response.spdm_version != spdm_version {
            return Err(LIBSPDM_STATUS_INVALID_MSG_FIELD);
        }

        if u32::from(spdm_response.request_response_code) == libspdm_rs::SPDM_ERROR {
            // TODO: This request will typically fail here, as
            // SPDM-Utils responder is not expecting a RespondIfReady.
            let ret = unsafe {
                libspdm_rs::libspdm_handle_simple_error_response(context_ptr, spdm_response.param1)
            };
            return Err(ret);
        }

        if spdm_response.request_response_code != expected_response_code {
            return Err(LIBSPDM_STATUS_INVALID_MSG_FIELD);
        }

        Ok(())
    }
}
impl SpdmContext {
    /// Send a GET_VERSION request.
    pub fn get_version(&self) -> Result<(), u32> {
        let ret = unsafe {
            libspdm_get_version(
                self.as_ptr() as *mut libspdm_context_t,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        Ok(())
    }

    /// Send a GET_CAPABILITIES request.
    pub fn get_capabilities(&self) -> Result<(), u32> {
        let ret = unsafe { libspdm_get_capabilities(self.as_ptr() as *mut libspdm_context_t) };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        Ok(())
    }

    /// Send a NEGOTIATE_ALGORITHMS request.
    pub fn negotiate_algorithms(&self) -> Result<(), u32> {
        let ret = unsafe { libspdm_negotiate_algorithms(self.as_ptr() as *mut libspdm_context_t) };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        Ok(())
    }

    /// Send a GET_DIGESTS request, returning the slot mask and filling
    /// `total_digest_buffer`.
    pub fn get_digest(
        &self,
        session_id: Option<u32>,
        slot_mask: &mut u8,
        total_digest_buffer: &mut [u8; 64 * 8],
    ) -> Result<(), u32> {
        let session_id_storage = session_id.unwrap_or(0);
        let session_id = if session_id.is_none() {
            ptr::null()
        } else {
            &session_id_storage as *const u32
        };
        let ret = unsafe {
            libspdm_get_digest(
                self.as_ptr(),
                session_id,
                slot_mask,
                total_digest_buffer as *mut _ as *mut c_void,
            )
        };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        Ok(())
    }

    /// Send a GET_CERTIFICATE request for `slot_id`, filling
    /// `cert_chain`.
    ///
    /// Returns the size in bytes of the certificate chain.
    ///
    /// On failure the libspdm return status is returned, but note that
    /// for the certificate verification failures
    /// (LIBSPDM_STATUS_VERIF_*) the chain contents are still valid and
    /// are left in `cert_chain`.
    pub fn get_certificate(
        &self,
        session_id: Option<u32>,
        slot_id: u8,
        cert_chain_size: &mut usize,
        cert_chain: &mut [u8; LIBSPDM_MAX_CERT_CHAIN_SIZE as usize],
    ) -> Result<(), u32> {
        let session_id_storage = session_id.unwrap_or(0);
        let session_id = if session_id.is_none() {
            ptr::null()
        } else {
            &session_id_storage as *const u32
        };
        let ret = unsafe {
            libspdm_get_certificate(
                self.as_ptr(),
                session_id,
                slot_id,
                cert_chain_size,
                cert_chain as *mut _ as *mut c_void,
            )
        };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        Ok(())
    }

    /// Send a CHALLENGE request, filling `measurement_hash`.
    pub fn challenge(
        &self,
        slot_id: u8,
        measurement_hash_type: u8,
        measurement_hash: &mut [u8; LIBSPDM_MAX_HASH_SIZE as usize],
    ) -> Result<(), u32> {
        let ret = unsafe {
            libspdm_challenge(
                self.as_ptr(),
                ptr::null_mut(),
                slot_id,
                measurement_hash_type,
                measurement_hash as *mut _ as *mut c_void,
                ptr::null_mut(),
            )
        };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        Ok(())
    }

    /// Send a HEARTBEAT request.
    pub fn heartbeat(&self, session_id: u32) -> Result<(), u32> {
        let ret = unsafe { libspdm_heartbeat(self.as_ptr(), session_id) };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        Ok(())
    }

    /// Send a KEY_UPDATE request.
    pub fn key_update(&self, session_id: u32, single_direction: bool) -> Result<(), u32> {
        let ret = unsafe { libspdm_key_update(self.as_ptr(), session_id, single_direction) };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        Ok(())
    }

    /// Send an END_SESSION request.
    pub fn stop_session(&self, session_id: u32, end_session_attributes: u8) -> Result<(), u32> {
        let ret =
            unsafe { libspdm_stop_session(self.as_ptr(), session_id, end_session_attributes) };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        Ok(())
    }

    /// Run a series of SPDM encapsulated requests, starting with
    /// GET_ENCAPSULATED_REQUEST.
    pub fn send_receive_encap_request(&self, session_id: Option<u32>) -> Result<(), u32> {
        let session_id_storage = session_id.unwrap_or(0);
        let session_id = if session_id.is_none() {
            ptr::null()
        } else {
            &session_id_storage as *const u32
        };
        let ret = unsafe { libspdm_send_receive_encap_request(self.as_ptr(), session_id) };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        Ok(())
    }

    /// Send `request` as-is and return the raw response.
    ///
    /// The message in request is directly sent, with no checks or
    /// modifications made. This allows sending invalid or unsupported messages
    /// to a responder.
    ///
    /// The response isn't validated either and is directly returned if
    /// and error doesn't occur. The libspdm transcript is not updated
    /// and other connection settings are unchanged.
    pub fn send_receive_raw(
        &self,
        session_id: Option<u32>,
        request: &[u8],
    ) -> Result<Vec<u8>, u32> {
        let session_id_ptr = match session_id {
            Some(id) => &id as *const u32,
            None => ptr::null(),
        };

        let mut response = vec![0u8; LIBSPDM_MAX_SPDM_MSG_SIZE as usize];
        let mut response_size = response.len();

        let ret = unsafe {
            libspdm_send_receive_data(
                self.as_ptr(),
                session_id_ptr,
                false,
                request.as_ptr() as *const c_void,
                request.len(),
                response.as_mut_ptr() as *mut c_void,
                &mut response_size,
            )
        };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }

        response.truncate(response_size);

        Ok(response)
    }

    /// Send a GET_CSR request, filling `csr` and returning the size of
    /// the CSR in bytes.
    pub fn get_csr(&self, csr: &mut [u8]) -> Result<usize, u32> {
        let mut csr_len = csr.len();
        let ret = unsafe {
            libspdm_get_csr(
                self.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                csr as *mut _ as *mut c_void,
                &mut csr_len,
                0,
                0,
                ptr::null_mut(),
            )
        };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        Ok(csr_len)
    }

    /// Send a SET_CERTIFICATE request for `slot_id` with
    /// `cert_chain`.
    ///
    /// Note that `cert_chain` must remain valid for the lifetime of the
    /// request processing, the caller may need to keep the buffer alive.
    pub fn set_certificate(
        &self,
        session_id: Option<u32>,
        slot_id: u8,
        cert_chain: &mut [u8],
    ) -> Result<(), u32> {
        let session_id_storage = session_id.unwrap_or(0);
        let session_id = if session_id.is_none() {
            ptr::null()
        } else {
            &session_id_storage as *const u32
        };
        let ret = unsafe {
            libspdm_set_certificate(
                self.as_ptr(),
                session_id,
                slot_id,
                cert_chain.as_mut_ptr() as *mut c_void,
                cert_chain.len(),
            )
        };
        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        Ok(())
    }

    /// The size of the hash produced by the `base_hash_algo` hash
    /// algorithm.
    pub fn hash_size(base_hash_algo: u32) -> u32 {
        unsafe { libspdm_get_hash_size(base_hash_algo) }
    }
}
