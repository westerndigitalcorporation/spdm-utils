// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! The starting point for SPDM-Utils.
//!
//! For more details see the help information printed by the binary
//! (which is generated from here) or the README
//!

#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(unnecessary_transmutes)]

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

impl libspdm_data_parameter_t {
    pub fn new_local(slot_id: u8) -> Self {
        Self {
            location: 0, // LIBSPDM_DATA_LOCATION_LOCAL
            additional_data: [slot_id, 0, 0, 0],
        }
    }

    pub fn new_connection(slot_id: u8) -> Self {
        Self {
            location: 1, // LIBSPDM_DATA_LOCATION_CONNECTION
            additional_data: [slot_id, 0, 0, 0],
        }
    }
}
