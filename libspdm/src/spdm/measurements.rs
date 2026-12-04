// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! Responder-side measurement collection helpers and measurement
//! manifest processing.

use super::*;
use crate::libspdm_rs::*;

#[cfg(not(feature = "no_std"))]
/// The measurement values dynamically generated.
pub struct DynamicImageMeasurements {
    /// This is a list of hashes of the kernel
    /// This is set by the generate_kernel_hash() function which is run async
    /// at start up and then accessed via the
    /// libspdm_fill_measurement_image_hash_block() function
    pub kernel_hashes: [[u8; 64]; 3],
    /// Have the kernel hashes been populated
    pub kernel_hashes_populated: bool,
    /// This is a list of hashes of the running application
    /// This is set by the generate_app_hash() function which is run async
    /// at start up and then accessed via the
    /// libspdm_fill_measurement_image_hash_block() function
    pub app_hashes: [[u8; 64]; 3],
    /// Have the app hashes been populated
    pub app_hashes_populated: bool,
}

#[cfg(not(feature = "no_std"))]
impl Default for DynamicImageMeasurements {
    fn default() -> Self {
        DynamicImageMeasurements {
            kernel_hashes: [[0; 64]; 3],
            kernel_hashes_populated: false,
            app_hashes: [[0; 64]; 3],
            app_hashes_populated: false,
        }
    }
}

#[cfg(not(feature = "no_std"))]
pub static DYN_IMAGE_MEASURE: RwLock<Lazy<DynamicImageMeasurements>> =
    RwLock::new(Lazy::new(DynamicImageMeasurements::default));

const LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER: u32 = 2;
const LIBSPDM_MEASUREMENT_BLOCK_NUMBER: u8 =
    LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER as u8 + 1 + 1 + 1;

const LIBSPDM_MEASUREMENT_RAW_DATA_SIZE: u32 = 72;
#[allow(unused)]
const LIBSPDM_MEASUREMENT_MANIFEST_SIZE: u32 = (5 * 1024) - 1;
const LIBSPDM_MEASUREMENT_INDEX_SVN: u32 = 0x10;

// The index at which the raw bit-stream starts at within the
// measurement manifest buffer returned by libspdm.
pub const LIBSPDM_MANIFEST_RAW_BITSTREAM_OFFSET: usize = 0x07;

/// # Summary
///
/// Decodes, saves and logs a CBOR encoded @measurement_manifest.
///
/// # Parameter
///
/// * `measurement_manifest`: A buffer containing the CBOR encoded measurement
///    manifest
///
/// # Returns
///
/// Ok(()), on success
/// Err(), on failures to decode/save to file
#[cfg(not(feature = "no_std"))]
pub fn process_cbor_measurement_manifest(
    context: &SpdmContext,
    slot_id: u8,
    measurement_manifest: &[u8],
) -> Result<(), ()> {
    print_measurement_manifest(measurement_manifest, false)?;

    let mut records = Vec::new();
    let spdm_toc =
        manifest::generate_direct_manifest(context, slot_id, measurement_manifest, &mut records)
            .map_err(|e| {
                error!("Failed to generate direct manifest: {e:?}");
            })?;

    let mut direct_manifest = Vec::new();
    minicbor::Encoder::new(&mut direct_manifest)
        .encode(&spdm_toc)
        .map_err(|e| {
            error!("Failed to create direct manifest: {e:?}");
        })?;
    let length = spdm_toc.cbor_len(&mut ());

    assert_eq!(length, direct_manifest.len());

    print_measurement_manifest(&direct_manifest, true)?;

    Ok(())
}

#[cfg(not(feature = "no_std"))]
fn print_measurement_manifest(measurement_manifest: &[u8], direct: bool) -> Result<(), ()> {
    let prefix = if direct { "Direct " } else { "" };

    // Print the measurement manifest in raw-bitstream form(as received), as fail-safe
    // incase we failed to decode.
    debug!(
        "---{prefix}Measurement manifest {} start---",
        "raw-bitstream".red()
    );
    debug!("\n{:x?}", measurement_manifest);
    debug!(
        "---{prefix}Measurement manifest {} end---",
        "raw-bitstream".red()
    );

    // Save the manifest in CBOR diagnostic format
    match manifest::decode_cbor_manifest(measurement_manifest, false) {
        Ok(decoded_bytes) => {
            let path = if direct {
                Path::new("manifest/responder_manifest.cbor")
            } else {
                Path::new("manifest/direct_responder_manifest.cbor")
            };
            manifest::save_manifest_to_file(&decoded_bytes, path).unwrap();
            info!(
                "---{prefix}Decoded measurement manifest {} received---",
                "diagnostic".blue()
            );
            info!(
                "\n{}",
                String::from_utf8_lossy(&decoded_bytes).blue().bold()
            );
            info!(
                "---{prefix}Decoded measurement manifest {} end---",
                "diagnostic".blue()
            );
        }
        Err(e) => {
            warn!("Failed to decode manifest into diagnostic format");
            return Err(e);
        }
    }

    // Save the manifest in pretty format
    match manifest::decode_cbor_manifest(measurement_manifest, true) {
        Ok(decoded_bytes) => {
            let path = if direct {
                Path::new("manifest/responder_manifest.pretty")
            } else {
                Path::new("manifest/direct_responder_manifest.pretty")
            };
            manifest::save_manifest_to_file(&decoded_bytes, path).unwrap();

            info!(
                "---{prefix}Decoded measurement manifest {} received---",
                "pretty".green()
            );
            info!(
                "\n{}",
                String::from_utf8_lossy(&decoded_bytes).green().bold()
            );
            info!(
                "---{prefix}Decoded measurement manifest {} end---",
                "pretty".green()
            );
        }
        Err(e) => {
            warn!("Failed to decode manifest into pretty format");
            return Err(e);
        }
    }

    Ok(())
}

/// # Summary
///
/// Calculates the measurement summary hash.
///
/// # Parameter
///
/// * `spdm_version`: The SPDM version.
/// * `base_hash_algo`: The hash algorithm to use on summary
/// * `measurement_specification`: Indicates the measurement specification
///                              It must align with measurement_specification
///                              (SPDM_MEASUREMENT_BLOCK_HEADER_SPECIFICATION_*)
///
/// * `measurement_hash_algo`: Indicates the measurement hash algorithm
///                             It must align with measurement_hash_alg
///                             (SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_*)
///
/// * `measurement_summary_hash_type`: The type of the measurement summary hash.
/// * `measurement_summary_hash`: The buffer to store the measurement summary hash.
/// * `measurement_summary_hash_size`: The size in bytes of the buffer.
///
/// # Returns
///
/// True if measurement summary hash is generated or skipped
/// False if the measurement summary has is not generated/generation failure
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_generate_measurement_summary_hash(
    spdm_context: *mut c_void,
    spdm_version: libspdm_rs::spdm_version_number_t,
    base_hash_algo: u32,
    measurement_specification: u8,
    measurement_hash_algo: u32,
    measurement_summary_hash_type: u8,
    measurement_summary_hash: *mut u8,
    measurement_summary_hash_size: u32,
) -> bool {
    match measurement_summary_hash_type as u32 {
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH => true,
        SPDM_CHALLENGE_REQUEST_TCB_COMPONENT_MEASUREMENT_HASH
        | SPDM_CHALLENGE_REQUEST_ALL_MEASUREMENTS_HASH => {
            if measurement_summary_hash_size
                != unsafe { libspdm_rs::libspdm_get_hash_size(base_hash_algo) }
            {
                return false;
            }

            /* get all measurement data*/
            let mut device_measurement = [0u8; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize];
            let mut device_measurement_ptr: *mut c_void =
                &mut device_measurement as *mut _ as *mut c_void;
            let mut device_measurement_size = LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize;
            let mut device_measurement_count = 0;

            let ret = unsafe {
                libspdm_measurement_collection(
                    spdm_context,
                    core::ptr::null(),
                    spdm_version,
                    measurement_specification,
                    measurement_hash_algo,
                    0xFF, /* Get all measurements*/
                    0,
                    core::ptr::null(),
                    0,
                    0,
                    core::ptr::null(),
                    ptr::null_mut(),
                    &mut device_measurement_count,
                    device_measurement_ptr,
                    &mut device_measurement_size,
                )
            };
            if LibspdmReturnStatus::libspdm_status_is_error(ret) {
                return false;
            }

            /* get required data and hash them*/
            let mut measurement_data = [0u8; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize];
            let mut measurement_data_size = 0;

            let mut device_measurement_offset = 0;

            for _i in 0..device_measurement_count {
                let cached_measurement_block_ptr: *mut libspdm_rs::spdm_measurement_block_dmtf_t =
                    unsafe { core::mem::transmute(device_measurement_ptr) };
                let cached_measurement_block = unsafe { *cached_measurement_block_ptr };

                let measurement_block_size = core::mem::size_of::<
                    spdm_measurement_block_common_header_t,
                >() + cached_measurement_block
                    .measurement_block_common_header
                    .measurement_size as usize;
                /* filter unneeded data*/
                if (measurement_summary_hash_type
                    == SPDM_CHALLENGE_REQUEST_ALL_MEASUREMENTS_HASH as u8)
                    || (cached_measurement_block
                        .measurement_block_dmtf_header
                        .dmtf_spec_measurement_value_type
                        & SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MASK as u8)
                        == (SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_IMMUTABLE_ROM as u8)
                {
                    if u32::from(spdm_version)
                        < (libspdm_rs::SPDM_MESSAGE_VERSION_12
                            << libspdm_rs::SPDM_VERSION_NUMBER_SHIFT_BIT)
                    {
                        let length = cached_measurement_block
                            .measurement_block_common_header
                            .measurement_size as usize;
                        let measurement_block_dmtf_header_size =
                            core::mem::size_of::<spdm_measurement_block_common_header_t>();
                        let base_offset =
                            device_measurement_offset + measurement_block_dmtf_header_size;

                        measurement_data[measurement_data_size..(measurement_data_size + length)]
                            .copy_from_slice(
                                &device_measurement[base_offset..(base_offset + length)],
                            );

                        measurement_data_size += cached_measurement_block
                            .measurement_block_common_header
                            .measurement_size
                            as usize;
                    } else {
                        measurement_data[measurement_data_size
                            ..(measurement_data_size + measurement_block_size)]
                            .copy_from_slice(
                                &device_measurement[device_measurement_offset
                                    ..(device_measurement_offset + measurement_block_size)],
                            );

                        measurement_data_size += measurement_block_size;
                    }
                }
                device_measurement_ptr =
                    device_measurement_ptr.wrapping_add(measurement_block_size);
                device_measurement_offset += measurement_block_size;
            }

            let measurement_data_ptr: *mut c_void = &mut measurement_data as *mut _ as *mut c_void;

            let result = unsafe {
                libspdm_rs::libspdm_hash_all(
                    base_hash_algo,
                    measurement_data_ptr,
                    measurement_data_size,
                    measurement_summary_hash,
                )
            };
            if !result {
                return false;
            }

            true
        }
        _ => false,
    }
}
#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        libspdm_rs::spdm_version_number_t,
        u32,
        u8,
        u32,
        u8,
        *mut u8,
        u32,
    ) -> bool,
    libspdm_generate_measurement_summary_hash
);

/// # Summary
///
/// Fill the image hash measurement block. This will use either the dynamic
/// or the static function, depending on what has previously been setup.
///
/// # Parameter
///
/// * `use_bit_stream`: Use raw bit-stream, no hash algorithm specified
/// * `measurement_hash_algo`: Indicates the measurement hash algorithm
/// * `measurements_index`: Index of the measurement
/// * `measurement_block`: The measurement block structure to operate on
///
/// # Returns
///
/// The measurement block size
fn libspdm_fill_measurement_image_hash_block(
    use_bit_stream: bool,
    measurement_hash_algo: u32,
    measurements_index: u8,
    measurement_block: *mut libspdm_rs::spdm_measurement_block_dmtf_t,
) -> usize {
    #[cfg(not(feature = "no_std"))]
    {
        let dyn_image_measure = &DYN_IMAGE_MEASURE.read().unwrap();

        // Check if the values for dyn_image_measure have been initalised.
        // If they have let's use them, otherwise they won't be created
        if Lazy::get(dyn_image_measure).is_some() {
            fill_dynamic_measurement_image_hash_block(
                use_bit_stream,
                measurement_hash_algo,
                measurements_index,
                measurement_block,
            )
        } else {
            fill_static_measurement_image_hash_block(
                use_bit_stream,
                measurement_hash_algo,
                measurements_index,
                measurement_block,
            )
        }
    }

    #[cfg(feature = "no_std")]
    fill_static_measurement_image_hash_block(
        use_bit_stream,
        measurement_hash_algo,
        measurements_index,
        measurement_block,
    )
}

/// # Summary
///
/// Fill the image hash measurement block.
///
/// # Parameter
///
/// * `use_bit_stream`: Use raw bit-stream, no hash algorithm specified
/// * `measurement_hash_algo`: Indicates the measurement hash algorithm
/// * `measurements_index`: Index of the measurement
/// * `measurement_block`: The measurement block structure to operate on
///
/// # Returns
///
/// The measurement block size
fn fill_static_measurement_image_hash_block(
    use_bit_stream: bool,
    measurement_hash_algo: u32,
    measurements_index: u8,
    measurement_block: *mut libspdm_rs::spdm_measurement_block_dmtf_t,
) -> usize {
    let data = [measurements_index; LIBSPDM_MEASUREMENT_RAW_DATA_SIZE as usize];
    let hash_size =
        unsafe { libspdm_rs::libspdm_get_measurement_hash_size(measurement_hash_algo) as usize };

    unsafe {
        (*measurement_block).measurement_block_common_header.index = measurements_index;
        (*measurement_block)
            .measurement_block_common_header
            .measurement_specification = libspdm_rs::SPDM_MEASUREMENT_SPECIFICATION_DMTF as u8;
    }

    if !use_bit_stream {
        unsafe {
            (*measurement_block)
                .measurement_block_dmtf_header
                .dmtf_spec_measurement_value_type = measurements_index - 1;
            (*measurement_block)
                .measurement_block_dmtf_header
                .dmtf_spec_measurement_value_size = hash_size as u16;

            (*measurement_block)
                .measurement_block_common_header
                .measurement_size =
                (core::mem::size_of::<spdm_measurement_block_dmtf_header_t>() + hash_size) as u16;

            if !libspdm_measurement_hash_all(
                measurement_hash_algo,
                data.as_ptr() as *mut c_void,
                data.len(),
                measurement_block.add(1) as *mut u8,
            ) {
                return 0;
            }
        }

        core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>() + hash_size
    } else {
        unsafe {
            (*measurement_block)
                .measurement_block_dmtf_header
                .dmtf_spec_measurement_value_type = (measurements_index - 1)
                | SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM as u8;
            (*measurement_block)
                .measurement_block_dmtf_header
                .dmtf_spec_measurement_value_size = data.len() as u16;

            (*measurement_block)
                .measurement_block_common_header
                .measurement_size = core::mem::size_of::<spdm_measurement_block_dmtf_header_t>()
                as u16
                + data.len() as u16;

            (measurement_block.add(1) as *mut u8).copy_from(data.as_ptr(), data.len());
        }

        core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>() + data.len()
    }
}

/// # Summary
///
/// Use the already calculated `DYN_IMAGE_MEASURE` to fill the image
/// hash measurement block.
///
/// # Parameter
///
/// * `use_bit_stream`: Use raw bit-stream, no hash algorithm specified
/// * `measurement_hash_algo`: Indicates the measurement hash algorithm
/// * `measurements_index`: Index of the measurement
/// * `measurement_block`: The measurement block structure to operate on
///
/// # Returns
///
/// The measurement block size
#[cfg(not(feature = "no_std"))]
fn fill_dynamic_measurement_image_hash_block(
    _use_bit_stream: bool,
    measurement_hash_algo: u32,
    measurements_index: u8,
    measurement_block: *mut libspdm_rs::spdm_measurement_block_dmtf_t,
) -> usize {
    let hash_size =
        unsafe { libspdm_rs::libspdm_get_measurement_hash_size(measurement_hash_algo) as usize };

    unsafe {
        (*measurement_block).measurement_block_common_header.index = measurements_index;

        (*measurement_block)
            .measurement_block_common_header
            .measurement_specification = libspdm_rs::SPDM_MEASUREMENT_SPECIFICATION_DMTF as u8;

        (*measurement_block)
            .measurement_block_dmtf_header
            .dmtf_spec_measurement_value_type = measurements_index - 1;

        (*measurement_block)
            .measurement_block_dmtf_header
            .dmtf_spec_measurement_value_size = hash_size as u16;

        (*measurement_block)
            .measurement_block_common_header
            .measurement_size =
            (core::mem::size_of::<spdm_measurement_block_dmtf_header_t>() + hash_size) as u16;
    }

    match measurements_index {
        1 => {
            let hash_offset: usize = (measurement_hash_algo.trailing_zeros()
                - SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_RAW_BIT_STREAM_ONLY)
                as usize;
            let dyn_image_measure = &DYN_IMAGE_MEASURE.read().unwrap();

            if !Lazy::force(dyn_image_measure).kernel_hashes_populated {
                error!("Responder hashes not generated");
                return 0;
            }

            let hash_bytes = match Lazy::force(dyn_image_measure)
                .kernel_hashes
                .get(hash_offset)
            {
                Some(val) => val,
                None => {
                    error!("Unsupported responder hash");
                    return 0;
                }
            };

            unsafe {
                (measurement_block.add(1) as *mut u8).copy_from(hash_bytes.as_ptr(), hash_size)
            };

            core::mem::size_of::<spdm_measurement_block_dmtf_t>() + hash_size
        }
        2 => {
            let hash_offset = (measurement_hash_algo.trailing_zeros()
                - SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_RAW_BIT_STREAM_ONLY)
                as usize;
            let dyn_image_measure = &DYN_IMAGE_MEASURE.read().unwrap();

            if !Lazy::force(dyn_image_measure).app_hashes_populated {
                error!("Responder hashes not generated");
                return 0;
            }

            let hash_bytes = match Lazy::force(dyn_image_measure).app_hashes.get(hash_offset) {
                Some(val) => val,
                None => {
                    error!("Unsupported responder hash");
                    return 0;
                }
            };

            unsafe {
                (measurement_block.add(1) as *mut u8).copy_from(hash_bytes.as_ptr(), hash_size)
            };

            core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>() + hash_size
        }
        _ => unreachable!(),
    }
}

/// # Summary
///
/// Fill SVN measurement block.
///
/// # Parameter
///
/// * `measurement_block`: The measurement block structure to operate on
///
/// # Returns
///
/// The measurement block size
fn libspdm_fill_measurement_svn_block(
    measurement_block: *mut libspdm_rs::spdm_measurement_block_dmtf_t,
) -> usize {
    let svn: libspdm_rs::spdm_measurements_secure_version_number_t = 0x7;

    unsafe {
        (*measurement_block).measurement_block_common_header.index =
            LIBSPDM_MEASUREMENT_INDEX_SVN as u8;
        (*measurement_block)
            .measurement_block_common_header
            .measurement_specification = libspdm_rs::SPDM_MEASUREMENT_SPECIFICATION_DMTF as u8;

        (*measurement_block)
            .measurement_block_dmtf_header
            .dmtf_spec_measurement_value_type =
            SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_SECURE_VERSION_NUMBER as u8
                | SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM as u8;
        (*measurement_block)
            .measurement_block_dmtf_header
            .dmtf_spec_measurement_value_size =
            core::mem::size_of::<libspdm_rs::spdm_measurements_secure_version_number_t>() as u16;

        (*measurement_block)
            .measurement_block_common_header
            .measurement_size = core::mem::size_of::<spdm_measurement_block_dmtf_header_t>() as u16
            + core::mem::size_of::<libspdm_rs::spdm_measurements_secure_version_number_t>() as u16;

        (measurement_block.add(1) as *mut u8).copy_from(
            &svn as *const _ as *const u8,
            core::mem::size_of::<libspdm_rs::spdm_measurements_secure_version_number_t>(),
        )
    };

    core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>()
        + core::mem::size_of::<libspdm_rs::spdm_measurements_secure_version_number_t>()
}

/// # Summary
///
/// Fill manifest measurement block
///
/// # Parameter
///
/// * `measurement_block`: The measurement block structure to operate on
///
/// # Returns
///
/// The measurement block size
fn libspdm_fill_measurement_manifest_block(
    measurement_block: *mut libspdm_rs::spdm_measurement_block_dmtf_t,
    use_bit_stream: bool,
    measurement_hash_algo: u32,
) -> usize {
    let data;
    let hash_size =
        unsafe { libspdm_rs::libspdm_get_measurement_hash_size(measurement_hash_algo) as usize };
    // Fetch an already generated manifest.
    let size;
    #[cfg(feature = "no_std")]
    {
        data = include_bytes!("../../../manifest/manifest.out.cbor");
        size = data.len();
    }
    #[cfg(not(feature = "no_std"))]
    let mut buffer = [0; LIBSPDM_MEASUREMENT_MANIFEST_SIZE as usize];
    #[cfg(not(feature = "no_std"))]
    {
        let manifest_path = Path::new("manifest/manifest.out.cbor");
        size = manifest::fetch_local_manifest(&mut buffer, manifest_path)
            .expect("failed to read manifest");
        data = buffer;
    }

    unsafe {
        (*measurement_block).measurement_block_common_header.index =
            SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_MEASUREMENT_MANIFEST as u8;
        (*measurement_block)
            .measurement_block_common_header
            .measurement_specification = libspdm_rs::SPDM_MEASUREMENT_SPECIFICATION_DMTF as u8;
    }

    if use_bit_stream {
        unsafe {
            (*measurement_block)
                .measurement_block_dmtf_header
                .dmtf_spec_measurement_value_type =
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MEASUREMENT_MANIFEST as u8
                    | SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM as u8;
            (*measurement_block)
                .measurement_block_dmtf_header
                .dmtf_spec_measurement_value_size = size as u16;

            (*measurement_block)
                .measurement_block_common_header
                .measurement_size =
                (core::mem::size_of::<spdm_measurement_block_dmtf_header_t>() + size) as u16;

            (measurement_block.add(1) as *mut u8).copy_from(data.as_ptr(), size);
        }

        core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>() + size
    } else {
        unsafe {
            (*measurement_block)
                .measurement_block_dmtf_header
                .dmtf_spec_measurement_value_type =
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MEASUREMENT_MANIFEST as u8;
            (*measurement_block)
                .measurement_block_dmtf_header
                .dmtf_spec_measurement_value_size = hash_size as u16;

            (*measurement_block)
                .measurement_block_common_header
                .measurement_size =
                (core::mem::size_of::<spdm_measurement_block_dmtf_header_t>() + hash_size) as u16;

            if !libspdm_measurement_hash_all(
                measurement_hash_algo,
                data.as_ptr() as *mut c_void,
                data.len(),
                measurement_block.add(1) as *mut u8,
            ) {
                return 0;
            }
        }

        core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>() + hash_size
    }
}

/// # Summary
///
/// Fill device mode measurement block.
///
/// # Parameter
///
/// * `measurement_block`: The measurement block structure to operate on
///
/// # Returns
///
/// The measurement block size
fn libspdm_fill_measurement_device_mode_block(
    measurement_block: *mut libspdm_rs::spdm_measurement_block_dmtf_t,
) -> usize {
    let device_mode = libspdm_rs::spdm_measurements_device_mode_t {
        operational_mode_capabilities: SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_MANUFACTURING_MODE
            | SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_VALIDATION_MODE
            | SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_NORMAL_MODE
            | SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_RECOVERY_MODE
            | SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_RMA_MODE
            | SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_DECOMMISSIONED_MODE,
        operational_mode_state: SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_NORMAL_MODE,
        device_mode_capabilities: SPDM_MEASUREMENT_DEVICE_MODE_NON_INVASIVE_DEBUG_MODE_IS_ACTIVE
            | SPDM_MEASUREMENT_DEVICE_MODE_INVASIVE_DEBUG_MODE_IS_ACTIVE
            | SPDM_MEASUREMENT_DEVICE_MODE_NON_INVASIVE_DEBUG_MODE_HAS_BEEN_ACTIVE
            | SPDM_MEASUREMENT_DEVICE_MODE_INVASIVE_DEBUG_MODE_HAS_BEEN_ACTIVE
            | SPDM_MEASUREMENT_DEVICE_MODE_INVASIVE_DEBUG_MODE_HAS_BEEN_ACTIVE_AFTER_MFG,
        device_mode_state: SPDM_MEASUREMENT_DEVICE_MODE_NON_INVASIVE_DEBUG_MODE_IS_ACTIVE
            | SPDM_MEASUREMENT_DEVICE_MODE_INVASIVE_DEBUG_MODE_HAS_BEEN_ACTIVE_AFTER_MFG,
    };

    unsafe {
        (*measurement_block).measurement_block_common_header.index =
            SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_DEVICE_MODE as u8;
        (*measurement_block)
            .measurement_block_common_header
            .measurement_specification = libspdm_rs::SPDM_MEASUREMENT_SPECIFICATION_DMTF as u8;

        (*measurement_block)
            .measurement_block_dmtf_header
            .dmtf_spec_measurement_value_type = (SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_DEVICE_MODE
            | SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM)
            as u8;
        (*measurement_block)
            .measurement_block_dmtf_header
            .dmtf_spec_measurement_value_size =
            core::mem::size_of::<libspdm_rs::spdm_measurements_device_mode_t>() as u16;

        (*measurement_block)
            .measurement_block_common_header
            .measurement_size = (core::mem::size_of::<spdm_measurement_block_dmtf_header_t>()
            + core::mem::size_of::<libspdm_rs::spdm_measurements_device_mode_t>())
            as u16;

        (measurement_block.add(1) as *mut u8).copy_from(
            &device_mode as *const _ as *const u8,
            core::mem::size_of::<libspdm_rs::spdm_measurements_device_mode_t>(),
        );
    }

    core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>()
        + core::mem::size_of::<libspdm_rs::spdm_measurements_device_mode_t>()
}

/// # Summary
///
/// Used to collect/retrieve the measurements for a device.
/// The "measurement_index" parameter indicates the measurement requested.
///
/// # Parameter
///
/// * `spdm_version`: The SPDM version.
/// * `measurement_specification`: Indicates the measurement specification.
///    Must be a SPDM_MEASUREMENT_BLOCK_HEADER_SPECIFICATION_* value in spdm.h.
///
/// * `measurement_hash_algo`: Indicates the measurement hash algorithm.
///    Must be SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_* value in spdm.h.
///
/// * `measurements_index`: The index of the measurement to collect.
/// * `request_attribute`: Request attributes.
/// * `content_changed`: Indicates if measurement response content has changed.
/// * `measurements_count`: When `measurement_index` is zero, returns the total
///                         count of measurements available for the device.
///
///     When "measurement_index" is non-zero, returns the number of measurements
///     returned in "measurements" and "measurements_size".
///     If "measurements_index" is an invalid index not supported by the device,
///     "measurements_count" returns 0.
///
/// * `measurements`: A pointer to a destination buffer to store the
///     concatenation of all device measurement blocks. This buffer will only be
///     modified if "measurement_index" is non-zero.
///
/// * `measurements_size`: On input, indicates the size in bytes of the
///                        destination buffer.
///    On output, indicates the total size in bytes of all device measurement
///     blocks in the buffer. This field should only be modified if
///     "measurement_index" is non-zero.
///
/// # Returns
///
/// Returns a libspdm returns status code as follows:
///
/// RETURN_SUCCESS:  Successfully returned measurement_count, measurements,
///                   measurements_size.
///
/// RETURN_BUFFER_TOO_SMALL: Measurements buffer too small for measurements.
/// RETURN_INVALID_PARAMETER: Invalid parameter passed to function.
/// RETURN_NOT_FOUND: Unsupported measurement index.
/// RETURN_***: Any other RETURN_ error indicating the type of failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn libspdm_measurement_collection(
    _spdm_context: *mut c_void,
    _session_id: *const u32,
    spdm_version: libspdm_rs::spdm_version_number_t,
    measurement_specification: u8,
    measurement_hash_algo: u32,
    measurements_index: u8,
    request_attribute: u8,
    _requester_nonce: *const u8,
    _slot_id_param: u8,
    _request_context_size: usize,
    _request_context: *const c_void,
    content_changed: *mut u8,
    measurements_count: *mut u8,
    measurements: *mut c_void,
    measurements_size_ptr: *mut usize,
) -> u32 {
    if u32::from(measurement_specification) != libspdm_rs::SPDM_MEASUREMENT_SPECIFICATION_DMTF
        || measurement_hash_algo == 0
    {
        return libspdm_status_construct!(LIBSPDM_SEVERITY_ERROR, LIBSPDM_SOURCE_CORE, 0x0002);
    }

    let hash_size = unsafe { libspdm_rs::libspdm_get_measurement_hash_size(measurement_hash_algo) };
    let mut measurement_ptr = measurements as *mut u8;

    let use_bit_stream = measurement_hash_algo
        == libspdm_rs::SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_RAW_BIT_STREAM_ONLY
        || (u32::from(request_attribute)
            & libspdm_rs::SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_RAW_BIT_STREAM_REQUESTED)
            != 0;
    let measurements_size = unsafe { *measurements_size_ptr } as u32;

    match u32::from(measurements_index) {
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS => {
            unsafe { *measurements_count = LIBSPDM_MEASUREMENT_BLOCK_NUMBER };
        }
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS => {
            /* The first HASH_NUMBER blocks may be hash values or raw bitstream*/
            for i in 1..(LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER as u8 + 1) {
                let measurement_block =
                    measurement_ptr as *mut libspdm_rs::spdm_measurement_block_dmtf_t;
                let measurement_block_size = libspdm_fill_measurement_image_hash_block(
                    use_bit_stream,
                    measurement_hash_algo,
                    i,
                    measurement_block,
                );
                if measurement_block_size == 0 {
                    return libspdm_status_construct!(
                        LIBSPDM_SEVERITY_ERROR,
                        LIBSPDM_SOURCE_MEAS_COLLECT,
                        0x0001
                    );
                }
                measurement_ptr = unsafe { measurement_ptr.add(measurement_block_size) };
            }
            /* Next one - SVN is always raw bitstream data.*/
            let measurement_block =
                measurement_ptr as *mut libspdm_rs::spdm_measurement_block_dmtf_t;
            let measurement_block_size = libspdm_fill_measurement_svn_block(measurement_block);
            measurement_ptr = unsafe { measurement_ptr.add(measurement_block_size) };

            /* Next one - manifest is always raw bitstream data.*/
            let measurement_block =
                measurement_ptr as *mut libspdm_rs::spdm_measurement_block_dmtf_t;
            let measurement_block_size = libspdm_fill_measurement_manifest_block(
                measurement_block,
                use_bit_stream,
                measurement_hash_algo,
            ) as u32;
            measurement_ptr = unsafe { measurement_ptr.add(measurement_block_size as usize) };

            /* Next one - device_mode is always raw bitstream data.*/
            let measurement_block =
                measurement_ptr as *mut libspdm_rs::spdm_measurement_block_dmtf_t;
            libspdm_fill_measurement_device_mode_block(measurement_block);

            /* Calculate total_size_needed based on hash algo selected.
             * If we have an hash algo, then the first HASH_NUMBER elements will be
             * hash values, otherwise HASH_NUMBER raw bitstream values.*/
            let mut total_size_needed = if !use_bit_stream {
                LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER
                    * (core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>() as u32
                        + hash_size)
            } else {
                #[cfg(not(feature = "no_std"))]
                {
                    let dyn_image_measure = &DYN_IMAGE_MEASURE.read().unwrap();

                    if Lazy::get(dyn_image_measure).is_some() {
                        LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER
                            * (core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>()
                                as u32
                                + hash_size)
                    } else {
                        LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER
                            * (core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>()
                                as u32
                                + LIBSPDM_MEASUREMENT_RAW_DATA_SIZE)
                    }
                }
                #[cfg(feature = "no_std")]
                {
                    LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER
                        * (core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>() as u32
                            + LIBSPDM_MEASUREMENT_RAW_DATA_SIZE)
                }
            };
            /* Next one - SVN is always raw bitstream data.*/
            total_size_needed += core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>()
                as u32
                + core::mem::size_of::<libspdm_rs::spdm_measurements_secure_version_number_t>()
                    as u32;
            /* Next one - manifest is always raw bitstream data.*/
            total_size_needed += measurement_block_size;
            /* Next one - device_mode is always raw bitstream data.*/
            total_size_needed += core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>()
                as u32
                + core::mem::size_of::<libspdm_rs::spdm_measurements_device_mode_t>() as u32;

            if total_size_needed > measurements_size {
                return libspdm_status_construct!(
                    LIBSPDM_SEVERITY_ERROR,
                    LIBSPDM_SOURCE_CORE,
                    0x000d
                );
            }

            unsafe {
                *measurements_size_ptr = total_size_needed as usize;
                *measurements_count = LIBSPDM_MEASUREMENT_BLOCK_NUMBER;
            }
        }
        _ => {
            let measurement_block =
                measurement_ptr as *mut libspdm_rs::spdm_measurement_block_dmtf_t;
            let total_size_needed = match u32::from(measurements_index) {
                1..=LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER => {
                    libspdm_fill_measurement_image_hash_block(
                        use_bit_stream,
                        measurement_hash_algo,
                        measurements_index,
                        measurement_block,
                    )
                }
                LIBSPDM_MEASUREMENT_INDEX_SVN => {
                    libspdm_fill_measurement_svn_block(measurement_block)
                }
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_MEASUREMENT_MANIFEST => {
                    libspdm_fill_measurement_manifest_block(
                        measurement_block,
                        use_bit_stream,
                        measurement_hash_algo,
                    )
                }
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_DEVICE_MODE => {
                    libspdm_fill_measurement_device_mode_block(measurement_block)
                }
                _ => {
                    unsafe { *measurements_count = 0 };
                    return libspdm_status_construct!(
                        LIBSPDM_SEVERITY_ERROR,
                        LIBSPDM_SOURCE_MEAS_COLLECT,
                        0x0000
                    );
                }
            } as u32;

            if total_size_needed == 0 {
                return libspdm_status_construct!(
                    LIBSPDM_SEVERITY_ERROR,
                    LIBSPDM_SOURCE_MEAS_COLLECT,
                    0x0001
                );
            }

            if total_size_needed > measurements_size {
                return libspdm_status_construct!(
                    LIBSPDM_SEVERITY_ERROR,
                    LIBSPDM_SOURCE_CORE,
                    0x000d
                );
            }

            unsafe {
                *measurements_size_ptr = total_size_needed as usize;
                *measurements_count = 1;
            }
        }
    }

    if !content_changed.is_null()
        && ((u32::from(spdm_version) >> libspdm_rs::SPDM_VERSION_NUMBER_SHIFT_BIT)
            >= libspdm_rs::SPDM_MESSAGE_VERSION_12)
    {
        /* return content change*/
        if (u32::from(request_attribute)
            & libspdm_rs::SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE)
            != 0
        {
            // SAFETY: `content_changed` is a non-null array of bytes
            unsafe {
                *content_changed =
                    libspdm_rs::SPDM_MEASUREMENTS_RESPONSE_CONTENT_NO_CHANGE_DETECTED as u8
            };
        } else {
            // SAFETY: `content_changed` is a non-null array of bytes
            unsafe {
                *content_changed =
                    libspdm_rs::SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_NO_DETECTION as u8
            };
        }
    }

    libspdm_status_construct!(LIBSPDM_SEVERITY_SUCCESS, LIBSPDM_SOURCE_SUCCESS, 0x0000)
}

#[cfg(test)]
libspdm_match_fn_prototypes!(
    unsafe extern "C" fn(
        *mut c_void,
        *const u32,
        libspdm_rs::spdm_version_number_t,
        u8,
        u32,
        u8,
        u8,
        *const u8,
        u8,
        usize,
        *const c_void,
        *mut u8,
        *mut u8,
        *mut c_void,
        *mut usize,
    ) -> u32,
    libspdm_measurement_collection
);

#[cfg(all(test, not(feature = "no_std")))]
mod measurement_manifest_tests {
    use super::*;
    use minicbor::data::Tag;
    use std::sync::Mutex;

    /// `process_cbor_measurement_manifest()` writes to a fixed set of paths,
    /// so serialise tests that touch those files.
    static MANIFEST_FILE_LOCK: Mutex<()> = Mutex::new(());

    /// Lock the manifest output files, ignoring poisoning so that one
    /// panicked test does not fail the remaining tests as well.
    ///
    /// The manifest paths used by the code under test are relative to the
    /// workspace root, but `cargo test` runs with the package directory as
    /// the working directory, so move to the workspace root first.
    fn lock_manifest_files() -> std::sync::MutexGuard<'static, ()> {
        let guard = MANIFEST_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/..")).unwrap();
        guard
    }

    const OUTPUT_FILES: [&str; 4] = [
        "manifest/direct_responder_manifest.cbor",
        "manifest/direct_responder_manifest.pretty",
        "manifest/responder_manifest.cbor",
        "manifest/responder_manifest.pretty",
    ];

    /// Build a minimal, valid CBOR encoded spdm-toc manifest. It contains no
    /// `spdm-indirect` measurements, so processing it never touches the
    /// libspdm context.
    fn build_test_manifest() -> Vec<u8> {
        let mut buffer = Vec::new();
        let mut enc = minicbor::Encoder::new(&mut buffer);

        let oid: [u8; 9] = [0x06, 0x07, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xA8, 0x07];
        let auth: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];

        enc.tag(Tag::new(570)).unwrap(); // spdm-toc
        enc.map(2).unwrap(); // tagged-evidence
        enc.u8(0).unwrap(); // tagged-evidence key
        enc.array(1).unwrap();
        enc.tag(Tag::new(571)).unwrap(); // ce.ev-triples
        enc.map(1).unwrap();
        enc.u8(0).unwrap(); // ce.ev-triples key
        enc.map(1).unwrap();
        enc.u8(0).unwrap(); // ce.evidence-triples key
        enc.array(1).unwrap(); // one ce.evidence-triple
        enc.array(2).unwrap(); // (environment-map, [measurement-map])
        // environment-map
        enc.map(1).unwrap();
        enc.u8(0).unwrap(); // class
        enc.map(2).unwrap();
        enc.u8(0).unwrap(); // class-id
        enc.tag(Tag::new(111)).unwrap(); // tagged-oid-type
        enc.bytes(&oid).unwrap();
        enc.u8(1).unwrap(); // vendor
        enc.str("spdm-utils-test").unwrap();
        // measurement entries
        enc.array(1).unwrap(); // [measurement-map]
        enc.map(2).unwrap();
        enc.u8(1).unwrap(); // mval
        enc.map(2).unwrap();
        enc.u8(0).unwrap(); // version
        enc.str("1.0.0").unwrap();
        enc.u8(11).unwrap(); // name
        enc.str("test-firmware").unwrap();
        enc.u8(2).unwrap(); // authorised-by
        enc.array(1).unwrap();
        enc.tag(Tag::new(560)).unwrap(); // tagged-bytes
        enc.bytes(&auth).unwrap();
        // rim-locators (none)
        enc.u8(1).unwrap();
        enc.array(0).unwrap();

        buffer
    }

    fn cleanup_output_files() {
        for path in OUTPUT_FILES {
            let _ = fs::remove_file(path);
        }
    }

    #[test]
    fn test_process_cbor_measurement_manifest_valid() {
        let _lock = lock_manifest_files();
        cleanup_output_files();

        let manifest = build_test_manifest();

        // The manifest has no `spdm-indirect` entries, so the libspdm
        // context is never dereferenced and a null pointer can be used.
        assert_eq!(
            process_cbor_measurement_manifest(&SpdmContext::new(), 0, &manifest),
            Ok(())
        );

        // The decoded (diagnostic and pretty) manifests should have been
        // written out for both the raw and direct manifests.
        for path in OUTPUT_FILES {
            let contents = fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("expected {path} to be created: {e}"));
            assert!(!contents.is_empty(), "expected {path} to be non-empty");
        }

        // The re-encoded "direct" manifest should carry the same values as
        // the manifest we supplied.
        let direct =
            fs::read_to_string("manifest/responder_manifest.cbor").expect("direct manifest saved");
        assert!(direct.contains("test-firmware"));
        assert!(direct.contains("1.0.0"));

        cleanup_output_files();
    }

    #[test]
    fn test_process_cbor_measurement_manifest_invalid() {
        let _lock = lock_manifest_files();
        cleanup_output_files();

        // Garbage input should fail CBOR decoding.
        let garbage = [0xFF; 32];
        assert_eq!(
            process_cbor_measurement_manifest(&SpdmContext::new(), 0, &garbage),
            Err(())
        );

        cleanup_output_files();
    }

    #[test]
    fn test_process_cbor_measurement_manifest_existing_manifest() {
        let _lock = lock_manifest_files();
        cleanup_output_files();

        // This is copied from process_cbor_measurement_manifest(), but
        // avoids calls to generate_direct_manifest() so we don't need SPDM state
        let manifest = fs::read("manifest/manifest.out.cbor").expect("read repo manifest");

        let spdm_toc: manifest::SpdmToc = minicbor::decode(&manifest).expect("valid spdm-toc");

        let mut reencoded = Vec::new();
        minicbor::Encoder::new(&mut reencoded)
            .encode(&spdm_toc)
            .expect("re-encode spdm-toc");
        let length = spdm_toc.cbor_len(&mut ());
        assert_eq!(length, reencoded.len());
        assert_eq!(reencoded, manifest, "spdm-toc should round-trip");

        print_measurement_manifest(&manifest, false).expect("print repo manifest");

        for path in [
            "manifest/direct_responder_manifest.cbor",
            "manifest/direct_responder_manifest.pretty",
        ] {
            let contents = fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("expected {path} to be created: {e}"));
            assert!(contents.contains("Western Digital Test"));
            assert!(contents.contains("ROM"));
            assert!(contents.contains("Firmware"));
        }

        cleanup_output_files();
    }
}
