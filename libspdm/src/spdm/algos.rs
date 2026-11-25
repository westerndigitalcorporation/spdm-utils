// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! SPDM algorithm and version display types and helpers.

use super::*;
use crate::libspdm_rs::*;

pub struct SpdmVersionNumber(pub u16);
pub struct SpdmAlgoBaseAsym(pub u32);
pub struct SpdmAlgoBaseHash(pub u32);
pub struct SpdmAlgoDheNamedGroup(pub u32);
pub struct SpdmAlgoAeadCipherSuite(pub u32);
pub struct SpdmAlgoKeyScheduleHmacHash(pub u32);

impl fmt::Display for SpdmVersionNumber {
    /// Print the SPDM version in a human readable format
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(
            f,
            "SpdmVersion: {}.{}.{}.{}",
            (self.0 & 0xF000) >> 12,
            (self.0 & 0x0F00) >> 8,
            (self.0 & 0x00F0) >> 4,
            self.0 & 0x00F
        )
    }
}

impl fmt::Display for SpdmAlgoBaseAsym {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "Negotiated Asym Algos =>")?;
        if self.0 == 0 {
            return writeln!(f, "None");
        }
        if self.0 & SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_3072 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_3072")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256 != 0 {
            writeln!(
                f,
                "SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256"
            )?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_4096 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_4096")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_4096 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_4096")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384 != 0 {
            writeln!(
                f,
                "SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384"
            )?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521 != 0 {
            writeln!(
                f,
                "SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521"
            )?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_SM2_ECC_SM2_P256 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_SM2_ECC_SM2_P256")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED25519 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED25519")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED448 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED448")?
        }
        Ok(())
    }
}

impl fmt::Display for SpdmAlgoBaseHash {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "Negotiated Hash Algos =>")?;
        if self.0 == 0 {
            return writeln!(f, "None");
        }
        if self.0 & SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_512 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_512")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_256 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_256")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_384 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_384")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_512 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_512")?
        }
        if self.0 & SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SM3_256 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SM3_256")?
        }
        Ok(())
    }
}

impl fmt::Display for SpdmAlgoDheNamedGroup {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "Negotiated DHE Named group =>")?;
        if self.0 == 0 {
            return writeln!(f, "None");
        }
        if self.0 & SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_2048 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_2048")?
        }
        if self.0 & SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_3072 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_3072")?
        }
        if self.0 & SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_4096 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_4096")?
        }
        if self.0 & SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1")?
        }
        if self.0 & SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1")?
        }
        if self.0 & SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_521_R1 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_521_R1")?
        }
        if self.0 & SPDM_ALGORITHMS_DHE_NAMED_GROUP_SM2_P256 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_DHE_NAMED_GROUP_SM2_P256")?
        }
        Ok(())
    }
}

impl fmt::Display for SpdmAlgoAeadCipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "Negotiated AEAD Cipher Suite =>")?;
        if self.0 == 0 {
            return writeln!(f, "None");
        }
        if self.0 & SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_128_GCM != 0 {
            writeln!(f, "SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_128_GCM")?
        }
        if self.0 & SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM != 0 {
            writeln!(f, "SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM")?
        }
        if self.0 & SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_CHACHA20_POLY1305 != 0 {
            writeln!(f, "SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_CHACHA20_POLY1305")?
        }
        if self.0 & SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AEAD_SM4_GCM != 0 {
            writeln!(f, "SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AEAD_SM4_GCM")?
        }
        Ok(())
    }
}

impl fmt::Display for SpdmAlgoKeyScheduleHmacHash {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "Negotiated Key Schedule HMAC Hash =>")?;
        if self.0 == 0 {
            return writeln!(f, "None");
        }
        if self.0 & SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM != 0 {
            writeln!(f, "SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM")?
        }
        Ok(())
    }
}

impl SpdmContext {
    /// # Summary
    ///
    /// Gets the base asym algorithm
    ///
    /// # Parameter
    ///
    /// * `cntx_ptr`: The SPDM context
    /// * `slot_id`: Session slot id
    ///
    /// # Returns
    ///
    /// Returns Ok(SpdmAlgoBaseHash) on success or a libspdm error code on error
    pub fn get_base_asym_algo(&self, slot_id: u8) -> Result<SpdmAlgoBaseAsym, u32> {
        let cntx_ptr = self.as_ptr();

        let parameter = libspdm_rs::libspdm_data_parameter_t::new_connection(slot_id);
        let mut spdm_algo_asym_hash = SpdmAlgoBaseAsym(0);
        let hash_dptr = &mut spdm_algo_asym_hash.0 as *mut _ as *mut c_void;
        let mut data_size: usize = core::mem::size_of::<u32>();

        let ret = unsafe {
            libspdm_rs::libspdm_get_data(
                cntx_ptr,
                libspdm_rs::libspdm_data_type_t_LIBSPDM_DATA_BASE_HASH_ALGO,
                &parameter as *const libspdm_rs::libspdm_data_parameter_t,
                hash_dptr,
                &mut data_size,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }

        Ok(spdm_algo_asym_hash)
    }
}

impl SpdmContext {
    /// # Summary
    ///
    /// Gets the base hash algorithm
    ///
    /// # Parameter
    ///
    /// * `cntx_ptr`: The SPDM context
    /// * `slot_id`: Session slot id
    ///
    /// # Returns
    ///
    /// Returns Ok(SpdmAlgoBaseHash) on success or a libspdm error code on error
    pub fn get_base_hash_algo(&self, slot_id: u8) -> Result<SpdmAlgoBaseHash, u32> {
        let cntx_ptr = self.as_ptr();

        let parameter = libspdm_rs::libspdm_data_parameter_t::new_connection(slot_id);
        let mut spdm_algo_base_hash = SpdmAlgoBaseHash(0);
        let hash_dptr = &mut spdm_algo_base_hash.0 as *mut _ as *mut c_void;
        let mut data_size: usize = core::mem::size_of::<u32>();

        let ret = unsafe {
            libspdm_rs::libspdm_get_data(
                cntx_ptr,
                libspdm_rs::libspdm_data_type_t_LIBSPDM_DATA_BASE_HASH_ALGO,
                &parameter as *const libspdm_rs::libspdm_data_parameter_t,
                hash_dptr,
                &mut data_size,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }

        Ok(spdm_algo_base_hash)
    }
}

impl SpdmContext {
    /// # Summary
    ///
    /// Gets the algorithms negotiated in this context and prints them
    ///
    /// # Parameter
    ///
    /// * `cntx_ptr`: The SPDM context
    /// * `slot_id`: Session slot id
    ///
    /// # Returns
    ///
    /// Returns Ok(()) on success or a libspdm error code
    pub fn get_negotiated_algos(&self, slot_id: u8) -> Result<(), u32> {
        let cntx_ptr = self.as_ptr();

        debug!("The following algorithms were negotiated with the endpoint:");
        let parameter = libspdm_rs::libspdm_data_parameter_t::new_connection(slot_id);

        let mut spdm_algo_base_asym = SpdmAlgoBaseAsym(0);
        let asym_dptr = &mut spdm_algo_base_asym.0 as *mut _ as *mut c_void;

        let mut spdm_algo_base_hash = SpdmAlgoBaseHash(0);
        let hash_dptr = &mut spdm_algo_base_hash.0 as *mut _ as *mut c_void;

        let mut spdm_dhe = SpdmAlgoDheNamedGroup(0);
        let dhe_dptr = &mut spdm_dhe.0 as *mut _ as *mut c_void;

        let mut spdm_aead_cipher = SpdmAlgoAeadCipherSuite(0);
        let aead_dptr = &mut spdm_aead_cipher.0 as *mut _ as *mut c_void;

        let mut spdm_key_sched = SpdmAlgoKeyScheduleHmacHash(0);
        let key_sched_dptr = &mut spdm_key_sched.0 as *mut _ as *mut c_void;

        let mut data_size: usize = core::mem::size_of::<u32>();

        let ret = unsafe {
            libspdm_rs::libspdm_get_data(
                cntx_ptr,
                libspdm_rs::libspdm_data_type_t_LIBSPDM_DATA_BASE_ASYM_ALGO,
                &parameter as *const libspdm_rs::libspdm_data_parameter_t,
                asym_dptr,
                &mut data_size,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        debug!("{}", spdm_algo_base_asym);
        let ret = unsafe {
            libspdm_rs::libspdm_get_data(
                cntx_ptr,
                libspdm_rs::libspdm_data_type_t_LIBSPDM_DATA_BASE_HASH_ALGO,
                &parameter as *const libspdm_rs::libspdm_data_parameter_t,
                hash_dptr,
                &mut data_size,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        debug!("{}", spdm_algo_base_hash);

        let ret = unsafe {
            libspdm_rs::libspdm_get_data(
                cntx_ptr,
                libspdm_rs::libspdm_data_type_t_LIBSPDM_DATA_DHE_NAME_GROUP,
                &parameter as *const libspdm_rs::libspdm_data_parameter_t,
                dhe_dptr,
                &mut data_size,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        debug!("{}", spdm_dhe);

        let ret = unsafe {
            libspdm_rs::libspdm_get_data(
                cntx_ptr,
                libspdm_rs::libspdm_data_type_t_LIBSPDM_DATA_AEAD_CIPHER_SUITE,
                &parameter as *const libspdm_rs::libspdm_data_parameter_t,
                aead_dptr,
                &mut data_size,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        debug!("{}", spdm_aead_cipher);

        let ret = unsafe {
            libspdm_rs::libspdm_get_data(
                cntx_ptr,
                libspdm_rs::libspdm_data_type_t_LIBSPDM_DATA_KEY_SCHEDULE,
                &parameter as *const libspdm_rs::libspdm_data_parameter_t,
                key_sched_dptr,
                &mut data_size,
            )
        };

        if LibspdmReturnStatus::libspdm_status_is_error(ret) {
            return Err(ret);
        }
        debug!("{}", spdm_key_sched);

        Ok(())
    }
}
