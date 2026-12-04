// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2024, Western Digital Corporation or its affiliates.

use crate::libspdm_rs;
use crate::libspdm_rs::LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE;
use crate::spdm::SpdmContext;
use minicbor::bytes::ByteSlice;
use minicbor::data::{Tag, Tagged};
use minicbor::decode::Error;
use minicbor_derive::{CborLen, Decode, Encode};
use std::fs::File;
use std::io::Read;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use which::which;

struct Manifest {}

impl Manifest {
    /// # Summary
    ///
    /// Reads the manifest from a file as specified by @path
    /// This manifest must be in serialised CBOR form. This function
    /// does not guarantee the correctness of the data read from @path. It simply
    /// loads it
    ///
    /// # Parameter
    ///
    /// * `buffer`: A buffer to create a manifest into, should be a minimum
    ///             size of LIBSPDM_MEASUREMENT_MANIFEST_SIZE.
    ///
    /// * `path`: Relative path the manifest file
    ///
    /// # Returns
    ///
    /// Ok(()) on success
    ///
    /// # Panics
    ///
    /// Panics on any errors related to failed file I/Os
    /// Panics if the buffer size is less than required
    fn read_manifest_from_file(buffer: &mut [u8], path: &Path) -> Result<usize, std::io::Error> {
        let mut manifest = match File::open(path) {
            Ok(manifest) => manifest,
            Err(e) => {
                println!("Error opening manifest file at {:?}, {:?}", path, e);
                return Err(e);
            }
        };

        let bytes_read = manifest.read(buffer).expect("failed reading manifest file");
        Ok(bytes_read)
    }
}

/// # Summary
///
/// Reads the manifest from a file as specified by @path
/// This manifest must be in serialised CBOR form. This function
/// does not guarantee the correctness of the data read from @path. It simply
/// loads it
///
/// # Parameter
///
/// * `buffer`: A buffer to create a manifest into, should be a minimum size of
///             LIBSPDM_MEASUREMENT_MANIFEST_SIZE.
/// * `path`: Relative path to the manifest file
///
/// # Returns
///
/// Ok(size) on success, where size is the num bytes of the manifest
///
/// # Panics
///
/// Panics on any errors related to failed file I/Os
pub fn fetch_local_manifest(buffer: &mut [u8], path: &Path) -> Result<usize, ()> {
    let len = Manifest::read_manifest_from_file(buffer, path).expect("failed to read manifest");
    Ok(len)
}

/// # Summary
///
/// Saves the manifest buffer pointed to by @manifest into a new file
/// located at @path. This does not do any decoding.
///
/// # Parameter
///
/// * `buffer`: A buffer containing the raw cbor bit-stream data of the measurement manifest
/// * `path`: Path to where to create the output file
///
/// # Returns
///
/// Ok(()) on success, panics on file IO errors
pub fn save_manifest_to_file(buffer: &[u8], path: &Path) -> Result<(), ()> {
    let mut file = File::create(path).expect("failed to create output manifest file");
    file.write_all(buffer)
        .expect("failed to write manifest to file");
    Ok(())
}

/// # Summary
///
/// Decodes the manifest pointed to by @buffer and returns the decoded cbor
/// data in a byte vector. Note: This function depends on `cbor-diag`, see
/// README for more details.
///
/// # Parameter
///
/// * `buffer`: A buffer containing the raw cbor bit-stream data of the measurement manifest
/// * `use_pretty`: If true, then convert into `pretty` format.
///
/// # Returns
///
/// Ok(()) on success, or Err(()) otherwise
///
/// # Panics
///
/// Panics on any errors related invoking `cbor-diag`
pub fn decode_cbor_manifest(buffer: &[u8], use_pretty: bool) -> Result<Vec<u8>, ()> {
    let script = if use_pretty {
        "cbor2pretty.rb"
    } else {
        "cbor2diag.rb"
    };

    match which(script) {
        Ok(_) => {
            let mut child = Command::new(script)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("failed to start script");

            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(buffer).unwrap();
            } else {
                child.wait().unwrap();
                return Err(());
            }

            let mut decoded_cbor = Vec::new();
            if let Some(mut stdout) = child.stdout.take() {
                stdout
                    .read_to_end(&mut decoded_cbor)
                    .expect("failed to read stdout");
            } else {
                child.wait().unwrap();
                return Err(());
            }

            _ = child.wait().unwrap();

            Ok(decoded_cbor)
        }
        Err(e) => {
            error!("Ruby script {script} not found : error {}", e);
            Err(())
        }
    }
}

pub type SpdmToc<'a> = Tagged<570, TaggedEvidence<'a>>;

#[derive(Debug, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct TaggedEvidence<'a> {
    #[b(0)]
    tagged_evidence: [Tagged<571, CeEvTriples<'a>>; 1],
    #[b(1)]
    rim_locators: Vec<CorimLocatorMap<'a>>,
}

#[derive(Debug, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct CeEvTriples<'a> {
    #[b(0)]
    ce_ev_triples: CeMembershipTriples<'a>,
}

#[derive(Debug, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct CeMembershipTriples<'a> {
    #[b(0)]
    ce_membership_triples: [(EnvironmentMap<'a>, Vec<MeasurementMap<'a>>); 1],
}

#[derive(Debug, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct EnvironmentMap<'a> {
    #[b(0)]
    class: Class<'a>,
}

#[derive(Debug, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct Class<'a> {
    #[b(0)]
    id: Tagged<111, &'a ByteSlice>,
    #[b(1)]
    vendor: &'a str,
}

#[derive(Debug, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct MeasurementMap<'a> {
    // mkey
    #[n(1)]
    mval: MeasurementValuesMap<'a>,
    #[b(2)]
    authorised_by: [AuthorisedBy<'a>; 1],
}

// CBOR tag values for the `$crypto-key-type-choice` group as defined in
// draft-ietf-rats-corim-10 secion 5.1.4.6.
const TAGGED_PKIX_BASE64_KEY_TYPE: u64 = 554;
const TAGGED_PKIX_BASE64_CERT_TYPE: u64 = 555;
const TAGGED_PKIX_BASE64_CERT_PATH_TYPE: u64 = 556;
const TAGGED_KEY_THUMBPRINT_TYPE: u64 = 557;
const TAGGED_COSE_KEY_TYPE: u64 = 558;
const TAGGED_CERT_THUMBPRINT_TYPE: u64 = 559;
const TAGGED_BYTES_TYPE: u64 = 560;
const TAGGED_CERT_PATH_THUMBPRINT_TYPE: u64 = 561;
const TAGGED_PKIX_ASN1DER_CERT_TYPE: u64 = 562;

/// Represents an `authorised-by` entry, i.e. a `$crypto-key-type-choice`
/// per draft-ietf-rats-corim-10 secion 5.1.4.6:
///
/// ```text
/// $crypto-key-type-choice /= tagged-pkix-base64-key-type        ; 554, tstr
/// $crypto-key-type-choice /= tagged-pkix-base64-cert-type       ; 555, tstr
/// $crypto-key-type-choice /= tagged-pkix-base64-cert-path-type  ; 556, tstr
/// $crypto-key-type-choice /= tagged-key-thumbprint-type         ; 557, digest
/// $crypto-key-type-choice /= tagged-cose-key-type               ; 558, COSE_Key
/// $crypto-key-type-choice /= tagged-cert-thumbprint-type        ; 559, digest
/// $crypto-key-type-choice /= tagged-bytes                       ; 560, bstr
/// $crypto-key-type-choice /= tagged-cert-path-thumbprint-type   ; 561, digest
/// $crypto-key-type-choice /= tagged-pkix-asn1der-cert-type      ; 562, bstr
/// ```
#[derive(Debug)]
pub enum AuthorisedBy<'a> {
    PkixBase64Key(&'a str),
    PkixBase64Cert(&'a str),
    PkixBase64CertPath(&'a str),
    KeyThumbprint(i64, &'a ByteSlice),
    CoseKey(&'a [u8]),
    CertThumbprint(i64, &'a ByteSlice),
    TaggedBytes(&'a ByteSlice),
    CertPathThumbprint(i64, &'a ByteSlice),
    PkixAsn1DerCert(&'a ByteSlice),
}

/// Helper: decode a CoRIM `digest` = `[alg-id: int, value: bytes]`.
fn decode_corim_digest<'b>(
    d: &mut minicbor::Decoder<'b>,
) -> Result<(i64, &'b ByteSlice), minicbor::decode::Error> {
    let _len = d.array()?;
    let alg = d.i64()?;
    let bytes: &[u8] = d.bytes()?;
    Ok((alg, bytes.into()))
}

impl<'b, C> minicbor::Decode<'b, C> for AuthorisedBy<'b> {
    fn decode(
        d: &mut minicbor::Decoder<'b>,
        _ctx: &mut C,
    ) -> Result<Self, minicbor::decode::Error> {
        let tag = d.tag()?;
        match tag.as_u64() {
            TAGGED_PKIX_BASE64_KEY_TYPE => Ok(AuthorisedBy::PkixBase64Key(d.str()?)),
            TAGGED_PKIX_BASE64_CERT_TYPE => Ok(AuthorisedBy::PkixBase64Cert(d.str()?)),
            TAGGED_PKIX_BASE64_CERT_PATH_TYPE => Ok(AuthorisedBy::PkixBase64CertPath(d.str()?)),
            TAGGED_KEY_THUMBPRINT_TYPE => {
                let (alg, value) = decode_corim_digest(d)?;
                Ok(AuthorisedBy::KeyThumbprint(alg, value))
            }
            TAGGED_COSE_KEY_TYPE => {
                // COSE_Key is an arbitrary CBOR map; capture the raw
                // encoded bytes for verbatim round-tripping.
                let start = d.position();
                d.skip()?;
                let end = d.position();
                Ok(AuthorisedBy::CoseKey(&d.input()[start..end]))
            }
            TAGGED_CERT_THUMBPRINT_TYPE => {
                let (alg, value) = decode_corim_digest(d)?;
                Ok(AuthorisedBy::CertThumbprint(alg, value))
            }
            TAGGED_BYTES_TYPE => {
                let bytes: &[u8] = d.bytes()?;
                Ok(AuthorisedBy::TaggedBytes(bytes.into()))
            }
            TAGGED_CERT_PATH_THUMBPRINT_TYPE => {
                let (alg, value) = decode_corim_digest(d)?;
                Ok(AuthorisedBy::CertPathThumbprint(alg, value))
            }
            TAGGED_PKIX_ASN1DER_CERT_TYPE => {
                let bytes: &[u8] = d.bytes()?;
                Ok(AuthorisedBy::PkixAsn1DerCert(bytes.into()))
            }
            other => Err(minicbor::decode::Error::message(format!(
                "unsupported authorised-by tag: {}",
                other
            ))),
        }
    }
}

impl<C> minicbor::Encode<C> for AuthorisedBy<'_> {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut minicbor::Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            AuthorisedBy::PkixBase64Key(s) => {
                e.tag(Tag::new(TAGGED_PKIX_BASE64_KEY_TYPE))?.str(s)?;
            }
            AuthorisedBy::PkixBase64Cert(s) => {
                e.tag(Tag::new(TAGGED_PKIX_BASE64_CERT_TYPE))?.str(s)?;
            }
            AuthorisedBy::PkixBase64CertPath(s) => {
                e.tag(Tag::new(TAGGED_PKIX_BASE64_CERT_PATH_TYPE))?.str(s)?;
            }
            AuthorisedBy::KeyThumbprint(alg, hash) => {
                e.tag(Tag::new(TAGGED_KEY_THUMBPRINT_TYPE))?
                    .array(2)?
                    .i64(*alg)?
                    .bytes(hash.as_ref())?;
            }
            AuthorisedBy::CoseKey(raw) => {
                e.tag(Tag::new(TAGGED_COSE_KEY_TYPE))?;
                e.writer_mut()
                    .write_all(raw)
                    .map_err(minicbor::encode::Error::write)?;
            }
            AuthorisedBy::CertThumbprint(alg, hash) => {
                e.tag(Tag::new(TAGGED_CERT_THUMBPRINT_TYPE))?
                    .array(2)?
                    .i64(*alg)?
                    .bytes(hash.as_ref())?;
            }
            AuthorisedBy::TaggedBytes(bytes) => {
                e.tag(Tag::new(TAGGED_BYTES_TYPE))?.bytes(bytes.as_ref())?;
            }
            AuthorisedBy::CertPathThumbprint(alg, hash) => {
                e.tag(Tag::new(TAGGED_CERT_PATH_THUMBPRINT_TYPE))?
                    .array(2)?
                    .i64(*alg)?
                    .bytes(hash.as_ref())?;
            }
            AuthorisedBy::PkixAsn1DerCert(bytes) => {
                e.tag(Tag::new(TAGGED_PKIX_ASN1DER_CERT_TYPE))?
                    .bytes(bytes.as_ref())?;
            }
        }
        Ok(())
    }
}

impl<C> minicbor::CborLen<C> for AuthorisedBy<'_> {
    fn cbor_len(&self, ctx: &mut C) -> usize {
        match self {
            AuthorisedBy::PkixBase64Key(s) => {
                Tag::new(TAGGED_PKIX_BASE64_KEY_TYPE).cbor_len(ctx) + s.cbor_len(ctx)
            }
            AuthorisedBy::PkixBase64Cert(s) => {
                Tag::new(TAGGED_PKIX_BASE64_CERT_TYPE).cbor_len(ctx) + s.cbor_len(ctx)
            }
            AuthorisedBy::PkixBase64CertPath(s) => {
                Tag::new(TAGGED_PKIX_BASE64_CERT_PATH_TYPE).cbor_len(ctx) + s.cbor_len(ctx)
            }
            AuthorisedBy::KeyThumbprint(alg, hash) => {
                Tag::new(TAGGED_KEY_THUMBPRINT_TYPE).cbor_len(ctx) + (*alg, *hash).cbor_len(ctx)
            }
            AuthorisedBy::CoseKey(raw) => Tag::new(TAGGED_COSE_KEY_TYPE).cbor_len(ctx) + raw.len(),
            AuthorisedBy::CertThumbprint(alg, hash) => {
                Tag::new(TAGGED_CERT_THUMBPRINT_TYPE).cbor_len(ctx) + (*alg, *hash).cbor_len(ctx)
            }
            AuthorisedBy::TaggedBytes(bytes) => {
                Tag::new(TAGGED_BYTES_TYPE).cbor_len(ctx) + (*bytes).cbor_len(ctx)
            }
            AuthorisedBy::CertPathThumbprint(alg, hash) => {
                Tag::new(TAGGED_CERT_PATH_THUMBPRINT_TYPE).cbor_len(ctx)
                    + (*alg, *hash).cbor_len(ctx)
            }
            AuthorisedBy::PkixAsn1DerCert(bytes) => {
                Tag::new(TAGGED_PKIX_ASN1DER_CERT_TYPE).cbor_len(ctx) + (*bytes).cbor_len(ctx)
            }
        }
    }
}

#[derive(Debug, Encode, Decode, CborLen)]
#[cbor(map)]
/// https://github.com/ietf-rats-wg/draft-ietf-rats-corim/blob/main/cddl/measurement-values-map.cddl
pub struct MeasurementValuesMap<'a> {
    #[b(0)]
    version: Option<&'a str>,
    #[b(1)]
    svn: Option<Tagged<552, i64>>,
    #[b(2)]
    digest: Option<(i64, &'a ByteSlice)>,
    // ? &(flags: 3) => flags-map
    #[b(4)]
    raw_value: Option<Tagged<560, &'a ByteSlice>>,
    // ? (
    //     &(raw-value: 4) => $raw-value-type-choice,
    //     ? &(raw-value-mask: 5) => raw-value-mask-type
    //   )
    // ? &(mac-addr: 6) => mac-addr-type-choice
    // ? &(ip-addr: 7) =>  ip-addr-type-choice
    // ? &(serial-number: 8) => text
    // ? &(ueid: 9) => ueid-type
    // ? &(uuid: 10) => uuid-type
    #[b(11)]
    name: Option<&'a str>,
    #[b(12)]
    spdm_indirect: Option<Index>, // ? &(cryptokeys: 13) => [ + $crypto-key-type-choice ]
                                  // ? &(integrity-registers: 14) => integrity-registers
}

#[derive(Debug, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct CorimLocatorMap<'a> {
    #[b(0)]
    link: Tagged<32, &'a str>,
}

#[derive(Debug, Encode, Decode, Clone, Copy, CborLen)]
#[cbor(map)]
pub struct Index {
    #[n(0)]
    index: [u8; 1],
}

const DEBUG_INFORMATION: u8 =
    (crate::libspdm_rs::SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_DEVICE_MODE
        | crate::libspdm_rs::SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM) as u8;
const VERSION: u8 = (crate::libspdm_rs::SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_VERSION
    | crate::libspdm_rs::SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM)
    as u8;
const SVN: u8 = (crate::libspdm_rs::SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_SECURE_VERSION_NUMBER
    | crate::libspdm_rs::SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM)
    as u8;
const RAW_BIT_STREAM: u8 =
    crate::libspdm_rs::SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM as u8;
const DIGESTS: u8 = RAW_BIT_STREAM - 1;

/// This function converts indirect tagged-concise-evidence bindings to
/// direct measurements.
///
/// The TCG Concise Evidence Binding for SPDM spec states that
/// "If a lead Attester supports tagged-concise-evidence and an spdm-indirect
/// measurement is used, the DMTFMeasurementValueType to CoMID measurement
/// mapping SHOULD be applied according to Table 7."
///
/// This function will parse a Concise Evidence Binding manifest and replace
/// the `spdm-indirect` entries with measurements fetched from the
/// responder. The measurement records are stored in `records`, which the
/// returned manifest borrows from.
pub fn generate_direct_manifest<'a>(
    context: &SpdmContext,
    slot_id: u8,
    measurement_manifest: &'a [u8],
    records: &'a mut Vec<(u8, Vec<u8>)>,
) -> Result<SpdmToc<'a>, minicbor::decode::Error> {
    let mut spdm_toc: SpdmToc<'a> = minicbor::decode(measurement_manifest)?;

    records.clear();

    // Fetch the indirect measurements first, so that the manifest can
    // borrow the records.
    for measurement_map in &spdm_toc
        .value()
        .tagged_evidence
        .first()
        .ok_or_else(|| Error::message("No first tagged_evidence"))?
        .value()
        .ce_ev_triples
        .ce_membership_triples
        .first()
        .ok_or_else(|| Error::message("No first ce_membership_triples"))?
        .1
    {
        if let Some(measurement_index) = measurement_map.mval.spdm_indirect {
            let mut measurement_record = [0; LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE as usize];
            let (dmtf_spec_measure_type, measurement_record_length) = context
                .get_measurement(
                    slot_id,
                    true,
                    measurement_index.index[0] as u32,
                    &mut measurement_record,
                )
                .map_err(|e| Error::message(format!("Failed to get the measurement: 0x{e:x}")))?;
            let length = (measurement_record_length as usize).min(measurement_record.len());

            records.push((
                dmtf_spec_measure_type,
                measurement_record[..length].to_vec(),
            ));
        }
    }

    const VALUE_OFFSET: usize = core::mem::size_of::<libspdm_rs::spdm_measurement_block_dmtf_t>();
    const VALUE_SIZE_OFFSET: usize = core::mem::offset_of!(
        libspdm_rs::spdm_measurement_block_dmtf_t,
        measurement_block_dmtf_header
    ) + core::mem::offset_of!(
        libspdm_rs::spdm_measurement_block_dmtf_header_t,
        dmtf_spec_measurement_value_size
    );

    let measurement_maps = &mut spdm_toc
        .value_mut()
        .tagged_evidence
        .first_mut()
        .ok_or_else(|| Error::message("No first tagged_evidence"))?
        .value_mut()
        .ce_ev_triples
        .ce_membership_triples
        .first_mut()
        .ok_or_else(|| Error::message("No first ce_membership_triples"))?
        .1;
    let mut records = records.iter();

    for measurement_map in measurement_maps {
        if measurement_map.mval.spdm_indirect.is_none() {
            continue;
        }
        let (dmtf_spec_measure_type, record) = records.next().unwrap();

        let value_size = record
            .get(VALUE_SIZE_OFFSET..VALUE_SIZE_OFFSET + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            .ok_or_else(|| Error::message("Measurement block too short"))?;
        let value: &'a [u8] = record
            .get(VALUE_OFFSET..VALUE_OFFSET + value_size)
            .ok_or_else(|| Error::message("Measurement value larger than the measurement block"))?;

        match *dmtf_spec_measure_type {
            0..=DIGESTS => {
                let hash_algo = context
                    .get_base_hash_algo(slot_id)
                    .map_err(|e| {
                        Error::message(format!("Failed to get the hash algorithm: 0x{e:x}"))
                    })?
                    .0;
                measurement_map.mval.digest = Some((hash_algo as i64, value.into()));
            }
            DEBUG_INFORMATION => {
                measurement_map.mval.raw_value = Some(Tagged::new(value.into()));
            }
            VERSION => {
                let version = std::str::from_utf8(value)
                    .map_err(|_| Error::message("The version measurement isn't UTF-8"))?;
                measurement_map.mval.version = Some(version);
            }
            SVN => {
                let svn = value
                    .get(..4)
                    .ok_or_else(|| Error::message("SVN measurement too short"))?;
                let value = u32::from_le_bytes([svn[0], svn[1], svn[2], svn[3]]) as i64;
                measurement_map.mval.svn = Some(Tagged::<552, i64>::new(value));
            }
            RAW_BIT_STREAM | 0xFF => {
                // raw-value
                measurement_map.mval.raw_value = Some(Tagged::new(value.into()));
            }
            _ => {}
        }

        measurement_map.mval.spdm_indirect = None;
    }

    Ok(spdm_toc)
}
