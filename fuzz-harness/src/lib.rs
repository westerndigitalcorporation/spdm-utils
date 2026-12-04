// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2026, Western Digital Corporation or its affiliates.

//! In-process fuzzing harnesses for the SPDM-Utils requester and responder.
//!
//! The harnesses run the same setup and request code as the `spdm_utils`
//! binary (see `spdm_utils::setup`), but use the in-memory transport
//! (`spdm_transports::memory`) so that the messages from the peer come from
//! the fuzzer instead of a device.
//!
//! # Input format
//!
//! The fuzz input is a sequence of transport (MCTP) messages, each encoded
//! as a little-endian `u16` length followed by the message bytes, see
//! [`split_messages`]. The MCTP transport header is a single message type
//! byte (`0x05` for SPDM, `0x06` for secured SPDM), so the fuzzer can
//! easily reach the SPDM message parsers.
//!
//! The requester input is prefixed with a small header that selects the
//! options and the requests to issue, see [`RequesterInput`].

use libspdm::responder::{self, CertModel};
use libspdm::spdm::{LIBSPDM_MAX_SPDM_MSG_SIZE, SpdmContext, SpdmSessionInfo, TransportLayer};
use spdm_transports::memory;
use spdm_utils::{RequestCode, parse_spdm_versions, request, setup};
use std::cell::RefCell;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Once;

/// The transport layer used by the harnesses.
pub const FUZZ_TRANSPORT: TransportLayer = TransportLayer::Mctp;

/// The SPDM versions supported by the fuzzed responder. All supported
/// versions are enabled to maximise the reachable code.
pub const RESPONDER_SPDM_VERSIONS: &str = "1.0,1.1,1.2,1.3,1.4";

/// [`RequesterInput::flags`]: Don't start a secure session, like
/// `spdm_utils --no-session`.
pub const REQUESTER_FLAG_NO_SESSION: u8 = 1 << 0;
/// [`RequesterInput::flags`]: Use PSK_EXCHANGE to start the session, like
/// `spdm_utils request --use-psk-exchange`.
pub const REQUESTER_FLAG_USE_PSK: u8 = 1 << 1;

/// The maximum number of requests a requester input can select.
pub const MAX_REQUESTER_REQUESTS: usize = 16;

/// The requests the fuzzed requester can issue, indexed by the request
/// bytes of the [`RequesterInput`] header.
///
/// This is every request supported by `spdm_utils request` that doesn't
/// need extra local input (SET_CERTIFICATE needs a certificate file).
pub fn requester_requests() -> Vec<RequestCode> {
    vec![
        RequestCode::GetVersion {},
        RequestCode::GetCapabilities {},
        RequestCode::NegotiateAlgorithms {},
        RequestCode::GetDigests {},
        RequestCode::GetCertificate {
            tcg_dice_evidence_binding_checks: false,
        },
        RequestCode::Challenge {
            challenge_request: Some("ALL_MEASUREMENTS_HASH".to_string()),
        },
        RequestCode::Challenge {
            challenge_request: Some("NO_MEASUREMENT_SUMMARY_HASH".to_string()),
        },
        RequestCode::GetMeasurements {},
        RequestCode::GetMeasurement {
            index: 1,
            raw_bitstream: false,
        },
        // The measurement manifest
        RequestCode::GetMeasurement {
            index: 0xFD,
            raw_bitstream: true,
        },
        // The number of measurement blocks
        RequestCode::GetMeasurement {
            index: 0,
            raw_bitstream: false,
        },
        RequestCode::Heartbeat {},
        RequestCode::KeyUpdate {
            single_direction: true,
        },
        RequestCode::KeyUpdate {
            single_direction: false,
        },
        RequestCode::EncapsulatedSendReceive { secure_msg: false },
        RequestCode::EncapsulatedSendReceive { secure_msg: true },
        RequestCode::GetCsr {},
        RequestCode::RespondIfReady {},
        RequestCode::EndSession {},
    ]
}

static INIT: Once = Once::new();

/// The `certs/` and `manifest/` files, embedded at build time, see
/// build.rs.
mod assets {
    include!(concat!(env!("OUT_DIR"), "/assets.rs"));
}

/// # Summary
///
/// One time process setup for the harnesses, called by the harness
/// constructors.
///
/// The directory is `SPDM_FUZZ_WORKDIR` if set, otherwise
/// `$TMPDIR/spdm-utils-fuzz-<pid>`.
///
/// `PATH` is cleared so that the measurement manifest decoding doesn't spawn
/// the `cbor-diag` Ruby scripts for every input.
///
/// # Panics
///
/// Panics if the working directory can't be setup.
pub fn init() {
    INIT.call_once(|| {
        let work_dir = std::env::var_os("SPDM_FUZZ_WORKDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("spdm-utils-fuzz-{}", std::process::id()))
            });

        for (path, data) in assets::ASSETS {
            let dest = work_dir.join(path);
            std::fs::create_dir_all(dest.parent().unwrap())
                .and_then(|_| std::fs::write(&dest, data))
                .unwrap_or_else(|e| panic!("Unable to write {dest:?}: {e}"));
        }
        std::env::set_current_dir(&work_dir)
            .unwrap_or_else(|e| panic!("Unable to change to {work_dir:?}: {e}"));

        // SAFETY: This is called before the harness starts any threads
        unsafe { std::env::set_var("PATH", "") };
    });
}

/// # Summary
///
/// Redirect stdout to `/dev/null`, unless `SPDM_FUZZ_VERBOSE` is set.
pub fn silence_stdout() {
    if std::env::var_os("SPDM_FUZZ_VERBOSE").is_some() {
        return;
    }

    if let Ok(null) = std::fs::OpenOptions::new().write(true).open("/dev/null") {
        let _ = nix::unistd::dup2(null.as_raw_fd(), std::io::stdout().as_raw_fd());
    }
}

/// # Summary
///
/// Split the fuzz input `data` into messages. Each message is encoded as
/// a little-endian `u16` length followed by the message bytes. If there
/// are less bytes than the length, the remaining bytes are used.
pub fn split_messages(mut data: &[u8]) -> Vec<&[u8]> {
    let mut messages = Vec::new();

    while data.len() >= 2 {
        let len = u16::from_le_bytes([data[0], data[1]]) as usize;
        let len = len.min(data.len() - 2);
        messages.push(&data[2..2 + len]);
        data = &data[2 + len..];
    }

    messages
}

/// # Summary
///
/// The inverse of [`split_messages`].
pub fn join_messages<T: AsRef<[u8]>>(messages: &[T]) -> Vec<u8> {
    let mut data = Vec::new();
    for msg in messages {
        let msg = &msg.as_ref()[..msg.as_ref().len().min(u16::MAX as usize)];
        data.extend_from_slice(&(msg.len() as u16).to_le_bytes());
        data.extend_from_slice(msg);
    }
    data
}

/// The decoded requester fuzz input.
///
/// Encoded as:
///
/// | Byte(s)   | Description                                           |
/// |-----------|-------------------------------------------------------|
/// | 0         | flags, see `REQUESTER_FLAG_*`                         |
/// | 1         | number of requests `N` (modulo `MAX_REQUESTER_REQUESTS + 1`) |
/// | 2..2+N    | an index into [`requester_requests`] per request      |
/// | 2+N..     | the responses, see [`split_messages`]                 |
pub struct RequesterInput<'a> {
    pub flags: u8,
    pub requests: Vec<RequestCode>,
    pub messages: Vec<&'a [u8]>,
}

impl<'a> RequesterInput<'a> {
    /// # Summary
    ///
    /// Decode the requester fuzz input `data`. Any input is valid.
    pub fn parse(data: &'a [u8]) -> Self {
        let menu = requester_requests();
        let flags = data.first().copied().unwrap_or(0);
        let num = data.get(1).copied().unwrap_or(0) as usize % (MAX_REQUESTER_REQUESTS + 1);
        let indexes = data.get(2..).unwrap_or(&[]);
        let num = num.min(indexes.len());

        RequesterInput {
            flags,
            requests: indexes[..num]
                .iter()
                .map(|&i| menu[i as usize % menu.len()].clone())
                .collect(),
            messages: split_messages(&indexes[num..]),
        }
    }

    /// # Summary
    ///
    /// Encode a requester fuzz input, `requests` are indexes into
    /// [`requester_requests`].
    pub fn encode<T: AsRef<[u8]>>(flags: u8, requests: &[u8], messages: &[T]) -> Vec<u8> {
        assert!(requests.len() <= MAX_REQUESTER_REQUESTS);
        let mut data = vec![flags, requests.len() as u8];
        data.extend_from_slice(requests);
        data.extend(join_messages(messages));
        data
    }
}

fn new_context() -> SpdmContext {
    let mut cntx = SpdmContext::new();
    memory::register_device(&cntx);
    cntx.setup_transport_layer(FUZZ_TRANSPORT, LIBSPDM_MAX_SPDM_MSG_SIZE)
        .expect("Failed to setup the transport layer");
    cntx
}

/// Runs the SPDM-Utils responder (`spdm_utils response`) against fuzzed
/// requests.
pub struct ResponderHarness {
    cntx: Rc<SpdmContext>,
}

impl ResponderHarness {
    /// # Summary
    ///
    /// Create and setup the responder.
    pub fn new() -> Self {
        init();

        let cntx = new_context();
        let versions = parse_spdm_versions(RESPONDER_SPDM_VERSIONS).unwrap();
        setup::setup_responder(&cntx, &versions, CertModel::Alias)
            .expect("Failed to setup the responder");

        ResponderHarness {
            cntx: Rc::new(cntx),
        }
    }

    /// # Summary
    ///
    /// Reset the connection and feed the requests in `data` (see
    /// [`split_messages`]) to the responder, one at a time.
    ///
    /// # Returns
    ///
    /// The responses sent by the responder.
    pub fn run(&self, data: &[u8]) -> Vec<Vec<u8>> {
        self.cntx.reset();
        memory::clear(&self.cntx);

        for msg in split_messages(data) {
            memory::push_incoming(&self.cntx, msg);
        }

        // Every dispatch receives (at most) one message
        while memory::pending_incoming(&self.cntx) > 0 {
            let _ = responder::dispatch_message(&self.cntx);
        }

        memory::take_outgoing(&self.cntx)
    }
}

impl Default for ResponderHarness {
    fn default() -> Self {
        Self::new()
    }
}

/// Runs the SPDM-Utils requester (`spdm_utils request`) against fuzzed
/// responses.
pub struct RequesterHarness {
    cntx: SpdmContext,
}

impl RequesterHarness {
    /// # Summary
    ///
    /// Create and setup the requester with the default `spdm_utils request`
    /// algorithms.
    pub fn new() -> Self {
        init();

        let cntx = new_context();
        setup::setup_requester_capabilities(&cntx, 0, None, None, None, None, None)
            .expect("Failed to setup the requester");

        RequesterHarness { cntx }
    }

    /// # Summary
    ///
    /// Reset the connection and run the requester with the fuzz input
    /// `data`, see [`RequesterInput`].
    pub fn run(&self, data: &[u8]) {
        let input = RequesterInput::parse(data);

        self.cntx.reset();
        memory::clear(&self.cntx);
        for msg in &input.messages {
            memory::push_incoming(&self.cntx, msg);
        }

        self.run_requests(input.flags, input.requests);
    }

    /// Run the same flow as `spdm_utils request`: connect, then issue the
    /// requests until one fails.
    fn run_requests(&self, flags: u8, requests: Vec<RequestCode>) {
        let Ok(mut session_info) = setup::connect_requester(
            &self.cntx,
            0,
            flags & REQUESTER_FLAG_NO_SESSION != 0,
            flags & REQUESTER_FLAG_USE_PSK != 0,
        ) else {
            return;
        };

        for req in requests {
            if request::prepare_request(&self.cntx, req, 0, None, &mut session_info).is_err() {
                return;
            }
        }
    }
}

impl Default for RequesterHarness {
    fn default() -> Self {
        Self::new()
    }
}

/// A requester and responder connected back to back in-process, used to
/// record valid message exchanges as a seed corpus.
pub struct Loopback {
    requester: RequesterHarness,
    responder: ResponderHarness,
    /// The messages exchanged, `true` for requests (requester to
    /// responder) and `false` for responses.
    transcript: Rc<RefCell<Transcript>>,
}

/// The messages exchanged by a [`Loopback`], `true` for requests.
type Transcript = Vec<(bool, Vec<u8>)>;

/// A recorded message exchange, see [`Loopback::run`].
pub struct Exchange {
    /// A [`ResponderHarness`] input with the requests sent.
    pub responder_input: Vec<u8>,
    /// A [`RequesterHarness`] input with the responses received.
    pub requester_input: Vec<u8>,
    /// The session information if the connection was established.
    pub session_info: Option<SpdmSessionInfo>,
}

impl Loopback {
    /// # Summary
    ///
    /// Create a requester and responder and connect them.
    pub fn new() -> Self {
        let requester = RequesterHarness::new();
        let responder = ResponderHarness::new();
        let transcript = Rc::new(RefCell::new(Vec::new()));

        let rsp_cntx = responder.cntx.clone();
        let record = transcript.clone();
        memory::set_send_hook(
            &requester.cntx,
            Some(Box::new(move |msg: &[u8]| {
                record.borrow_mut().push((true, msg.to_vec()));
                memory::push_incoming(&rsp_cntx, msg);
                let _ = responder::dispatch_message(&rsp_cntx);
                let responses = memory::take_outgoing(&rsp_cntx);
                record
                    .borrow_mut()
                    .extend(responses.iter().map(|r| (false, r.clone())));
                Ok(responses)
            })),
        );

        Loopback {
            requester,
            responder,
            transcript,
        }
    }

    /// # Summary
    ///
    /// Reset both sides and run the requester with `flags` (see
    /// `REQUESTER_FLAG_*`) and `requests` (indexes into
    /// [`requester_requests`]) against the responder.
    pub fn run(&self, flags: u8, requests: &[u8]) -> Exchange {
        self.requester.cntx.reset();
        self.responder.cntx.reset();
        memory::clear(&self.requester.cntx);
        memory::clear(&self.responder.cntx);
        self.transcript.borrow_mut().clear();

        let menu = requester_requests();
        let session_info = setup::connect_requester(
            &self.requester.cntx,
            0,
            flags & REQUESTER_FLAG_NO_SESSION != 0,
            flags & REQUESTER_FLAG_USE_PSK != 0,
        )
        .ok();
        if let Some(mut info) = session_info.as_ref().map(|i| SpdmSessionInfo { ..*i }) {
            for &req in requests {
                let req = menu[req as usize % menu.len()].clone();
                if request::prepare_request(&self.requester.cntx, req, 0, None, &mut info).is_err()
                {
                    break;
                }
            }
        }

        let transcript = self.transcript.borrow();
        let select = |dir: bool| -> Vec<&[u8]> {
            transcript
                .iter()
                .filter(|(d, _)| *d == dir)
                .map(|(_, m)| m.as_slice())
                .collect()
        };

        Exchange {
            responder_input: join_messages(&select(true)),
            requester_input: RequesterInput::encode(flags, requests, &select(false)),
            session_info,
        }
    }
}

impl Default for Loopback {
    fn default() -> Self {
        Self::new()
    }
}

/// The scenarios recorded by [`generate_corpus`]: a name, the requester
/// flags and the requests (indexes into [`requester_requests`]).
pub fn corpus_scenarios() -> Vec<(String, u8, Vec<u8>)> {
    let menu_len = requester_requests().len() as u8;
    let mut scenarios = vec![
        ("session".to_string(), 0, vec![]),
        ("psk-session".to_string(), REQUESTER_FLAG_USE_PSK, vec![]),
        (
            "no-session".to_string(),
            REQUESTER_FLAG_NO_SESSION,
            vec![0, 1, 2, 3, 4, 5, 7, 9],
        ),
        (
            "session-all".to_string(),
            0,
            vec![3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 18],
        ),
    ];

    for req in 0..menu_len {
        scenarios.push((format!("session-req{req}"), 0, vec![req]));
        scenarios.push((
            format!("no-session-req{req}"),
            REQUESTER_FLAG_NO_SESSION,
            vec![0, 1, 2, req],
        ));
    }

    scenarios
}

/// # Summary
///
/// Record the [`corpus_scenarios`] with a [`Loopback`] and write the
/// inputs to `<out_dir>/responder/` and `<out_dir>/requester/`.
///
/// # Returns
///
/// The number of scenarios written
pub fn generate_corpus(out_dir: &Path) -> std::io::Result<usize> {
    // `init()` changes the current directory, so resolve `out_dir` first
    let out_dir = std::path::absolute(out_dir)?;
    let loopback = Loopback::new();
    let scenarios = corpus_scenarios();

    std::fs::create_dir_all(out_dir.join("responder"))?;
    std::fs::create_dir_all(out_dir.join("requester"))?;

    for (name, flags, requests) in &scenarios {
        let exchange = loopback.run(*flags, requests);
        std::fs::write(
            out_dir.join("responder").join(name),
            &exchange.responder_input,
        )?;
        std::fs::write(
            out_dir.join("requester").join(name),
            &exchange.requester_input,
        )?;
    }

    Ok(scenarios.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_join_messages() {
        let messages: Vec<&[u8]> = vec![&[0x05, 0x10, 0x84, 0, 0], &[], &[0x06; 300]];
        assert_eq!(split_messages(&join_messages(&messages)), messages);

        // A truncated message uses the remaining bytes, a trailing byte is
        // ignored
        assert_eq!(split_messages(&[0xff, 0x00, 1, 2]), vec![&[1u8, 2][..]]);
        assert!(split_messages(&[0x01]).is_empty());
    }

    #[test]
    fn requester_input() {
        let data = RequesterInput::encode(REQUESTER_FLAG_NO_SESSION, &[0, 7], &[&[0x05u8][..]]);
        let input = RequesterInput::parse(&data);
        assert_eq!(input.flags, REQUESTER_FLAG_NO_SESSION);
        assert_eq!(
            input.requests,
            vec![RequestCode::GetVersion {}, RequestCode::GetMeasurements {}]
        );
        assert_eq!(input.messages, vec![&[0x05u8][..]]);

        // Any input is valid
        for data in [&[][..], &[0xff], &[0xff, 0xff], &[0, 3, 1]] {
            RequesterInput::parse(data);
        }
    }

    /// Connect the requester and responder back to back, then replay the
    /// recorded exchanges through the fuzzing harnesses.
    ///
    /// This is a single test as `init()` changes the current directory of
    /// the test process.
    #[test]
    fn loopback_and_harnesses() {
        let loopback = Loopback::new();

        let exchange = loopback.run(0, &[3, 4, 7, 18]);
        assert!(
            exchange.session_info.is_some_and(|s| s.session_id != 0),
            "Failed to establish a session"
        );

        let exchange = loopback.run(REQUESTER_FLAG_NO_SESSION, &[0, 1, 2, 3, 4, 5, 7]);
        assert!(exchange.session_info.is_some());

        // The responder answers every recorded request
        let responder = ResponderHarness::new();
        let requests = split_messages(&exchange.responder_input).len();
        let responses = responder.run(&exchange.responder_input);
        assert_eq!(responses.len(), requests);

        // The requester consumes the recorded responses, the signatures
        // won't verify as the nonces differ, but this must not crash.
        let requester = RequesterHarness::new();
        requester.run(&exchange.requester_input);

        // Garbage must not crash either
        responder.run(&[0xff; 64]);
        requester.run(&[0xff; 64]);
    }
}
