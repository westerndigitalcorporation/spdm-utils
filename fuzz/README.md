# Fuzzing SPDM-Utils

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer) targets
for the SPDM-Utils responder and requester.

| Target      | Fuzzes                                   | Input                                  |
|-------------|------------------------------------------|----------------------------------------|
| `responder` | `spdm_utils response` with fuzzed requests | the requests                         |
| `requester` | `spdm_utils request` with fuzzed responses | the options, requests and responses  |

The targets run the same setup and request code as the `spdm_utils`
binary (`spdm_utils::setup`), in-process over the in-memory transport
(`spdm_transports::memory`) with MCTP framing. See the
`spdm-fuzz-harness` crate (`fuzz-harness/`) for the details and the input
format.

## Setup

Install cargo-fuzz and a nightly toolchain:

```shell
cargo install cargo-fuzz
rustup toolchain install nightly
```

Build a coverage instrumented (SanitizerCoverage + ASan) libspdm, in
`target/libspdm-libfuzzer`. This needs clang and the same dependencies as
the normal libspdm build:

```shell
fuzz/build-libspdm.sh
```

Generate a seed corpus (in `fuzz/corpus/<target>`) by recording message
exchanges between the requester and responder:

```shell
cargo run -p spdm-fuzz-harness --bin generate_corpus
```

## Running

From the `fuzz/` directory:

```shell
cargo +nightly fuzz run responder
cargo +nightly fuzz run requester
```

Useful libFuzzer options (after `--`): `-max_total_time=<secs>`,
`-max_len=16384`, `-rss_limit_mb=4096`, `-fork=<jobs>
-ignore_crashes=1` to keep going after a crash.

The libspdm debug output is discarded, set `SPDM_FUZZ_VERBOSE=1` when
reproducing a crash to see it (including failed libspdm asserts):

```shell
SPDM_FUZZ_VERBOSE=1 cargo +nightly fuzz run responder artifacts/responder/<crash>
```

Each fuzzing process writes the certificates and other runtime files to
`$TMPDIR/spdm-utils-fuzz-<pid>` (or `SPDM_FUZZ_WORKDIR`), so the checkout
isn't modified.
