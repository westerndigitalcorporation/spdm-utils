use crate::libspdm_rs::*;

pub struct LibspdmReturnStatus;
// Key libspdm return status
pub const _LIBSPDM_STATUS_SUCCESS: u32 = 0x0;
pub const LIBSPDM_STATUS_UNSUPPORTED_CAP: u32 = 0x2;
pub const LIBSPDM_STATUS_INVALID_MSG_FIELD: u32 = 0x5;
pub const LIBSPDM_STATUS_INVALID_MSG_SIZE: u32 = 0x6;
pub const LIBSPDM_STATUS_SEND_FAIL: u32 = 0x8004_0000;
pub const LIBSPDM_STATUS_RECEIVE_FAIL: u32 = 0x8004_0001;

/// Returns the severity of the status.
#[macro_export]
macro_rules! libspdm_status_severity {
    ($input:ident) => {
        ($input >> 28) & 0xf
    };
}

/// Returns the code of the status.
#[macro_export]
macro_rules! libspdm_status_code {
    ($input:ident) => {
        $input & 0xffff
    };
}

/// Returns the source of the status.
#[macro_export]
macro_rules! libspdm_status_source {
    ($input:ident) => {
        ($input & 0xfff0000) >> 16
    };
}

/// Generate the libspdm error
#[macro_export]
macro_rules! libspdm_status_construct {
    ($severity:ident, $source:ident, $code:expr) => {
        ($severity << 28) | ($source << 16) | ($code)
    };
}

impl LibspdmReturnStatus {
    /// Returns true if severity is LIBSPDM_SEVERITY_SUCCESS else it returns false.
    pub fn libspdm_status_is_success(status: u32) -> bool {
        let severity = libspdm_status_severity!(status);

        if severity == LIBSPDM_SEVERITY_SUCCESS {
            return true;
        }
        false
    }

    /// Returns true if severity is LIBSPDM_SEVERITY_ERROR else it returns false.
    pub fn libspdm_status_is_error(status: u32) -> bool {
        let severity = libspdm_status_severity!(status);

        if severity == LIBSPDM_SEVERITY_ERROR {
            return true;
        }
        false
    }
}
