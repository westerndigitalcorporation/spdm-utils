// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

//! This file provides support for accessing a PCIe DOE device using the
//! DOE mailbox exposed over a PCIe extended configuration space.
//!
//! This is generally run on the Linux host machine to communicate
//! with a DOE device.
//!

use crate::io_buffers;
use core::ffi::c_void;
use libspdm::libspdm_rs::*;
use libspdm::libspdm_status_construct;
use libspdm::spdm::LIBSPDM_MAX_SPDM_MSG_SIZE;
use once_cell::sync::Lazy;
use std::fmt;
use std::process::Command;
use std::slice::{from_raw_parts, from_raw_parts_mut};
use std::sync::Mutex;

/// A safe wrapper around the libpci library types used by the PCIe DOE
/// backend.
mod pci {
    use crate::raw::*;
    use crate::raw::{pci_access, pci_dev};

    /// Handle to the libpci library state.
    ///
    /// Drop cleans up the libpci state.
    pub struct PciAccess {
        ptr: *mut pci_access,
    }

    /// Wrapper for a libpci `pci_dev` structure.
    ///
    /// The device is owned by libpci and remains valid while the
    /// [`PciAccess`] it was found through is alive.
    #[derive(Clone, Copy)]
    pub struct PciDev<'a> {
        _access: &'a PciAccess,
        ptr: *mut pci_dev,
    }

    /// A PCI (extended) capability list entry.
    pub struct PciCap {
        /// The capability ID
        pub id: u16,
        /// The offset of the capability in the configuration space
        pub addr: u32,
    }

    impl PciAccess {
        /// Allocate and initialise the libpci access structure and scan
        /// the bus.
        ///
        /// Returns None if the access structure could not be allocated.
        pub fn new() -> Option<Self> {
            let ptr = unsafe { pci_alloc() };
            if ptr.is_null() {
                return None;
            }
            unsafe {
                pci_init(ptr);
                pci_scan_bus(ptr);
            }
            Some(PciAccess { ptr })
        }

        /// Find the device (`vid`, `dev_id`) and the offset of its DOE
        /// extended capability.
        ///
        /// # Errors
        ///
        /// `Err(())` on device not found, or if the device has no DOE
        /// capability.
        pub fn find_doe_device(&mut self, vid: u16, dev_id: u16) -> Result<(PciDev<'_>, i32), ()> {
            let dev = self
                .devices()
                .find(|d| d.vendor_id() == vid && d.device_id() == dev_id);

            match dev {
                Some(dev) => {
                    if let Some(doe_offset) = dev.doe_offset() {
                        Ok((dev, doe_offset))
                    } else {
                        error!("DOE not found in the extended capability list");
                        Err(())
                    }
                }
                None => {
                    error!("Device [VID: {} | DevID: {}] not found!", vid, dev_id);
                    Err(())
                }
            }
        }

        /// An iterator over the devices on the PCIe bus.
        pub fn devices(&self) -> DeviceIter<'_> {
            // SAFETY: self.ptr is a valid pci_access allocated by pci_alloc
            // and is valid until we are dropped. `devices` borrowed from it
            // is a null-terminated linked list owned by libpci.
            let next = unsafe { (*self.ptr).devices };
            DeviceIter {
                access: self,
                next,
                fill: (PCI_FILL_IDENT | PCI_FILL_BASES | PCI_FILL_CLASS | PCI_FILL_EXT_CAPS) as i32,
            }
        }
    }

    impl Drop for PciAccess {
        fn drop(&mut self) {
            // SAFETY: ptr was allocated by pci_alloc in new() and is only
            // cleaned up once, here.
            unsafe { pci_cleanup(self.ptr) }
        }
    }

    impl PciDev<'_> {
        /// The device's vendor ID
        pub fn vendor_id(&self) -> u16 {
            // SAFETY: the device pointer is owned by the alive PciAccess
            // and was filled by fill_info in the DeviceIter.
            unsafe { (*self.ptr).vendor_id }
        }

        /// The device ID
        pub fn device_id(&self) -> u16 {
            // SAFETY: the device pointer is owned by the alive PciAccess
            // and was filled by fill_info in the DeviceIter.
            unsafe { (*self.ptr).device_id }
        }

        /// Read a config space dword at `addr`.
        pub fn read_long(&self, addr: i32) -> u32 {
            // SAFETY: the device pointer is valid for the lifetime of the
            // PciAccess; addr is a valid config space offset.
            unsafe { pci_read_long(self.ptr, addr) }
        }

        /// Write `val` to a config space dword at `addr`.
        pub fn write_long(&self, addr: i32, val: u32) {
            // SAFETY: the device pointer is valid for the lifetime of the
            // PciAccess; addr is a valid config space offset.
            unsafe {
                pci_write_long(self.ptr, addr, val);
            }
        }

        /// An iterator over the device's (extended) capability list.
        pub fn capabilities(&self) -> CapIter<'_> {
            // SAFETY: the device pointer is valid and capabilities were
            // filled by fill_info in the DeviceIter.
            let next = unsafe { (*self.ptr).first_cap };
            CapIter { _dev: self, next }
        }

        /// The offset of the DOE extended capability, if the device
        /// supports DOE.
        pub fn doe_offset(&self) -> Option<i32> {
            self.capabilities()
                .find(|cap| cap.id == 0x2E)
                .map(|cap| cap.addr as i32)
        }
    }

    /// Iterator over the devices on the bus
    pub struct DeviceIter<'a> {
        access: &'a PciAccess,
        next: *mut pci_dev,
        fill: i32,
    }

    impl<'a> Iterator for DeviceIter<'a> {
        type Item = PciDev<'a>;

        fn next(&mut self) -> Option<PciDev<'a>> {
            if self.next.is_null() {
                return None;
            }
            // SAFETY: self.next is a valid entry of the null-terminated
            // device linked list owned by the PciAccess.
            unsafe {
                pci_fill_info(self.next, self.fill);
            }
            let dev = PciDev {
                _access: self.access,
                ptr: self.next,
            };
            // SAFETY: same as above, `next` is the successor in libpci's
            // internal device list.
            self.next = unsafe { (*self.next).next };
            Some(dev)
        }
    }

    /// Iterator over the (extended) capabilities of a device
    pub struct CapIter<'a> {
        _dev: &'a PciDev<'a>,
        next: *mut pci_cap,
    }

    impl Iterator for CapIter<'_> {
        type Item = PciCap;

        fn next(&mut self) -> Option<PciCap> {
            if self.next.is_null() {
                return None;
            }
            // SAFETY: self.next is a valid entry of the null-terminated
            // capability linked list owned by libpci, owned by a device
            // that is valid for the lifetime of the PciAccess.
            let (id, addr, next) =
                unsafe { ((*self.next).id, (*self.next).addr, (*self.next).next) };
            self.next = next;
            Some(PciCap { id, addr })
        }
    }
}

use pci::PciAccess;
use pci::PciDev;

const SEND_RECEIVE_BUFFER_LEN: usize = LIBSPDM_MAX_SPDM_MSG_SIZE as usize;
const LIBSPDM_STATUS_ERROR_PEER: u32 =
    libspdm_status_construct!(LIBSPDM_SEVERITY_ERROR, LIBSPDM_SOURCE_CORE, 0x000a);

const DOE_CONTROL: i32 = 0x08;
const DOE_CONTROL_GO: u32 = 1 << 31;
const DOE_CONTROL_ABORT: u32 = 1 << 0;

const DOE_STATUS: i32 = 0x0c;
const DOE_STATUS_BUSY: u32 = 1 << 0;
const DOE_STATUS_DOR: u32 = 1 << 31;
const DOE_STATUS_ERR: u32 = 1 << 2;

const DOE_WRITE_DATA_MAILBOX: i32 = 0x10;
const DOE_READ_DATA_MAILBOX: i32 = 0x14;

static PCIE_IDENTIFIERS: Lazy<Mutex<PcieIdentifiers>> =
    Lazy::new(|| Mutex::new(PcieIdentifiers::new(0, 0)));

#[derive(Debug)]
struct PcieIdentifiers {
    vid: u16,
    devid: u16,
}

impl PcieIdentifiers {
    fn new(vid: u16, devid: u16) -> Self {
        PcieIdentifiers { vid, devid }
    }
}

/// The video and device ID registered by [`register_device`].
fn pcie_ids() -> (u16, u16) {
    let ids = PCIE_IDENTIFIERS.lock().unwrap();
    (ids.vid, ids.devid)
}

/// # Summary
///
/// Sends message using the PCIe DOE extended capability by writing the
/// `message_ptr` data to the targets `DOE_WRITE_DATA_MAILBOX`.
///
/// # Parameter
///
/// * `_context`: The SPDM context
/// * `message_size`: Number of elements in `message_ptr` to send
/// * `message_ptr`: A pointer to the data buffer to be sent
/// * `_timeout`: Transaction timeout (Unsupported)
///
/// # Returns
///
/// (0) on success
///
/// # Panics
///
/// Panics if the buffers passed in are invalid or for any other point of
/// failure.
#[unsafe(no_mangle)]
unsafe extern "C" fn doe_pci_cfg_send_message(
    _context: *mut c_void,
    message_size: usize,
    message_ptr: *const c_void,
    _timeout: u64,
) -> u32 {
    // SAFETY: libspdm passes a pointer to a message of `message_size`
    // bytes.
    let msg_buf = unsafe { from_raw_parts(message_ptr as *const u8, message_size) };

    info!("Sending message {msg_buf:x?}");
    let (vid, devid) = pcie_ids();
    let mut pacc = PciAccess::new().expect("Failed to setup PCI access");
    let (device, doe_offset) = pacc.find_doe_device(vid, devid).unwrap();
    if let Err(e) = doe_wait_not_busy(device, doe_offset) {
        match e {
            DoeStatus::DoeStatusErr => {
                doe_issue_abort(device, doe_offset, true);
                return LIBSPDM_STATUS_ERROR_PEER;
            }
        }
    };

    for chunk in msg_buf.chunks(4) {
        let data = u32::from_le_bytes(chunk[0..4].try_into().unwrap());

        device.write_long(doe_offset + DOE_WRITE_DATA_MAILBOX, data);
    }

    // Set the DOE Go bit to indicate we are all done
    let doe_control = device.read_long(doe_offset + DOE_CONTROL);
    device.write_long(doe_offset + DOE_CONTROL, doe_control | DOE_CONTROL_GO);

    info!("Sent!\n");
    0
}

/// # Summary
///
/// Receives a message using the PCIe DOE extended capability by polling the
/// targets DOE Data Object Ready (DOR) bit until it is cleared by the device
/// or if the `message_ptr` is full. During this loop, we copy all data in
/// `DOE_READ_DATA_MAILBOX` and write back to this register to pop the FIFO as
/// per the DOE specification.
///
/// # Parameter
///
/// * `_context`: The SPDM context
/// * `message_size`: Returns the number of bytes received in this transaction
/// * `message_ptr`: A pointer to a data buffer of a minimum size of
///                 `SEND_RECEIVE_BUFFER_LEN` to capture the received bytes.
/// * `_timeout`: Transaction timeout (Unsupported)
///
/// # Returns
///
/// (0) on success
///
/// # Panics
///
/// Panics if the buffers passed in are invalid or for any other point of
/// failure.
#[unsafe(no_mangle)]
unsafe extern "C" fn doe_pci_cfg_receive_message(
    _context: *mut c_void,
    message_size: *mut usize,
    message_ptr: *mut *mut c_void,
    _timeout: u64,
) -> u32 {
    // SAFETY: message_ptr points to a valid device receive buffer of
    // SEND_RECEIVE_BUFFER_LEN bytes, obtained from libspdm's registered
    // buffer callbacks.
    let message = unsafe { *message_ptr as *mut u8 };
    // SAFETY: message is a valid pointer to SEND_RECEIVE_BUFFER_LEN bytes,
    // as provided by libspdm's registered buffer callbacks.
    let msg_buf = unsafe { from_raw_parts_mut(message, SEND_RECEIVE_BUFFER_LEN) };

    info!("Receiving message");

    let (vid, devid) = pcie_ids();
    let mut pacc = PciAccess::new().expect("Failed to setup PCI access");
    let (device, doe_offset) = pacc.find_doe_device(vid, devid).unwrap();

    if let Err(e) = doe_wait_status_dor(device, doe_offset) {
        match e {
            DoeStatus::DoeStatusErr => {
                doe_issue_abort(device, doe_offset, true);
                return LIBSPDM_STATUS_ERROR_PEER;
            }
        }
    };

    let mut bytes_received = 0;
    let mut doe_status = device.read_long(doe_offset + DOE_STATUS);

    // Read data until there is no more
    while doe_status & DOE_STATUS_DOR == DOE_STATUS_DOR && (bytes_received + 4) < msg_buf.len() {
        let data = device.read_long(doe_offset + DOE_READ_DATA_MAILBOX);
        msg_buf[bytes_received..(bytes_received + 4)].copy_from_slice(&data.to_le_bytes());
        bytes_received += 4;

        // Clear the data by writing to the FIFO (note we can write anything)
        device.write_long(doe_offset + DOE_READ_DATA_MAILBOX, 0xDEADBEEF);

        doe_status = device.read_long(doe_offset + DOE_STATUS);
    }

    // SAFETY: message_size is a valid out pointer provided by libspdm.
    unsafe { *message_size = bytes_received };

    info!("Received: {:x?}", &msg_buf[0..bytes_received]);

    0
}

/// # Summary
///
/// Registers the SPDM `context` for a PCIe DOE backend.
///
/// # Parameter
///
/// * `context`: The SPDM context
/// * `pcie_vid`: PCIe Identifier, Vendor ID of the device in use
/// * `pcie_devid`: PCIe Identifier, Device ID of the device in use
///
/// # Returns
///
/// Ok(()) on success
///
/// # Panics
///
/// Panics if `SEND_BUFFER/RECEIVE_BUFFER` is occupied
pub fn register_device(
    context: &libspdm::spdm::SpdmContext,
    pcie_vid: u16,
    pcie_devid: u16,
) -> Result<(), ()> {
    {
        let mut pcie_ids = PCIE_IDENTIFIERS.lock().unwrap();
        pcie_ids.vid = pcie_vid;
        pcie_ids.devid = pcie_devid;
    }

    context.register_device_io(
        Some(doe_pci_cfg_send_message),
        Some(doe_pci_cfg_receive_message),
    );
    io_buffers::libspdm_setup_io_buffers(
        context,
        SEND_RECEIVE_BUFFER_LEN,
        SEND_RECEIVE_BUFFER_LEN,
    )?;

    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
pub struct PcieDevInfo {
    pub name: String,
    pub vendor_id: u16,
    pub device_id: u16,
}

impl fmt::Display for PcieDevInfo {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.name)
    }
}

/// # Summary
///
/// Using `lspci` find user readable details of device specified by the
/// device and vendor id.
///
/// # Returns
///
/// On success, the device details string
/// None, if not found
fn get_pcie_dev_name(vendor_id: u16, device_id: u16) -> Option<String> {
    let res = Command::new("lspci")
        .arg("-nnn")
        .output()
        .map_err(|e| {
            error!("Failed to execute lspci: {}", e);
        })
        .ok()?;

    let lspci_output = String::from_utf8(res.stdout).ok()?;
    for line in lspci_output.lines() {
        if line.contains(&format!("[{:04x}:{:04x}]", vendor_id, device_id)) {
            debug!("Found device: {}", line);
            return Some(line.to_string());
        }
    }
    None
}

/// # Summary
///
/// Find devices on the PCIe bus that support DoE. Devices reported
/// by this function may not be SPDM supported.
///
/// # Returns
///
/// On success a list of PCIe DoE supported devices and their names
/// or None if no such devices exists
pub fn get_doe_supported_devs() -> Option<Vec<PcieDevInfo>> {
    let pacc = PciAccess::new()?;
    let mut doe_supported_dev: Vec<PcieDevInfo> = Vec::new();

    for device in pacc.devices() {
        if device.doe_offset().is_some() {
            // Behold, it has DoE support
            let vendor_id = device.vendor_id();
            let device_id = device.device_id();
            let dev_name = if let Some(name) = get_pcie_dev_name(vendor_id, device_id) {
                name
            } else {
                warn!("Device name not found for [{vendor_id:04x}:{device_id:04x}]");
                "Unnamed".to_string()
            };
            doe_supported_dev.push(PcieDevInfo {
                name: dev_name,
                vendor_id,
                device_id,
            });
        }
    }

    if doe_supported_dev.is_empty() {
        return None;
    }
    Some(doe_supported_dev)
}

/// # Summary
///
/// Probe that the PCIe device `[vid:dev_id]` exists and supports the
/// DOE capability.
///
/// # Parameter
///
/// * `vid`: PCIe Vendor ID
/// * `dev_id`: PCIe device ID
///
/// # Returns
///
/// * Ok(()): If the device exists and DOE is supported
/// * Err(()): On device not found or when DOE is unsupported
pub fn probe_doe_pci_dev(vid: u16, dev_id: u16) -> Result<(), ()> {
    let mut pacc = PciAccess::new().ok_or(())?;
    pacc.find_doe_device(vid, dev_id)?;
    Ok(())
}

/// # Summary
///
/// A helper function to wait until the PCIe DOE_STATUS_BUSY bit is cleared,
/// indicating the target device has transitioned out of it's BUSY state.
///
/// # Parameter
///
/// * `device`: The target device
/// * `doe_offset`: offset at which doe sits in the extended capability list
///
/// # Returns
///
/// OK(()) on success, indicating the device is no longer busy
/// Err(DoeStatusErr) if the device has set the Status::Err bit.
fn doe_wait_not_busy(device: PciDev, doe_offset: i32) -> Result<(), DoeStatus> {
    let mut doe_status = device.read_long(doe_offset + DOE_STATUS);

    while doe_status & DOE_STATUS_BUSY == DOE_STATUS_BUSY {
        if doe_status & DOE_STATUS_ERR == DOE_STATUS_ERR {
            error!("Device DOE status error");
            return Err(DoeStatus::DoeStatusErr);
        }
        doe_status = device.read_long(doe_offset + DOE_STATUS);
    }
    Ok(())
}

#[derive(PartialEq)]
enum DoeStatus {
    DoeStatusErr,
}

/// # Summary
///
/// A helper function to wait until the PCIe DOE_STATUS_DOR bit is set,
/// indicating the target device has data object ready to be read.
///
/// # Parameter
///
/// * `device`: The target device
/// * `doe_offset`: offset at which doe sits in the extended capability list
///
/// # Returns
///
/// OK(()) on success, host may attempt read the data from the target now.
/// Err(DoeStatusErr) if the device has set the Status::Err bit.
fn doe_wait_status_dor(device: PciDev, doe_offset: i32) -> Result<(), DoeStatus> {
    let mut doe_status = device.read_long(doe_offset + DOE_STATUS);

    // Wait for the data object ready to be true
    while doe_status & DOE_STATUS_DOR != DOE_STATUS_DOR {
        if doe_status & DOE_STATUS_ERR == DOE_STATUS_ERR {
            error!("Device DOE status error");
            return Err(DoeStatus::DoeStatusErr);
        }
        doe_status = device.read_long(doe_offset + DOE_STATUS);
    }
    Ok(())
}

/// # Summary
///
/// A helper function to issue DOE Abort
///
/// # Parameter
///
/// * `device`: The target device
/// * `doe_offset`: offset at which doe sits in the extended capability list
/// * `block_on_status_err`: block until DoE Status Error has  cleared
fn doe_issue_abort(device: PciDev, doe_offset: i32, block_on_status_err: bool) {
    let doe_control = device.read_long(doe_offset + DOE_CONTROL);
    warn!("Issuing DOE Control abort");
    device.write_long(doe_offset + DOE_CONTROL, doe_control | DOE_CONTROL_ABORT);

    if block_on_status_err {
        debug!("Waiting for DOE status error to clear");
        let mut doe_status = device.read_long(doe_offset + DOE_STATUS);
        while doe_status & DOE_STATUS_ERR == DOE_STATUS_ERR {
            doe_status = device.read_long(doe_offset + DOE_STATUS);
        }
    }
    debug!("DOE Status error Cleared");
}

/// # Summary
///
/// A helper function to retrieve the DOE version,
///
/// # Parameter
///
/// * `device`: The target device
/// * `doe_offset`: offset at which doe sits in the extended capability list
///
/// # Returns
///
/// The capability version
fn doe_capability_version(device: PciDev, doe_offset: i32) -> u8 {
    let doe_extended_cap = device.read_long(doe_offset);

    ((doe_extended_cap & 0xF0000) >> 16) as u8
}

//---------------------FOLLOWING CODE IS FOR TESTING--------------------------//

/// DOE Header
const DOE_HEADER1_OFST_VID: u32 = 0;
const DOE_HEADER1_OFST_TYPE: u32 = 15;

const DOE_HEADER2_OFST_LEN: u32 = 0;

/// Discovery Protocol
const DOE_DISC_OFST_SHIFT: u32 = 0;

// DOE Discovery Types
const PCI_VENDOR_ID_PCI_SIG: u32 = 0x01;
const PCI_DOE_PROTOCOL_DISCOVERY: u32 = 0x00;

// Masks for Discovery Response
const DOE_RESPONSE_VID_MASK: u32 = 0x0000_FFFF;
const DOE_RESPONSE_PROTOCOL_MASK: u32 = 0x00FF_0000;
const DOE_RESPONSE_NEXT_INDEX_MASK: u32 = 0xFF00_0000;
const DOE_RESPONSE_LEN_MASK: u32 = 0x0001_FFFF;
const DOE_RESPONSE_MAX_DO_LEN_MASK: u32 = 0x0003_FFFF;
const DOE_RESPONSE_ADD_INFO_MASK: u32 = 0xFFFC_0000;

// Shifts for Discovery Response
const DOE_RESPONSE_VID_SHIFT: u32 = 0;
const DOE_RESPONSE_PROTOCOL_SHIFT: u32 = 16;
const DOE_RESPONSE_NEXT_INDEX_SHIFT: u32 = 24;
const DOE_RESPONSE_ADD_INFO_SHIFT: u32 = 18;

// Masks for Discovery Request
const DOE_REQUEST_INDEX: u32 = 0x0000_00FF;
const DOE_REQUEST_VID_MASK: u32 = 0x0000_FFFF;
const DOE_REQUEST_PROTOCOL_MASK: u32 = 0x00FF_0000;
const DOE_REQUEST_LEN_MASK: u32 = 0x0001_FFFF;

const DOE_VERSION: u8 = 2;
const DOE_REQUEST_VERSION_MASK: u32 = 0x0000_FF00;
const DOE_REQUEST_VERSION_SHIFT: u32 = 8;

// Shifts for Discovery Request
const _DOE_REQUEST_VID_SHIFT: u32 = 0;
const DOE_REQUEST_PROTOCOL_SHIFT: u32 = 16;

#[repr(C)]
pub struct DoeDiscoveryPacket {
    header1: u32,
    /// Length field is 2 DW of header + length of payload in DW
    header2: u32,
    dw0: u32,
}

impl DoeDiscoveryPacket {
    pub fn as_array(&self) -> [u32; 3] {
        [self.header1, self.header2, self.dw0]
    }
}

pub struct DoeDiscoveryResponse(Vec<u32>);

impl fmt::Display for DoeDiscoveryResponse {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if !(self.0.len() == 3 || self.0.len() == 4) {
            return writeln!(f, "inner vector invalid");
        }
        let header1 = self.0[0];
        let header2 = self.0[1];
        let dw0 = self.0[2];

        writeln!(f, "{{")?;
        writeln!(
            f,
            "\tH1: [RSVD, DO_TYPE: {}, VID: {}]",
            (header1 & DOE_RESPONSE_PROTOCOL_MASK) >> DOE_RESPONSE_PROTOCOL_SHIFT,
            header1 & DOE_RESPONSE_VID_MASK
        )?;
        writeln!(f, "\tH2: [RSVD, LEN: {}]", header2 & DOE_RESPONSE_LEN_MASK)?;
        writeln!(
            f,
            "\tDISC_RESP: [NEXT_INDEX: {}, DO_PROT: {}, VID: {}]",
            (dw0 & DOE_RESPONSE_NEXT_INDEX_MASK) >> DOE_RESPONSE_NEXT_INDEX_SHIFT,
            (dw0 & DOE_RESPONSE_PROTOCOL_MASK) >> DOE_RESPONSE_PROTOCOL_SHIFT,
            dw0 & DOE_RESPONSE_VID_MASK
        )?;
        if self.0.len() == 4 {
            let dw1 = self.0[3];
            writeln!(
                f,
                "\tDISC_RESP: [ADDITIONAL_INFO: {}, MAX_DO_LEN: {}]",
                (dw1 & DOE_RESPONSE_ADD_INFO_MASK) >> DOE_RESPONSE_ADD_INFO_SHIFT,
                dw1 & DOE_RESPONSE_MAX_DO_LEN_MASK
            )?;
        }
        writeln!(f, "}}")
    }
}

impl fmt::Display for DoeDiscoveryPacket {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "{{")?;
        writeln!(
            f,
            "\tH1: [RSVD, DO_TYPE: {}, VID: {}]",
            (self.header1 & DOE_REQUEST_PROTOCOL_MASK) >> DOE_REQUEST_PROTOCOL_SHIFT,
            self.header1 & DOE_REQUEST_VID_MASK
        )?;
        writeln!(
            f,
            "\tH2: [RSVD, LEN: {}]",
            self.header2 & DOE_REQUEST_LEN_MASK
        )?;
        writeln!(
            f,
            "\tDISC_REQ: [RSVD, VERSION: {}, INDEX:{}]",
            (self.dw0 & DOE_REQUEST_VERSION_MASK) >> DOE_REQUEST_VERSION_SHIFT,
            self.dw0 & DOE_REQUEST_INDEX,
        )?;
        writeln!(f, "}}")
    }
}

/// Construct a discovery request packet for `doe_discovery_index`.
fn doe_discovery_packet(doe_version: u8, doe_discovery_index: u32) -> DoeDiscoveryPacket {
    if doe_version == DOE_VERSION {
        DoeDiscoveryPacket {
            header1: (PCI_DOE_PROTOCOL_DISCOVERY << DOE_HEADER1_OFST_TYPE)
                | (PCI_VENDOR_ID_PCI_SIG << DOE_HEADER1_OFST_VID),
            // We are sending 3DWs (inc 2 for header)
            header2: 3 << DOE_HEADER2_OFST_LEN,
            dw0: (doe_discovery_index << DOE_DISC_OFST_SHIFT)
                | ((DOE_VERSION as u32) << DOE_REQUEST_VERSION_SHIFT),
        }
    } else {
        DoeDiscoveryPacket {
            header1: (PCI_DOE_PROTOCOL_DISCOVERY << DOE_HEADER1_OFST_TYPE)
                | (PCI_VENDOR_ID_PCI_SIG << DOE_HEADER1_OFST_VID),
            // We are sending 3DWs (inc 2 for header)
            header2: 3 << DOE_HEADER2_OFST_LEN,
            dw0: doe_discovery_index << DOE_DISC_OFST_SHIFT,
        }
    }
}

/// Issue `packet` over the DOE mailbox and read the response.
fn doe_issue_discovery(
    device: PciDev,
    doe_offset: i32,
    packet: &DoeDiscoveryPacket,
) -> Result<DoeDiscoveryResponse, ()> {
    doe_wait_not_busy(device, doe_offset).map_err(|e| match e {
        DoeStatus::DoeStatusErr => {
            doe_issue_abort(device, doe_offset, true);
        }
    })?;

    info!("Discovery Request: {}", packet);
    for data in packet.as_array().iter() {
        device.write_long(doe_offset + DOE_WRITE_DATA_MAILBOX, *data);
    }

    // Set the DOE Go bit to indicate we are all done
    let doe_control = device.read_long(doe_offset + DOE_CONTROL);
    device.write_long(doe_offset + DOE_CONTROL, doe_control | DOE_CONTROL_GO);

    // Wait for a response
    doe_wait_status_dor(device, doe_offset).map_err(|e| match e {
        DoeStatus::DoeStatusErr => {
            doe_issue_abort(device, doe_offset, true);
        }
    })?;

    // Read and Print Response
    let mut recv = DoeDiscoveryResponse(Vec::new());

    let mut doe_status = device.read_long(doe_offset + DOE_STATUS);

    while doe_status & DOE_STATUS_DOR == DOE_STATUS_DOR {
        recv.0
            .push(device.read_long(doe_offset + DOE_READ_DATA_MAILBOX).to_le());
        // Clear the data by writing to the FIFO (note we can write anything)
        device.write_long(doe_offset + DOE_READ_DATA_MAILBOX, 0xDEADBEEF);
        doe_status = device.read_long(doe_offset + DOE_STATUS);
    }

    Ok(recv)
}

/// # Summary
///
/// Basic test case to issue a single DOE discovery request
///
/// # Returns
///
/// OK(()) on success
///
/// # Panics
///
/// Panics if test setup fails
/// Panics if the tests assertions fail
pub fn test_discovery_basic() -> Result<(), ()> {
    info!("--- Testing Discovery: Basic ---");
    let (vid, devid) = pcie_ids();
    let mut pacc = PciAccess::new().expect("Failed to setup PCI access");
    let (device, doe_offset) = pacc.find_doe_device(vid, devid).unwrap();
    let doe_version = doe_capability_version(device, doe_offset);
    let doe_discovery_index: u32 = 0;

    let discovery_packet = doe_discovery_packet(doe_version, doe_discovery_index);
    let recv = doe_issue_discovery(device, doe_offset, &discovery_packet)?;

    assert_eq!(
        recv.0.len(),
        3,
        "Response expected bytes mismatch, expected 12bytes got {}bytes",
        recv.0.len() * 4
    );
    info!("Discovery Response: {}", recv);
    info!("[OK]\n");
    Ok(())
}

/// # Summary
///
/// Test case to issue a continuous DOE discovery requests to probe all
/// discoverable objects. Checks for:
///     1. Discovery Support
///     2. CMA/SPDM Support
///     3. Secured CMA/SPDM Support
///
/// # Returns
///
/// OK(()) on success
///
/// # Panics
///
/// Panics if test setup fails
/// Panics if the tests assertions fail
pub fn test_discovery_all() -> Result<(), ()> {
    info!("--- Testing Discovery: All Discoverable objects ---");
    let (vid, devid) = pcie_ids();
    let mut pacc = PciAccess::new().expect("Failed to setup PCI access");
    let (device, doe_offset) = pacc.find_doe_device(vid, devid).unwrap();
    let doe_version = doe_capability_version(device, doe_offset);

    let mut doe_discovery_index: u32 = 0;

    loop {
        // We want to loop till we hit the end of discoverable objects on the
        // doe instance. Response `next_index` = 0 to indicate the final entry.
        let discovery_packet = doe_discovery_packet(doe_version, doe_discovery_index);
        let recv = doe_issue_discovery(device, doe_offset, &discovery_packet)?;

        // This is the 3rd dword which is the response data (see table 6-42)
        doe_discovery_index =
            (recv.0[2] & DOE_RESPONSE_NEXT_INDEX_MASK) >> DOE_RESPONSE_NEXT_INDEX_SHIFT;
        let vid = (recv.0[2] & DOE_RESPONSE_VID_MASK) >> DOE_RESPONSE_VID_SHIFT;

        match (recv.0[2] & DOE_RESPONSE_PROTOCOL_MASK) >> DOE_RESPONSE_PROTOCOL_SHIFT {
            0 => {
                info!("VID: {} - Discovery Support [OK]", vid);
                assert_eq!(
                    recv.0.len(),
                    3,
                    "Response expected bytes mismatch, expected 12bytes got {}bytes",
                    recv.0.len() * 4
                );
            }
            1 => {
                info!("VID: {} - CMA/SPDM Support [OK]", vid);
                assert!(
                    recv.0.len() == 3 || recv.0.len() == 4,
                    "Response expected bytes mismatch, expected 12 or 16bytes got {}bytes",
                    recv.0.len() * 4
                );
            }
            2 => {
                info!("VID: {} - Secured CMA/SPDM Support [OK]", vid);
                assert!(
                    recv.0.len() == 3 || recv.0.len() == 4,
                    "Response expected bytes mismatch, expected 12 or 16bytes got {}bytes",
                    recv.0.len() * 4
                );
            }
            _ => info!("Reserved/Unsupported by SPDM-Utils"),
        }
        // Print the receive buffer.
        info!("Discovery Response: {}", recv);

        if doe_discovery_index == 0 {
            info!("All discoverable objects found, finishing up...");
            break;
        }
    }

    info!("[OK]\n");
    Ok(())
}

/// # Summary
///
/// Tests that the doe instance properly handles a request with an invalid index
///
/// # Returns
///
/// OK(()) on success
///
/// # Panics
///
/// Panics if test setup fails
/// Panics if the tests assertions fail
pub fn test_discovery_error() -> Result<(), ()> {
    info!("--- Testing Discovery: Error Cases ---");
    let (vid, devid) = pcie_ids();
    let mut pacc = PciAccess::new().expect("Failed to setup PCI access");
    let (device, doe_offset) = pacc.find_doe_device(vid, devid).unwrap();
    let doe_version = doe_capability_version(device, doe_offset);

    // Note that this index is invalid
    let doe_discovery_index: u32 = 32;
    let discovery_packet = doe_discovery_packet(doe_version, doe_discovery_index);
    let recv = doe_issue_discovery(device, doe_offset, &discovery_packet)?;

    assert_eq!(
        recv.0.len(),
        3,
        "Response expected bytes mismatch, expected 12bytes got {}bytes",
        recv.0.len() * 4
    );
    // Expected vid = 0xffff, DOP == Next Index == Undefined
    assert_eq!(
        (recv.0[2] & DOE_RESPONSE_VID_MASK) >> DOE_RESPONSE_VID_SHIFT,
        0xffff,
        "DOE instance must return VID=0xFFFF on an invalid `index`"
    );

    info!("Discovery Response: {}", recv);
    info!("[OK]\n");
    Ok(())
}
