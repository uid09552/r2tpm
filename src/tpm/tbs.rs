//! Windows transport via TPM Base Services (tbs.dll). Hand-written FFI, no crates.

use super::Transport;
use crate::error::{Error, Result};

type Handle = *mut core::ffi::c_void;

#[repr(C)]
struct ContextParams2 {
    version: u32,
    /// bit0 requestRaw, bit1 includeTpm12, bit2 includeTpm20
    flags: u32,
}

#[link(name = "tbs")]
unsafe extern "system" {
    fn Tbsi_Context_Create(params: *const ContextParams2, ctx: *mut Handle) -> u32;
    fn Tbsip_Context_Close(ctx: Handle) -> u32;
    fn Tbsip_Submit_Command(
        ctx: Handle,
        locality: u32,
        priority: u32,
        cmd: *const u8,
        cmd_len: u32,
        resp: *mut u8,
        resp_len: *mut u32,
    ) -> u32;
}

const TBS_CONTEXT_VERSION_TWO: u32 = 2;
const INCLUDE_TPM20: u32 = 1 << 2;
const LOCALITY_ZERO: u32 = 0;
const PRIORITY_NORMAL: u32 = 200;
const MAX_RESPONSE: usize = 4096;

pub struct DeviceTransport {
    ctx: Handle,
}

impl DeviceTransport {
    pub fn open(path: Option<&str>) -> Result<Self> {
        if path.is_some() {
            return Err(Error::Usage(
                "--device is not supported on Windows (TBS is used)".into(),
            ));
        }
        let params = ContextParams2 {
            version: TBS_CONTEXT_VERSION_TWO,
            flags: INCLUDE_TPM20,
        };
        let mut ctx: Handle = core::ptr::null_mut();
        // SAFETY: pointers are valid for the duration of the call.
        let rc = unsafe { Tbsi_Context_Create(&params, &mut ctx) };
        if rc != 0 {
            return Err(Error::Device(format!(
                "cannot open TPM Base Services (TBS error 0x{rc:08x})"
            )));
        }
        Ok(DeviceTransport { ctx })
    }
}

impl Transport for DeviceTransport {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; MAX_RESPONSE];
        let mut len = MAX_RESPONSE as u32;
        // SAFETY: buffers are valid and lengths match.
        let rc = unsafe {
            Tbsip_Submit_Command(
                self.ctx,
                LOCALITY_ZERO,
                PRIORITY_NORMAL,
                command.as_ptr(),
                command.len() as u32,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(Error::Device(format!(
                "TBS submit failed (error 0x{rc:08x})"
            )));
        }
        buf.truncate(len as usize);
        Ok(buf)
    }
}

impl Drop for DeviceTransport {
    fn drop(&mut self) {
        // SAFETY: ctx was created by Tbsi_Context_Create.
        unsafe { Tbsip_Context_Close(self.ctx) };
    }
}
