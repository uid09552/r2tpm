//! Linux character-device transport (/dev/tpmrm0 preferred, /dev/tpm0 fallback).

use super::Transport;
use crate::error::{Error, Result};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

pub const DEFAULT_DEVICES: [&str; 2] = ["/dev/tpmrm0", "/dev/tpm0"];
/// Maximum TPM response we accept (Linux TPM_BUFSIZE is 4096).
const MAX_RESPONSE: usize = 4096;

pub struct DeviceTransport {
    file: File,
}

impl DeviceTransport {
    pub fn open(path: Option<&str>) -> Result<Self> {
        let candidates: Vec<&str> = match path {
            Some(p) => vec![p],
            None => DEFAULT_DEVICES.to_vec(),
        };
        let mut errors = Vec::new();
        for p in &candidates {
            match OpenOptions::new().read(true).write(true).open(p) {
                Ok(file) => return Ok(DeviceTransport { file }),
                Err(e) => errors.push(format!("{p}: {e}")),
            }
        }
        Err(Error::Device(format!(
            "cannot open a TPM device ({})",
            errors.join("; ")
        )))
    }
}

impl Transport for DeviceTransport {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        self.file.write_all(command)?;
        let mut buf = vec![0u8; MAX_RESPONSE];
        let n = self.file.read(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
}
