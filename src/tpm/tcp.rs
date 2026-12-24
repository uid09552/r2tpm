//! TCP transport for TPM simulators (swtpm `--server type=tcp`). Raw TPM command stream.
//! Selected with `--device tcp:HOST:PORT`.

use super::Transport;
use crate::error::{Error, Result};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub struct TcpTransport {
    stream: TcpStream,
}

impl TcpTransport {
    pub fn open(addr: &str) -> Result<Self> {
        let stream = TcpStream::connect(addr)
            .map_err(|e| Error::Device(format!("cannot connect to TPM at {addr}: {e}")))?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        Ok(TcpTransport { stream })
    }
}

impl Transport for TcpTransport {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        self.stream.write_all(command)?;
        let mut resp = vec![0u8; 10];
        self.stream.read_exact(&mut resp)?;
        let size = u32::from_be_bytes(resp[2..6].try_into().unwrap()) as usize;
        if !(10..=8192).contains(&size) {
            return Err(Error::Protocol("implausible response size from TPM".into()));
        }
        resp.resize(size, 0);
        self.stream.read_exact(&mut resp[10..])?;
        Ok(resp)
    }
}
