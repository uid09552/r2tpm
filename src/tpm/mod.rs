//! Pure-Rust TPM 2.0 layer: transport + marshalling + typed commands.
//! No C library (tss2-*) is linked. See docs/architecture.md.

pub mod command;
#[cfg(unix)]
pub mod device;
#[cfg(test)]
pub mod fake;
pub mod keys;
pub mod marshal;
pub mod public;
pub mod sig;
#[cfg(windows)]
pub mod tbs;
pub mod tcp;
pub mod types;

#[cfg(unix)]
pub use device::DeviceTransport;
#[cfg(windows)]
pub use tbs::DeviceTransport;

use crate::error::Result;

/// A byte-level channel to a TPM. Implemented by the Linux device node and
/// by in-memory mocks in tests.
pub trait Transport {
    /// Send one complete command buffer, return one complete response buffer.
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>>;
}
