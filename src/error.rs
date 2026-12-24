//! Error type and process exit codes. Exit codes are part of the public
//! interface (see docs/specification.md) and must stay stable.

use std::fmt;

#[derive(Debug)]
pub enum Error {
    /// Bad value that clap could not validate (e.g. malformed handle).
    Usage(String),
    /// TPM device missing or not accessible.
    Device(String),
    /// TPM returned a non-zero response code.
    Tpm {
        rc: u32,
        context: &'static str,
    },
    /// Requested object (handle, NV index, cert) does not exist.
    NotFound(String),
    /// Malformed data received from the TPM or from a file.
    Protocol(String),
    /// User declined, or a confirmation was required but could not be asked.
    Refused(String),
    /// License is genuine and bound here, but its runtime or calendar period is used up.
    Expired(String),
    /// License state cannot be trusted right now (unsafe clock, epoch change, incomplete recovery).
    Restricted(String),
    Io(std::io::Error),
}

impl Error {
    pub fn exit_code(&self) -> u8 {
        match self {
            Error::Usage(_) => 2,
            Error::Device(_) => 3,
            Error::Tpm { .. } | Error::Protocol(_) => 4,
            Error::NotFound(_) => 5,
            Error::Refused(_) => 7,
            Error::Expired(_) => 8,
            Error::Restricted(_) => 9,
            Error::Io(_) => 1,
        }
    }

    /// One actionable line telling the user what to do next, if we know.
    pub fn hint(&self) -> Option<&'static str> {
        match self {
            Error::Device(_) => Some(
                "check that a TPM exists (ls /dev/tpm*), that you are in the 'tss' group, or pass --device",
            ),
            Error::Tpm { rc, .. }
                if matches!(
                    crate::tpm::types::rc_name(*rc),
                    Some("TPM_RC_AUTH_FAIL" | "TPM_RC_BAD_AUTH")
                ) =>
            {
                Some("wrong password: pass the right one with an --auth-file option")
            }
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(m)
            | Error::Refused(m)
            | Error::Expired(m)
            | Error::Restricted(m)
            | Error::Device(m)
            | Error::NotFound(m)
            | Error::Protocol(m) => f.write_str(m),
            Error::Tpm { rc, context } => match crate::tpm::types::rc_name(*rc) {
                Some(n) => write!(f, "TPM returned {n} (0x{rc:08x}) during {context}"),
                None => write!(f, "TPM returned error 0x{rc:08x} during {context}"),
            },
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
