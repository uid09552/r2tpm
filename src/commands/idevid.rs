use super::Ctx;
use super::identity::{self, Scope};
use crate::cli::IdevidCmd;
use crate::error::Result;

/// Best-effort ranges for IDevID/IAK objects; exact assignments are not yet
/// verified against the TCG spec (docs/features.md).
pub(super) fn scope() -> Scope {
    Scope {
        name: "IDevID",
        handles: 0x8102_0000..=0x8102_FFFF,
        nv: super::cert::IDEVID_NV,
    }
}

pub fn run(ctx: &Ctx, cmd: &IdevidCmd) -> Result<()> {
    match cmd {
        IdevidCmd::List => identity::list(ctx, &scope()),
        IdevidCmd::Show(h) => identity::show(ctx, &scope(), h.handle.as_deref()),
    }
}
