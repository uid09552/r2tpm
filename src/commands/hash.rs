use super::Ctx;
use super::util::read_input;
use crate::cli::HashArgs;
use crate::error::Result;
use crate::json::Json;
use crate::output::{Format, hex};
use crate::tpm::keys::hash;
use crate::tpm::types::parse_hash;

pub fn run(ctx: &Ctx, a: &HashArgs) -> Result<()> {
    let alg = parse_hash(&a.alg)?;
    let data = read_input(&a.input)?;
    let mut t = ctx.transport()?;
    let d = hex(&hash(&mut *t, alg, &data)?);
    match ctx.out.format {
        Format::Human | Format::Plain => println!("{d}"),
        Format::Json => ctx.out.kv(&[
            ("alg", Json::s(a.alg.to_lowercase())),
            ("digest", Json::s(d)),
        ]),
    }
    Ok(())
}
