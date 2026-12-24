use super::Ctx;
use crate::cli::RandomArgs;
use crate::error::{Error, Result};
use crate::json::Json;
use crate::output::{Format, hex, write_output};
use crate::tpm::command::get_random;

pub fn run(ctx: &Ctx, args: &RandomArgs) -> Result<()> {
    if args.bytes == 0 || args.bytes > 1 << 20 {
        return Err(Error::Usage("--bytes must be between 1 and 1048576".into()));
    }
    let mut tpm = ctx.transport()?;
    let data = get_random(&mut *tpm, args.bytes)?;

    match args.output.as_deref() {
        Some(path) => {
            write_output(path, &data)?;
            if path != "-" {
                ctx.out
                    .info(&format!("wrote {} bytes to {path}", data.len()));
            }
        }
        None if ctx.out.format == Format::Json => ctx.out.kv(&[("random", Json::s(hex(&data)))]),
        None => println!("{}", hex(&data)),
    }
    Ok(())
}
