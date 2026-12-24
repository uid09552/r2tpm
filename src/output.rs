//! Output helpers. Primary data -> stdout, messaging -> stderr.
//! No colour/animation unless the stream is a TTY (guideline: Output).

use crate::error::Result;
use crate::json::Json;
use std::io::Write;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Human,
    Plain,
    Json,
}

pub struct Output {
    pub format: Format,
    pub debug: bool,
    pub quiet: bool,
}

impl Output {
    pub fn new(json: bool, plain: bool, quiet: bool, debug: bool) -> Self {
        let format = if json {
            Format::Json
        } else if plain {
            Format::Plain
        } else {
            Format::Human
        };
        Output {
            format,
            debug,
            quiet,
        }
    }

    /// Informational message for humans (stderr, suppressed by --quiet).
    pub fn info(&self, msg: &str) {
        if !self.quiet {
            eprintln!("{msg}");
        }
    }

    pub fn debug(&self, msg: &str) {
        if self.debug {
            eprintln!("debug: {msg}");
        }
    }

    /// List output: aligned table (human), tab-separated rows (plain), {"items":[…]} (json).
    pub fn table(&self, headers: &[&str], rows: &[Vec<String>]) {
        match self.format {
            Format::Json => {
                let items = rows
                    .iter()
                    .map(|r| {
                        Json::Obj(
                            headers
                                .iter()
                                .zip(r)
                                .map(|(h, v)| (h.to_string(), Json::s(v.clone())))
                                .collect(),
                        )
                    })
                    .collect();
                println!(
                    "{}",
                    Json::Obj(vec![("items".into(), Json::Arr(items))]).pretty()
                );
            }
            Format::Plain => rows.iter().for_each(|r| println!("{}", r.join("\t"))),
            Format::Human => {
                if rows.is_empty() {
                    eprintln!("(none)");
                    return;
                }
                let w: Vec<usize> = (0..headers.len())
                    .map(|i| {
                        rows.iter()
                            .map(|r| r[i].chars().count())
                            .chain([headers[i].len()])
                            .max()
                            .unwrap()
                    })
                    .collect();
                let line = |cells: Vec<&str>| {
                    let s: Vec<String> = cells
                        .iter()
                        .enumerate()
                        .map(|(i, c)| {
                            if i + 1 < cells.len() {
                                format!("{c:<w$}", w = w[i])
                            } else {
                                c.to_string()
                            }
                        })
                        .collect();
                    println!("{}", s.join("  "));
                };
                line(headers.to_vec());
                rows.iter()
                    .for_each(|r| line(r.iter().map(String::as_str).collect()));
            }
        }
    }

    /// Single record: `key: value` (human), `key\tvalue` (plain), object (json).
    pub fn kv(&self, items: &[(&str, Json)]) {
        match self.format {
            Format::Json => {
                let o = items
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.clone()))
                    .collect();
                println!("{}", Json::Obj(o).pretty());
            }
            Format::Plain => items
                .iter()
                .for_each(|(k, v)| println!("{k}\t{}", v.text())),
            Format::Human => {
                let w = items.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
                items.iter().for_each(|(k, v)| {
                    println!("{:<w$}  {}", format!("{k}:"), v.text(), w = w + 1)
                });
            }
        }
    }
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Write bytes to a file ('-' = stdout). Files are created with mode 0600 on Unix.
pub fn write_output(path: &str, data: &[u8]) -> Result<()> {
    if path == "-" {
        let mut o = std::io::stdout().lock();
        o.write_all(data)?;
        o.flush()?;
        return Ok(());
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)?.write_all(data)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn hex_encodes() {
        assert_eq!(super::hex(&[0x00, 0xab, 0xff]), "00abff");
    }
}
