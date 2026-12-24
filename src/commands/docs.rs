use super::Ctx;
use crate::cli::DocsArgs;
use crate::docs::{self, Kind, Style};
use crate::error::{Error, Result};
use crate::output::Format;
use std::io::IsTerminal;

fn style() -> Style {
    let width = std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse::<usize>().ok())
        .unwrap_or(80)
        .clamp(60, 100);
    let color_ok = std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
        && std::env::var("TERM").is_ok_and(|t| t != "dumb");
    Style {
        width,
        bold: color_ok,
    }
}

pub fn run(ctx: &Ctx, a: &DocsArgs) -> Result<()> {
    if let Some(dir) = &a.man_dir {
        let pages = docs::write_man_pages(std::path::Path::new(dir))?;
        ctx.out
            .info(&format!("wrote {} man pages to {dir}", pages.len()));
        return Ok(());
    }
    let Some(name) = &a.topic else {
        if a.man {
            print!("{}", docs::render_man_main());
        } else if ctx.out.format == Format::Human {
            print!("{}", docs::render_index(&style()));
        } else {
            let rows: Vec<Vec<String>> = docs::TOPICS
                .iter()
                .map(|t| {
                    vec![
                        t.name.into(),
                        if t.kind == Kind::Command {
                            "command"
                        } else {
                            "concept"
                        }
                        .into(),
                        t.summary.into(),
                    ]
                })
                .collect();
            ctx.out.table(&["topic", "kind", "summary"], &rows);
        }
        return Ok(());
    };
    let Some(topic) = docs::find(name) else {
        let s = docs::suggest(name);
        let hint = if s.is_empty() {
            "run `r2tpm docs` to list topics".to_string()
        } else {
            format!("did you mean: {}?", s.join(", "))
        };
        return Err(Error::Usage(format!(
            "no documentation topic '{name}'; {hint}"
        )));
    };
    if a.man {
        print!("{}", docs::render_man(topic));
    } else {
        print!("{}", docs::render_text(topic, &style()));
    }
    Ok(())
}
