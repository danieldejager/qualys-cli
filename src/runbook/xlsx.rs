//! Write the workbook model with rust_xlsxwriter.

use super::conf::{parse_colour, Programme};
use super::sheet::{guard, Sheet, St, V};
use rust_xlsxwriter::{Color, Format, FormatBorder, Formula, Workbook};
use std::collections::HashMap;

fn rgb(s: &str) -> Color {
    Color::RGB(parse_colour(s).unwrap_or(0))
}

fn format_for(st: St, p: &Programme) -> Format {
    let pal = &p.palette;
    let f = &p.fonts;
    let body = || {
        Format::new()
            .set_font_name(&f.body)
            .set_font_size(10)
            .set_text_wrap()
    };
    let cell = || {
        body()
            .set_border(FormatBorder::Thin)
            .set_border_color(Color::RGB(0xBFBFBF))
    };
    match st {
        St::Title => Format::new()
            .set_font_name(&f.heading1)
            .set_font_size(14)
            .set_bold()
            .set_font_color(Color::White)
            .set_background_color(rgb(&pal.title)),
        St::Subtitle => Format::new()
            .set_font_name(&f.body)
            .set_font_size(9)
            .set_font_color(rgb(&pal.subtitle_text))
            .set_background_color(rgb(&pal.title)),
        St::Header => body()
            .set_bold()
            .set_font_color(Color::White)
            .set_background_color(rgb(&pal.title))
            .set_border(FormatBorder::Thin)
            .set_border_color(Color::RGB(0xBFBFBF)),
        St::Body => cell(),
        St::Bold => cell().set_bold(),
        St::Italic => cell().set_italic(),
        St::Section => Format::new()
            .set_font_name(&f.heading2)
            .set_font_size(12)
            .set_bold()
            .set_font_color(Color::RGB(0x1F3864)),
        St::Callout => body().set_bold().set_background_color(rgb(&pal.callout)),
        St::Sev(n) => {
            let fill = match n {
                5 => &pal.sev5,
                4 => &pal.sev4,
                _ => &pal.sev3,
            };
            let text = if n >= 4 { Color::White } else { Color::Black };
            cell()
                .set_bold()
                .set_background_color(rgb(fill))
                .set_font_color(text)
        }
        St::Command => Format::new()
            .set_font_name(&f.command)
            .set_font_size(9)
            .set_font_color(rgb(&pal.command_text))
            .set_background_color(rgb(&pal.command_fill))
            .set_text_wrap()
            .set_border(FormatBorder::Thin)
            .set_border_color(Color::RGB(0xBFBFBF)),
        St::Parent => cell().set_bold().set_background_color(rgb(&pal.stripe)),
        St::Total => cell().set_bold(),
        St::Pct => cell().set_num_format("0.0%"),
        St::TotalPct => cell().set_bold().set_num_format("0.0%"),
    }
}

/// Render the sheets to xlsx bytes.
pub fn render(sheets: &[Sheet], p: &Programme) -> Result<Vec<u8>, String> {
    let err = |e: rust_xlsxwriter::XlsxError| format!("could not build the workbook: {e}");
    let mut wb = Workbook::new();
    let mut formats: HashMap<St, Format> = HashMap::new();
    for s in sheets {
        let ws = wb.add_worksheet();
        ws.set_name(&s.name).map_err(err)?;
        for (i, w) in s.widths.iter().enumerate() {
            ws.set_column_width(i as u16, *w).map_err(err)?;
        }
        let merged_tl: Vec<(u32, u16)> = s.merges.iter().map(|m| (m.0, m.1)).collect();
        for c in &s.cells {
            let fmt = formats
                .entry(c.st)
                .or_insert_with(|| format_for(c.st, p))
                .clone();
            if merged_tl.contains(&(c.r, c.c)) {
                continue;
            }
            match &c.v {
                V::S(t) => {
                    ws.write_string_with_format(c.r, c.c, guard(t), &fmt)
                        .map_err(err)?;
                }
                V::N(n) => {
                    ws.write_number_with_format(c.r, c.c, *n, &fmt)
                        .map_err(err)?;
                }
                V::F(f, cached) => {
                    let formula = Formula::new(f).set_result(cached.to_string());
                    ws.write_formula_with_format(c.r, c.c, formula, &fmt)
                        .map_err(err)?;
                }
            }
        }
        for m in &s.merges {
            let (text, st) = s
                .cell(m.0, m.1)
                .map(|c| match &c.v {
                    V::S(t) => (t.clone(), c.st),
                    _ => (String::new(), c.st),
                })
                .unwrap_or((String::new(), St::Body));
            let fmt = formats
                .entry(st)
                .or_insert_with(|| format_for(st, p))
                .clone();
            ws.merge_range(m.0, m.1, m.2, m.3, &guard(&text), &fmt)
                .map_err(err)?;
        }
        if let Some((r, c)) = s.freeze {
            ws.set_freeze_panes(r, c).map_err(err)?;
        }
        if let Some((r1, c1, r2, c2)) = s.autofilter {
            ws.autofilter(r1, c1, r2, c2).map_err(err)?;
        }
        // Outline: each run of consecutive child rows becomes one group.
        let mut i = 0;
        if !s.outline.is_empty() {
            ws.group_symbols_above(true);
        }
        while i < s.outline.len() {
            let start = s.outline[i];
            let mut end = start;
            while i + 1 < s.outline.len() && s.outline[i + 1] == end + 1 {
                i += 1;
                end += 1;
            }
            ws.group_rows_collapsed(start, end).map_err(err)?;
            i += 1;
        }
        if s.landscape {
            ws.set_landscape();
        }
        if s.fit_width {
            ws.set_print_fit_to_pages(1, 0);
        }
        ws.set_screen_gridlines(false);
        ws.set_tab_color(Color::RGB(s.tab_color));
        ws.set_footer(&s.footer);
    }
    wb.save_to_buffer().map_err(err)
}
