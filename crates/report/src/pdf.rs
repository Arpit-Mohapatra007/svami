//! A small, dependency-free, deterministic PDF writer: one built-in Helvetica
//! font, text laid out line by line across A4 pages. Enough to render the
//! fixed report format; it embeds no timestamp, so identical input gives
//! byte-identical output.

const PAGE_W: f64 = 595.0;
const PAGE_H: f64 = 842.0;
const MARGIN: f64 = 50.0;
const FONT_SIZE: f64 = 10.0;
const LEADING: f64 = 13.0;

/// Render pre-wrapped text lines into a multi-page PDF document.
pub fn render(lines: &[String]) -> Vec<u8> {
    let top = PAGE_H - MARGIN;
    let lines_per_page = ((PAGE_H - 2.0 * MARGIN) / LEADING) as usize;
    let pages: Vec<&[String]> = if lines.is_empty() {
        vec![&[]]
    } else {
        lines.chunks(lines_per_page.max(1)).collect()
    };

    // Object layout: 1 = catalog, 2 = pages, 3 = font, then per page a page
    // object and a content stream.
    let page_count = pages.len();
    let first_page_obj = 4;
    let mut objects: Vec<Vec<u8>> = Vec::new();

    // 1: catalog
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());

    // 2: pages
    let kids: Vec<String> = (0..page_count)
        .map(|i| format!("{} 0 R", first_page_obj + i * 2))
        .collect();
    objects.push(
        format!(
            "<< /Type /Pages /Count {} /Kids [{}] >>",
            page_count,
            kids.join(" ")
        )
        .into_bytes(),
    );

    // 3: font
    objects.push(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );

    // Pages + content streams.
    for (i, page_lines) in pages.iter().enumerate() {
        let page_obj = first_page_obj + i * 2;
        let content_obj = page_obj + 1;
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] \
                 /Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj} 0 R >>"
            )
            .into_bytes(),
        );
        let stream = content_stream(page_lines, top);
        let mut obj = format!("<< /Length {} >>\nstream\n", stream.len()).into_bytes();
        obj.extend_from_slice(&stream);
        obj.extend_from_slice(b"\nendstream");
        objects.push(obj);
    }

    assemble(&objects)
}

fn content_stream(lines: &[String], top: f64) -> Vec<u8> {
    let mut s = String::new();
    s.push_str("BT\n");
    s.push_str(&format!("/F1 {FONT_SIZE} Tf\n"));
    s.push_str(&format!("{LEADING} TL\n"));
    s.push_str(&format!("{MARGIN} {top} Td\n"));
    for (i, line) in lines.iter().enumerate() {
        if i == 0 {
            s.push_str(&format!("({}) Tj\n", escape(line)));
        } else {
            s.push_str(&format!("T* ({}) Tj\n", escape(line)));
        }
    }
    s.push_str("ET");
    s.into_bytes()
}

/// Escape the characters that are special inside a PDF literal string.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Write the body objects, the cross-reference table, and the trailer.
fn assemble(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_pos = out.len();
    let count = objects.len() + 1;
    out.extend_from_slice(format!("xref\n0 {count}\n").as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!("trailer\n<< /Size {count} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF")
            .as_bytes(),
    );
    out
}

/// Word-wrap a line to a character budget that fits the page width at the
/// chosen font size (approximate, proportional font).
pub fn wrap(text: &str, max_chars: usize) -> Vec<String> {
    if text.is_empty() {
        return vec![String::new()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split(' ') {
        if !current.is_empty() && current.len() + 1 + word.len() > max_chars {
            lines.push(std::mem::take(&mut current));
        }
        if word.len() > max_chars {
            // Hard-break a very long token (e.g. a hex dump run).
            for chunk in word.as_bytes().chunks(max_chars) {
                if !current.is_empty() {
                    lines.push(std::mem::take(&mut current));
                }
                lines.push(String::from_utf8_lossy(chunk).into_owned());
            }
            continue;
        }
        if current.is_empty() {
            current = word.to_string();
        } else {
            current.push(' ');
            current.push_str(word);
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_pdf_header_and_trailer() {
        let pdf = render(&["hello".into(), "world".into()]);
        assert!(pdf.starts_with(b"%PDF-1.4"));
        assert!(pdf.ends_with(b"%%EOF"));
        assert!(pdf.windows(5).any(|w| w == b"/Root"));
    }

    #[test]
    fn escape_neutralizes_parens() {
        assert_eq!(escape("a(b)c\\d"), "a\\(b\\)c\\\\d");
    }

    #[test]
    fn wrap_breaks_long_tokens() {
        let w = wrap(&"x".repeat(250), 90);
        assert!(w.iter().all(|l| l.len() <= 90));
    }
}
