#!/usr/bin/env python3
"""AFL++/QEMU baseline PDF: this tool's own measured numbers only, for the
candidates named on the command line. No comparison, no other tool's data,
no mention of anything but AFL++/QEMU and the candidates it fuzzed.

Same template style as the rest of this directory: A4, 10pt Helvetica, no
external PDF dependency, paginated.

usage: make_baseline_pdf.py <out.pdf> <image_name> <afl_results_tsv>
"""
import sys

PAGE_W, PAGE_H, MARGIN, FONT_SIZE, LEADING = 595.0, 842.0, 50.0, 10.0, 13.0
LINES_PER_PAGE = int((PAGE_H - 2 * MARGIN) / LEADING)
MAX_CHARS = 90


def wrap(text, max_chars=MAX_CHARS):
    if not text:
        return [""]
    lines = []
    current = ""
    for word in text.split(" "):
        if current and len(current) + 1 + len(word) > max_chars:
            lines.append(current)
            current = ""
        if len(word) > max_chars:
            for i in range(0, len(word), max_chars):
                if current:
                    lines.append(current)
                    current = ""
                lines.append(word[i : i + max_chars])
            continue
        current = word if not current else current + " " + word
    if current:
        lines.append(current)
    return lines or [""]


def esc(s):
    out = []
    for ch in s:
        if ch in "(\\)":
            out.append("\\" + ch)
        elif ord(ch) < 0x20 or ord(ch) > 0x7E:
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def content_stream(lines):
    top = PAGE_H - MARGIN
    s = ["BT", f"/F1 {FONT_SIZE:g} Tf", f"{LEADING:g} TL", f"{MARGIN:g} {top:g} Td"]
    for i, line in enumerate(lines):
        if i == 0:
            s.append(f"({esc(line)}) Tj")
        else:
            s.append(f"T* ({esc(line)}) Tj")
    s.append("ET")
    return "\n".join(s).encode("latin-1")


def parse_afl_results(path):
    """Each candidate is either a key:value block terminated by a lone '---'
    line, or a 2-field 'name\tskip: <reason>' line."""
    out = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        block = {}
        for raw in f:
            line = raw.rstrip("\n")
            if not line:
                continue
            if "\t" in line and line.split("\t", 1)[1].startswith("skip:"):
                name, rest = line.split("\t", 1)
                out[name] = {"skip": rest}
                continue
            if line == "---":
                if "name" in block:
                    out[block["name"]] = block
                block = {}
                continue
            if ": " in line:
                k, v = line.split(": ", 1)
                block[k] = v
    return out


def main():
    out_path, image_name, afl_tsv = sys.argv[1:4]

    afl = parse_afl_results(afl_tsv)

    all_lines = []

    def add(text=""):
        all_lines.extend(wrap(text))

    add("AFL++/QEMU baseline")
    add(f"Firmware: {image_name}")
    add()
    add("=== Per-candidate ===")
    for name, a in afl.items():
        add(f"=== {name} ===")
        if "skip" in a:
            add(f"  {a['skip']}")
        else:
            add(f"  throughput: {a.get('throughput_execs_per_sec', '?')} execs/sec")
            add(f"  coverage per CPU-hour: {a.get('coverage_per_cpu_hour', '?')} edges/hr")
            add(f"  confirmed findings: {a.get('confirmed_findings', '?')}")
            add(f"  peak memory: {a.get('peak_memory_mb', '?')} MB")
        add()

    pages = [all_lines[i : i + LINES_PER_PAGE] for i in range(0, len(all_lines), LINES_PER_PAGE)] or [[]]

    objects = []
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    first_page_obj = 4
    kids = " ".join(f"{first_page_obj + i * 2} 0 R" for i in range(len(pages)))
    objects.append(f"<< /Type /Pages /Count {len(pages)} /Kids [{kids}] >>".encode("latin-1"))
    objects.append(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    )
    for page_lines in pages:
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:g} {PAGE_H:g}] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {len(objects) + 2} 0 R >>"
            .encode("latin-1")
        )
        stream = content_stream(page_lines)
        objects.append(
            f"<< /Length {len(stream)} >>\nstream\n".encode("latin-1") + stream + b"\nendstream"
        )

    pdf = b"%PDF-1.4\n"
    offsets = []
    for i, body in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf += f"{i} 0 obj\n".encode("latin-1") + body + b"\nendobj\n"
    xref_pos = len(pdf)
    count = len(objects) + 1
    pdf += f"xref\n0 {count}\n".encode("latin-1") + b"0000000000 65535 f \n"
    for off in offsets:
        pdf += f"{off:010d} 00000 n \n".encode("latin-1")
    pdf += f"trailer\n<< /Size {count} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF".encode("latin-1")

    with open(out_path, "wb") as f:
        f.write(pdf)
    print(f"wrote {out_path} ({len(pdf)} bytes, {len(pages)} page(s))")


if __name__ == "__main__":
    main()
