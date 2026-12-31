"""
DETRA protection report: turns the event log into a PDF.

Uses only the standard library, so DETRA keeps zero dependencies.
"""

import textwrap
from collections import Counter
from datetime import datetime

from .events import read_events

RULES = {
    "shield": "File is on your shield list",
    "resource": "Outside what this task may access",
    "symlink": "Path led somewhere it was not allowed",
    "tool": "Tool not allowed for this task",
    "args": "Unexpected or malformed arguments",
    "risk": "Too risky for this task",
    "size": "Write was too large",
    "budget": "Task used up its limit",
    "revoked": "Access had been withdrawn",
    "expiry": "Permission had expired",
    "recipient": "Recipient was not approved",
}
ACTIONS = {"read": "Tried to read", "write": "Tried to write", "hosts": "Tried to contact",
           "send": "Tried to send to"}

WIDTH = 82          # characters per line in 10pt Courier
LINES_PER_PAGE = 52


def _lines(events, since):
    """The report as (font, text) lines."""
    out = []

    def add(text="", bold=False, indent=""):
        clean = "".join(c if c.isprintable() else "?" for c in text)
        for part in textwrap.wrap(clean, WIDTH, subsequent_indent=indent + "  ",
                                  initial_indent=indent) or [""]:
            out.append(("F2" if bold else "F1", part))

    add("DETRA PROTECTION REPORT", bold=True)
    add("Generated " + datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"))
    add("Covering  " + (f"{since} onwards" if since else "the whole log"))
    add()
    add(f"DETRA blocked {len(events)} request(s).", bold=True)
    add("A blocked request broke a rule. It may be an attack, or a mistake by the agent.")
    if not events:
        return out

    add()
    add("WHY THEY WERE BLOCKED", bold=True)
    for rule, n in Counter(e.get("rule") for e in events).most_common():
        add(f"{n:5}  {RULES.get(rule, rule)}")

    add()
    add("TIMELINE", bold=True)
    for i, e in enumerate(events, 1):
        add()
        add(f"#{i}  {e['time'].replace('T', '  ')}", bold=True)
        verb = ACTIONS.get(e.get("action"), "Tried to use")
        add(f"{verb}: {e.get('target') or e.get('tool')}", indent="    ")
        add(f"Tool: {e.get('tool')}    Task: {e.get('task')}", indent="    ")
        add(f"Blocked because: {RULES.get(e.get('rule'), e.get('rule'))}", indent="    ")
        add(f"Detail: {e.get('reason')}", indent="    ")
    return out


def _pdf(lines):
    """Build a minimal multi-page A4 PDF."""
    pages = [lines[i:i + LINES_PER_PAGE] for i in range(0, len(lines), LINES_PER_PAGE)]
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b""]
    for font in (b"Courier", b"Courier-Bold"):
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /" + font +
                       b" /Encoding /WinAnsiEncoding >>")
    kids = []
    for number, page in enumerate(pages, 1):
        rows = [(f, t, 790 - 14 * i) for i, (f, t) in enumerate(page)]
        rows.append(("F1", f"Page {number} of {len(pages)}", 30))
        stream = b""
        for font, text, y in rows:
            raw = text.encode("cp1252", "replace")
            raw = raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
            stream += b"BT /%s 10 Tf 50 %d Td (%s) Tj ET\n" % (font.encode(), y, raw)
        page_id = len(objects) + 1
        kids.append(page_id)
        objects.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                       b"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                       b"/Contents %d 0 R >>" % (page_id + 1))
        objects.append(b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream))
    refs = b" ".join(b"%d 0 R" % k for k in kids)
    objects[1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (refs, len(kids))

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (i, body)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref)
    return bytes(out)


def write_report(output, since=None):
    """Write the PDF to `output`. Returns the number of blocked requests in it."""
    events = read_events(since)
    with open(output, "wb") as f:
        f.write(_pdf(_lines(events, since)))
    return len(events)
