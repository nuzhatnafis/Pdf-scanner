"""
pdf_scan.py - static malware check for PDF files.

Looks inside a PDF (including compressed streams) for the features that
malicious PDFs rely on: embedded JavaScript, auto-run actions, launch
commands, embedded executables, obfuscation, and disguised file types.
Optionally looks up the file's hash on VirusTotal (hash only - the file is
never uploaded).

Usage:
  python pdf_scan.py file1.pdf [file2.pdf ...]     scan files
  python pdf_scan.py ~/Downloads                    scan every PDF in a folder
  python pdf_scan.py --watch [~/Downloads]          scan new PDFs as they arrive
  options: --json  --vt  --quarantine DIR  --verbose

Exit codes: 0 = no red flags, 1 = suspicious, 2 = likely malicious, 3 = error.

NOTE: This is a heuristic, static scanner. "No red flags" lowers the risk but
is not a guarantee; a "suspicious" result is a reason to open the file in a
sandbox / browser viewer instead of a full PDF reader, not proof of malware.
"""

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import sys
import time
import urllib.error
import urllib.request
import zlib

# --------------------------------------------------------------------------
# Rules: (pdf name keyword, weight, explanation)
# --------------------------------------------------------------------------
KEYWORD_RULES = [
    ("/JavaScript",    4, "Contains JavaScript"),
    ("/JS",            4, "Contains JavaScript"),
    ("/Launch",        6, "Can launch external programs or commands"),
    ("/EmbeddedFile",  3, "Has embedded (attached) files"),
    ("/OpenAction",    2, "Runs an action automatically when opened"),
    ("/AA",            2, "Has additional automatic actions (on page open, etc.)"),
    ("/RichMedia",     3, "Contains rich media (Flash/video) - a historic exploit vector"),
    ("/XFA",           2, "Uses XFA forms - can carry scripts"),
    ("/SubmitForm",    2, "Can send form data to a remote server"),
    ("/ImportData",    2, "Can import external data"),
    ("/GoToR",         1, "Links to another (remote) document"),
    ("/GoToE",         2, "Links to an embedded document"),
    ("/JBIG2Decode",   1, "Uses JBIG2 image filter - tied to past exploits"),
    ("/AcroForm",      1, "Has interactive form fields"),
    ("/URI",           0, "Contains web links"),
    ("/ObjStm",        0, "Uses object streams (can hide objects from simple scanners)"),
    ("/Encrypt",       1, "Is encrypted - contents harder to inspect"),
]

JS_PATTERNS = [
    (r"\beval\s*\(",                 3, "JavaScript eval() - runs generated code"),
    (r"\bunescape\s*\(",             3, "unescape() - common in shellcode loaders"),
    (r"String\.fromCharCode",        2, "String.fromCharCode - common obfuscation"),
    (r"%u[0-9a-fA-F]{4}%u[0-9a-fA-F]{4}", 4, "Unicode-escaped binary (shellcode pattern)"),
    (r"util\.printf",                4, "util.printf - known Reader exploit"),
    (r"Collab\.(getIcon|collectEmailInfo)", 4, "Collab API call - known Reader exploit"),
    (r"media\.newPlayer",            4, "media.newPlayer - known Reader exploit"),
    (r"getAnnots\s*\(",              2, "getAnnots - used to hide payloads in annotations"),
    (r"exportDataObject",            4, "exportDataObject - extracts/opens an attached file"),
    (r"app\.launchURL",              2, "app.launchURL - opens a web page"),
    (r"\.substr\s*\(|\.replace\s*\(.{0,40}g\)", 1, "String juggling (possible obfuscation)"),
    (r"[0-9a-fA-F]{400,}",           2, "Very long hex blob"),
]

RISKY_EXTENSIONS = (
    ".exe", ".scr", ".dll", ".bat", ".cmd", ".com", ".pif", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1", ".msi", ".jar", ".lnk",
    ".docm", ".xlsm", ".pptm", ".iso", ".img", ".zip", ".rar", ".7z",
    ".app", ".sh", ".command", ".apk",
)

MAGIC = [
    (b"MZ", "Windows executable"),
    (b"\x7fELF", "Linux executable"),
    (b"PK\x03\x04", "ZIP/Office archive"),
    (b"Rar!", "RAR archive"),
    (b"\xd0\xcf\x11\xe0", "Old Office (OLE) document"),
    (b"{\\rtf", "RTF document"),
    (b"<html", "HTML page"),
    (b"<!DOCTYPE", "HTML page"),
]

STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\n?endstream", re.S)
NAME_HEX_RE = re.compile(rb"/(?:[A-Za-z0-9]*#[0-9A-Fa-f]{2})+[A-Za-z0-9#]*")
EMBED_NAME_RE = re.compile(rb"/(?:UF|F)\s*\(([^)]{1,200})\)")


def decode_name_hex(m):
    s = m.group(0)
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda h: bytes([int(h.group(1), 16)]), s)


def inflate(data):
    """Best-effort zlib inflate, tolerating truncated/garbage tails."""
    for wbits in (15, -15):
        try:
            d = zlib.decompressobj(wbits)
            out = d.decompress(data, 50_000_000)
            if out:
                return out
        except zlib.error:
            continue
    return None


def expand_pdf(raw):
    """Return raw bytes + decompressed stream contents joined together."""
    parts = [raw]
    decoded = failed = 0
    for m in STREAM_RE.finditer(raw):
        header = raw[max(0, m.start() - 400):m.start()]
        header = header[header.rfind(b"obj"):]  # only this object's dictionary
        data = m.group(1)
        if b"ASCIIHexDecode" in header or b"/AHx" in header:
            try:
                data = binascii.unhexlify(re.sub(rb"[^0-9A-Fa-f]", b"", data.split(b">")[0]))
            except (binascii.Error, ValueError):
                failed += 1; continue
        if b"ASCII85Decode" in header or b"/A85" in header:
            try:
                body = data.strip()
                body = body[2:] if body.startswith(b"<~") else body
                data = base64.a85decode(body.split(b"~>")[0], ignorechars=b" \t\r\n")
            except ValueError:
                failed += 1; continue
            if b"Flate" not in header and b"/Fl" not in header:
                parts.append(data); decoded += 1; continue
        if b"FlateDecode" in header or b"/Fl" in header:
            out = inflate(data)
            if out is not None:
                parts.append(out)
                decoded += 1
            else:
                failed += 1
    return b"\n".join(parts), decoded, failed


def count_keyword(text, kw):
    # match the name exactly, not as a prefix of a longer name (/JS vs /JSON)
    return len(re.findall(re.escape(kw.encode()) + rb"(?![A-Za-z0-9])", text))


def vt_lookup(sha256, api_key):
    req = urllib.request.Request(
        f"https://www.virustotal.com/api/v3/files/{sha256}",
        headers={"x-apikey": api_key},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            stats = json.load(r)["data"]["attributes"]["last_analysis_stats"]
            return {"found": True, **stats}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"found": False}
        return {"error": f"HTTP {e.code}"}
    except Exception as e:  # network blocked, timeout, etc.
        return {"error": str(e)}


def scan_file(path, use_vt=False):
    result = {"file": path, "findings": [], "score": 0}

    def add(weight, msg, detail=None):
        result["findings"].append({"weight": weight, "issue": msg, "detail": detail})
        result["score"] += weight

    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        result["error"] = str(e)
        return result

    result["size"] = len(raw)
    result["sha256"] = hashlib.sha256(raw).hexdigest()

    # 1. Is it actually a PDF?
    hdr = raw.find(b"%PDF-")
    if hdr == -1 or hdr > 1024:
        kind = next((desc for sig, desc in MAGIC if raw.lstrip()[:16].lower().startswith(sig.lower())), None)
        add(10, "File is NOT really a PDF" + (f" - it is a {kind}" if kind else ""),
            "A file pretending to be a PDF is a classic malware trick.")
    elif hdr > 0:
        add(2, f"{hdr} bytes of data before the PDF header", "Can hide a second file type (polyglot).")

    # 2. Data appended after the last %%EOF
    eof = raw.rfind(b"%%EOF")
    if eof != -1:
        tail = raw[eof + 5:].strip()
        if len(tail) > 512:
            sig = next((d for s, d in MAGIC if tail.startswith(s)), None)
            add(4 if sig else 2, f"{len(tail)} bytes appended after end of PDF"
                + (f" (looks like a {sig})" if sig else ""))

    # 3. Expand compressed streams and normalise obfuscated names
    text, decoded, failed = expand_pdf(raw)
    result["streams_decoded"] = decoded
    if failed:
        add(1, f"{failed} compressed stream(s) could not be decoded", "Malformed streams can hide content.")

    obf_keywords = []
    for m in NAME_HEX_RE.finditer(text):
        plain = decode_name_hex(m)
        if any(plain == k.encode() for k, _, _ in KEYWORD_RULES):
            obf_keywords.append(m.group(0))
    if obf_keywords:
        add(4, "Obfuscated PDF keywords (hex-escaped names)",
            ", ".join(sorted({o.decode("latin1") for o in obf_keywords})[:5]))
    text = NAME_HEX_RE.sub(decode_name_hex, text)

    # 4. Risky PDF features
    counts = {}
    seen_msgs = set()
    for kw, weight, msg in KEYWORD_RULES:
        n = count_keyword(text, kw)
        if n:
            counts[kw] = n
            if msg in seen_msgs:
                continue
            seen_msgs.add(msg)
            if weight:
                add(weight, msg, f"{kw} x{n}")
    result["keywords"] = counts

    has_js = "/JavaScript" in counts or "/JS" in counts
    auto = "/OpenAction" in counts or "/AA" in counts
    if auto and (has_js or "/Launch" in counts):
        add(4, "Auto-run action combined with JavaScript/Launch",
            "Code runs as soon as the file is opened - the typical malicious pattern.")

    # 5. Embedded files with dangerous types
    if "/EmbeddedFile" in counts or "/Filespec" in text.decode("latin1"):
        names = {n.decode("latin1", "replace") for n in EMBED_NAME_RE.findall(text)}
        risky = [n for n in names if n.lower().strip().endswith(RISKY_EXTENSIONS)]
        if risky:
            add(8, "Embedded file with a dangerous type", ", ".join(sorted(risky)[:5]))
        elif names:
            result["embedded_names"] = sorted(names)[:10]

    # 6. Suspicious JavaScript content
    if has_js:
        t = text.decode("latin1")
        for pat, weight, msg in JS_PATTERNS:
            if re.search(pat, t):
                add(weight, msg)

    # 7. VirusTotal hash lookup (optional)
    if use_vt:
        key = os.environ.get("VT_API_KEY")
        if not key:
            result["virustotal"] = {"error": "set the VT_API_KEY environment variable"}
        else:
            vt = vt_lookup(result["sha256"], key)
            result["virustotal"] = vt
            mal = vt.get("malicious", 0)
            if mal >= 3:
                add(10, f"VirusTotal: {mal} antivirus engines flag this file")
            elif mal:
                add(4, f"VirusTotal: {mal} antivirus engine(s) flag this file")

    s = result["score"]
    result["verdict"] = ("LIKELY MALICIOUS" if s >= 10 else
                         "SUSPICIOUS" if s >= 4 else
                         "NO RED FLAGS")
    return result


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
COLORS = {"LIKELY MALICIOUS": "\033[91m", "SUSPICIOUS": "\033[93m", "NO RED FLAGS": "\033[92m"}


def print_report(r, verbose=False):
    if sys.stdout is None:  # running windowless (pythonw)
        return
    try:
        _print_report(r, verbose)
    finally:
        sys.stdout.flush()


def _print_report(r, verbose=False):
    use_color = sys.stdout.isatty()
    c = COLORS.get(r.get("verdict"), "") if use_color else ""
    end = "\033[0m" if use_color else ""
    print(f"\n{os.path.basename(r['file'])}")
    if "error" in r:
        print(f"  ERROR: {r['error']}")
        return
    print(f"  Verdict: {c}{r['verdict']}{end}  (risk score {r['score']})")
    for f in sorted(r["findings"], key=lambda x: -x["weight"]):
        line = f"  - {f['issue']}"
        if f.get("detail"):
            line += f"  [{f['detail']}]"
        print(line)
    if "virustotal" in r:
        vt = r["virustotal"]
        if "error" in vt:
            print(f"  VirusTotal: lookup failed ({vt['error']})")
        elif not vt["found"]:
            print("  VirusTotal: file not known (never submitted)")
        else:
            print(f"  VirusTotal: {vt.get('malicious', 0)} malicious, "
                  f"{vt.get('suspicious', 0)} suspicious, {vt.get('undetected', 0)} clean")
    if verbose:
        print(f"  SHA-256: {r['sha256']}")
        print(f"  Size: {r['size']:,} bytes, streams decoded: {r['streams_decoded']}")
        if r.get("keywords"):
            print("  Keywords: " + ", ".join(f"{k}={v}" for k, v in r["keywords"].items()))


def print_summary(results):
    """Table of every file scanned, worst first, plus totals."""
    if sys.stdout is None:  # running windowless (pythonw)
        return
    use_color = sys.stdout.isatty()
    end = "\033[0m" if use_color else ""
    order = {"LIKELY MALICIOUS": 0, "SUSPICIOUS": 1, "NO RED FLAGS": 2}
    rows = sorted(results, key=lambda r: (order.get(r.get("verdict"), -1),
                                          -r.get("score", 0),
                                          os.path.basename(r["file"]).lower()))

    names = [os.path.basename(r["file"]) for r in rows]
    width = min(max(len(n) for n in names + ["File"]), 50)

    def short(n):
        return n if len(n) <= width else n[:width - 3] + "..."

    line = "=" * (width + 30)
    print(f"\n{line}\n  SUMMARY - {len(results)} files scanned\n{line}")
    print(f"  {'File':<{width}}  {'Verdict':<18}{'Score':>5}")
    print(f"  {'-' * width}  {'-' * 18}{'-' * 5}")
    for r, n in zip(rows, names):
        verdict = "ERROR" if "error" in r else r["verdict"]
        score = "-" if "error" in r else str(r["score"])
        c = COLORS.get(verdict, "\033[91m") if use_color else ""
        print(f"  {short(n):<{width}}  {c}{verdict:<18}{end}{score:>5}")

    counts = {v: sum(1 for r in results if r.get("verdict") == v and "error" not in r)
              for v in order}
    errors = sum(1 for r in results if "error" in r)
    print(f"  {'-' * width}  {'-' * 18}{'-' * 5}")
    totals = (f"  {counts['LIKELY MALICIOUS']} likely malicious, "
              f"{counts['SUSPICIOUS']} suspicious, {counts['NO RED FLAGS']} no red flags")
    if errors:
        totals += f", {errors} could not be read"
    print(totals)
    moved = sum(1 for r in results if "quarantined_to" in r)
    if moved:
        print(f"  {moved} file(s) moved to quarantine")
    print(line, flush=True)


def popup(title, msg):
    """Non-blocking warning box on Windows (no-op elsewhere)."""
    if os.name != "nt":
        return
    import ctypes
    import threading
    threading.Thread(
        target=lambda: ctypes.windll.user32.MessageBoxW(0, msg, title, 0x30 | 0x40000 | 0x10000),
        daemon=True).start()


def quarantine(path, qdir):
    os.makedirs(qdir, exist_ok=True)
    dest = os.path.join(qdir, os.path.basename(path) + ".quarantined")
    i = 1
    while os.path.exists(dest):
        dest = os.path.join(qdir, f"{os.path.basename(path)}.{i}.quarantined"); i += 1
    shutil.move(path, dest)
    return dest


def handle(path, args):
    r = scan_file(path, args.vt)
    if args.quarantine and r.get("verdict") in ("SUSPICIOUS", "LIKELY MALICIOUS"):
        r["quarantined_to"] = quarantine(path, os.path.expanduser(args.quarantine))
    if not args.json:
        print_report(r, args.verbose)
        if "quarantined_to" in r:
            print(f"  -> moved to {r['quarantined_to']}", flush=True)
    if args.popup and r.get("verdict") in ("SUSPICIOUS", "LIKELY MALICIOUS"):
        top = sorted(r["findings"], key=lambda x: -x["weight"])[:3]
        msg = (f"{os.path.basename(path)}\n\nVerdict: {r['verdict']}\n\n"
               + "\n".join("- " + f["issue"] for f in top))
        if "quarantined_to" in r:
            msg += f"\n\nMoved to:\n{r['quarantined_to']}"
        else:
            msg += "\n\nDon't open it in Adobe Reader."
        popup("PDF Scanner warning", msg)
    return r


def collect(targets):
    for t in targets:
        t = os.path.expanduser(t)
        if os.path.isdir(t):
            for root, _, files in os.walk(t):
                for f in sorted(files):
                    if f.lower().endswith(".pdf"):
                        yield os.path.join(root, f)
        else:
            yield t


def watch(folder, args, interval=2.0):
    folder = os.path.expanduser(folder)
    if args.pidfile:
        with open(args.pidfile, "w") as f:
            f.write(str(os.getpid()))
    print(f"Watching {folder} for new PDFs (Ctrl+C to stop)...", flush=True)
    known = {f: os.path.getsize(os.path.join(folder, f))
             for f in os.listdir(folder) if f.lower().endswith(".pdf")}
    pending = {}
    try:
        while True:
            time.sleep(interval)
            try:
                current = [f for f in os.listdir(folder) if f.lower().endswith(".pdf")]
            except OSError:
                continue
            for f in current:
                p = os.path.join(folder, f)
                try:
                    size = os.path.getsize(p)
                except OSError:
                    continue
                if f in known and known[f] == size:
                    continue
                # wait until the download has finished (size stable for one tick)
                if pending.get(f) == size:
                    known[f] = size
                    pending.pop(f)
                    r = handle(p, args)
                    if args.json:
                        print(json.dumps(r), flush=True)
                else:
                    pending[f] = size
    except KeyboardInterrupt:
        print("\nStopped.")


def main():
    ap = argparse.ArgumentParser(description="Check PDF files for signs of malware.")
    ap.add_argument("targets", nargs="*", help="PDF files or folders")
    ap.add_argument("--watch", nargs="?", const="~/Downloads", metavar="FOLDER",
                    help="watch a folder (default ~/Downloads) and scan new PDFs")
    ap.add_argument("--vt", action="store_true",
                    help="look up the file hash on VirusTotal (needs VT_API_KEY env var)")
    ap.add_argument("--quarantine", metavar="DIR",
                    help="move suspicious/malicious files into DIR")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--popup", action="store_true",
                    help="show a Windows pop-up warning when a file is flagged")
    ap.add_argument("--pidfile", help=argparse.SUPPRESS)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    if os.name == "nt":
        os.system("")  # turn on colour output in the Windows console

    if args.watch:
        watch(args.watch, args)
        return 0
    if not args.targets:
        ap.print_help()
        return 3

    results = [handle(p, args) for p in collect(args.targets)]
    if args.json:
        print(json.dumps(results, indent=2))
    if not results:
        print("No PDF files found.")
        return 3
    if len(results) > 1 and not args.json:
        print_summary(results)
    if any("error" in r for r in results):
        return 3
    worst = max(r["score"] for r in results)
    return 2 if worst >= 10 else 1 if worst >= 4 else 0


if __name__ == "__main__":
    sys.exit(main())
