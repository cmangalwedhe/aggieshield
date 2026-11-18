"""Document parsers: email (.eml), HTML, PDF and Office (docx / xlsx / pptx).

Each parser returns a dict:
  text        - visible text to run through the text analyzer
  findings    - extra findings (hidden text, generator metadata, risky features)
  indicators  - attack indicators for the threat panel (header spoofing, risky attachments ...)
  signals     - flags for vector inference (email, macros, security)
  info        - extracted details shown in the UI
  attachments - [(filename, content_type, bytes)] for emails
Only the Python standard library is used, so this runs under Pyodide.
"""
import email
import email.policy
import hashlib
import io
import re
import zipfile
import zlib
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse


def _host(url):
    """Hostname of a URL, or "" if it is malformed (e.g. an unclosed IPv6 bracket). Never raises."""
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""

from .core import finding
from .provenance import generator_field
from .text import INJECTION, OPENAI, ANTHROPIC, GOOGLE

FREEMAIL = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "aol.com", "icloud.com", "proton.me", "protonmail.com",
            "gmx.com", "mail.com", "yandex.com", "zoho.com"}
RISKY_EXT = {"html", "htm", "shtml", "svg", "iso", "img", "vhd", "zip", "rar", "7z", "js", "jse", "vbs", "wsf", "hta", "exe",
             "scr", "lnk", "one", "msi", "bat", "cmd", "ps1", "docm", "xlsm", "pptm", "xll", "iqy", "url"}
SCRIPT_LIBS = r"python-docx|openpyxl|python-pptx|reportlab|fpdf|pdfkit|wkhtmltopdf|xhtml2pdf|weasyprint|itext|pdfsharp|tcpdf|dompdf|jspdf|puppeteer|headlesschrome"
AI_DOC_TOOLS = r"chatgpt|openai|copilot|gemini|claude|gamma\.app|\bgamma\b|tome\b|beautiful\.ai|jasper|notion ai|canva magic"
EMPTY = lambda: {"text": "", "findings": [], "indicators": [], "signals": {}, "info": {}, "attachments": []}  # noqa: E731


def _domain(addr):
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


def _base(d):
    parts = d.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else d


# ------------------------------------------------------------------ HTML ---
class _Html(HTMLParser):
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
    HIDE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*[01](\.\d+)?(px|pt)?\s*(;|$)|opacity\s*:\s*0(\.0+)?\s*(;|$)"
                      r"|(max-)?(height|width)\s*:\s*0(px)?\s*;.*overflow\s*:\s*hidden|text-indent\s*:\s*-\d{3,}", re.I)
    WHITE = re.compile(r"(^|;|\s)color\s*:\s*(#fff(fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))", re.I)

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.visible, self.hidden, self.white, self.links, self._a = [], [], [], [], [], None
        self.skip = 0
        self.generator = ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "meta" and (a.get("name") or "").lower() == "generator":
            self.generator = (a.get("content") or "")[:256]
        if tag in ("script", "style", "head", "title"):
            self.skip += 1
            return
        if tag == "a":
            self._a = [a.get("href") or "", []]
        if tag in self.VOID:
            return
        style = a.get("style") or ""
        state = "hidden" if ("hidden" in a or a.get("aria-hidden") == "true" and self.HIDE.search(style) or self.HIDE.search(style)) \
            else "white" if self.WHITE.search(style) else None
        self.stack.append((tag, state))

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head", "title"):
            self.skip = max(0, self.skip - 1)
            return
        if tag == "a" and self._a:
            self.links.append((self._a[0], " ".join(self._a[1]).strip()))
            self._a = None
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if self.skip or not data.strip():
            return
        states = {s for _, s in self.stack}
        (self.hidden if "hidden" in states else self.white if "white" in states else self.visible).append(data.strip())
        if self._a is not None:
            self._a[1].append(data.strip())


def html(doc):
    out = EMPTY()
    p = _Html()
    try:
        p.feed(doc)
    except Exception as e:  # noqa: BLE001
        out["findings"].append(finding("context", 0, "HTML parse problem", str(e)))
    if p.generator:
        _tool_findings("HTML generator", p.generator, out)
    out["text"] = "\n".join(p.visible)
    hidden, white = " ".join(p.hidden), " ".join(p.white)
    out["info"]["visible_words"] = len(out["text"].split())
    for txt, label in ((hidden, "hidden with CSS (display:none, zero size, zero opacity ...)"), (white, "styled as white text")):
        if len(txt) >= 15:
            inj = INJECTION.search(txt)
            out["findings"].append(finding(
                "artifact", 0.0, f"Text {label.split(' (')[0]}: {len(txt.split())} words" + (" containing AI instructions" if inj else ""),
                f"Text a human reader will not see but an AI assistant or filter will process: \"{txt[:200]}\"."
                + (" It contains instructions aimed at an AI (prompt injection)." if inj else
                   " Used to hide prompt injections, pad content to fool spam filters, or smuggle keywords."),
                security=bool(inj) or len(txt) >= 40))
            out["signals"]["security"] = out["signals"].get("security") or bool(inj)
    for href, shown in p.links:
        h_host = _host(href)
        m = re.search(r"(https?://)?([a-z0-9-]+\.)+[a-z]{2,}", shown.lower())
        if h_host and m:
            s_host = _host(m.group(0) if m.group(1) else "http://" + m.group(0))
            if s_host and _base(s_host) != _base(h_host):
                out["indicators"].append({"label": "Link text / target mismatch", "detail": f"shows {shown[:60]} but goes to {h_host}",
                                          "points": 20, "lure": True})
    out["text"] += "\n" + "\n".join(h for h, _ in p.links if h.startswith("http"))  # so URL checks see the real targets
    return out


# ----------------------------------------------------------------- email ---
def eml(data):
    out = EMPTY()
    msg = email.message_from_bytes(data, policy=email.policy.default)
    hdr = {k: str(msg.get(k, "")) for k in ("From", "Reply-To", "Return-Path", "To", "Subject", "Date", "Message-ID",
                                            "X-Mailer", "User-Agent", "Authentication-Results", "Received-SPF")}
    out["info"]["headers"] = {k: v[:160] for k, v in hdr.items() if v and k not in ("Authentication-Results",)}
    out["signals"]["email"] = True
    ind = out["indicators"]
    name, addr = parseaddr(hdr["From"])
    from_dom = _domain(addr)
    reply = [a for _, a in getaddresses([hdr["Reply-To"]]) if a]
    if reply and from_dom and _base(_domain(reply[0])) != _base(from_dom):
        ind.append({"label": "Reply-To differs from sender", "detail": f"From {addr}, replies go to {reply[0]}", "points": 20, "lure": True})
    rp = _domain(hdr["Return-Path"])
    if rp and from_dom and _base(rp) != _base(from_dom):
        ind.append({"label": "Return-Path domain differs", "detail": f"{rp} vs {from_dom} (also normal for mailing services)", "points": 5})
    m = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", name or "")
    if m and m.group(0).lower() != addr.lower():
        ind.append({"label": "Display-name spoofing", "detail": f"display name shows {m.group(0)} but the address is {addr}", "points": 20, "lure": True})
    if from_dom in FREEMAIL and re.search(r"\b(ceo|cfo|president|director|payroll|accounts|it|support|security|hr)\b", (name or "").lower()):
        ind.append({"label": "Free-mail sender with a corporate role", "detail": f"\"{name}\" <{addr}>", "points": 15, "lure": True})
    auth = (hdr["Authentication-Results"] + " " + hdr["Received-SPF"]).lower()
    fails = sorted(set(re.findall(r"\b(spf|dkim|dmarc)=(fail|softfail|permerror|none)", auth)) | ({("spf", "fail")} if auth.strip().startswith(("fail", "softfail")) else set()))
    if fails:
        ind.append({"label": "Sender authentication failed", "detail": ", ".join(f"{a}={b}" for a, b in fails), "points": 25, "lure": True})
    mailer = (hdr["X-Mailer"] + " " + hdr["User-Agent"]).strip()
    if any(k.lower().startswith("x-gophish") for k in msg.keys()) or re.search(r"gophish|king ?phisher|evilginx", mailer, re.I):
        ind.append({"label": "Phishing-framework mailer header", "detail": mailer or "X-Gophish header", "points": 30, "lure": True})

    plain, htmls = [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        fn = part.get_filename()
        ctype = part.get_content_type()
        if fn or (part.get_content_disposition() == "attachment"):
            payload = part.get_payload(decode=True) or b""
            out["attachments"].append((fn or "attachment", ctype, payload))
            ext = (fn or "").rsplit(".", 1)[-1].lower()
            if ext in RISKY_EXT:
                ind.append({"label": "Risky attachment type", "detail": f"{fn} ({ctype})", "points": 20, "lure": True})
            continue
        try:
            body = part.get_content()
        except Exception:  # noqa: BLE001
            body = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if ctype == "text/plain":
            plain.append(body)
        elif ctype == "text/html":
            htmls.append(body)
    out["info"]["attachments"] = [f"{n} ({c}, {len(b)} bytes, sha256 {hashlib.sha256(b).hexdigest()[:16]}...)" for n, c, b in out["attachments"]]
    if htmls:
        h = html("\n".join(htmls))
        out["findings"] += h["findings"]
        out["indicators"] += h["indicators"]
        out["signals"].update({k: v for k, v in h["signals"].items() if v})
        out["text"] = "\n".join(plain) if plain and len("".join(plain).split()) >= 0.5 * len(h["text"].split()) else h["text"]
    else:
        out["text"] = "\n".join(plain)
    if hdr["Subject"]:
        out["text"] = hdr["Subject"] + "\n\n" + out["text"]
    return out


# ------------------------------------------------------------------- PDF ---
def _pdf_string(s):
    if s.startswith(b"\xfe\xff"):
        return s[2:].decode("utf-16-be", "replace")
    s = re.sub(rb"\\([nrtbf()\\])", lambda m: {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"", b"f": b""}.get(m.group(1), m.group(1)), s)
    s = re.sub(rb"\\([0-7]{1,3})", lambda m: bytes([int(m.group(1), 8) & 255]), s)
    return s.decode("latin-1")


def pdf(data):
    out = EMPTY()
    meta = {}
    # Inspect metadata dictionaries and XML metadata streams separately from page text.
    references = re.findall(rb"/Info\s+(\d+)\s+(\d+)\s+R\b", data)
    dictionary = xmp = b""
    for obj in re.finditer(rb"(?<!\d)(\d+)\s+(\d+)\s+obj\s*<<(.*?)>>\s*(stream\b|endobj)", data, re.S):
        header = obj[3]
        if obj[4] == b"endobj" and ((obj[1], obj[2]) in references or
                                     (not references and re.match(rb"\s*/(?:Producer|Creator|Author|Title)\b", header))):
            dictionary = header
        if obj[4] == b"stream" and re.search(rb"/Type\s*/Metadata\b", header):
            end = data.find(b"endstream", obj.end(), obj.end() + 1_000_000)
            if end >= 0:
                xmp = data[obj.end():end]
    for key in (b"Producer", b"Creator", b"Author", b"Title", b"CreationDate"):
        m = re.search(rb"/" + key + rb"\s*\(((?:\\.|[^\\)])*)\)", dictionary)
        if m:
            meta[key.decode()] = _pdf_string(m.group(1))[:120]
        else:
            m = re.search(rb"/" + key + rb"\s*<([0-9A-Fa-f]+)>", dictionary)
            if m:
                try:
                    meta[key.decode()] = _pdf_string(bytes.fromhex(m.group(1).decode()))[:120]
                except ValueError:
                    pass
    for tag in (rb"xmp:CreatorTool", rb"pdf:Producer"):
        m = re.search(tag + rb">([^<]{1,120})<", xmp)
        if m:
            meta.setdefault(tag.decode().split(":")[1], m.group(1).decode("utf-8", "replace"))
    out["info"]["pdf_metadata"] = meta
    for field in ("Producer", "Creator", "CreatorTool"):
        if field in meta:
            _tool_findings(field, meta[field], out)

    risky = {b"/JavaScript": "embedded JavaScript", b"/OpenAction": "action that runs on open", b"/Launch": "launch action (runs a program)",
             b"/EmbeddedFile": "embedded file", b"/AA": "automatic actions", b"/SubmitForm": "form that submits data"}
    found = [v for k, v in risky.items() if re.search(re.escape(k) + rb"\b", data)]
    if found:
        out["indicators"].append({"label": "Active PDF content", "detail": ", ".join(found), "points": 15, "lure": b"/JavaScript" in data or b"/Launch" in data})
        if b"/JavaScript" in data or b"/Launch" in data:
            out["signals"]["macros"] = True
    uris = sorted({u.decode("latin-1") for u in re.findall(rb"/URI\s*\(([^)]{4,300})\)", data)})
    out["info"]["links"] = uris[:10]

    # Best-effort text: inflate Flate streams and pull strings from text operators.
    chunks = []
    for m in re.finditer(rb"stream\r?\n", data):
        start = m.end()
        end = data.find(b"endstream", start)
        if end < 0 or end - start > 8_000_000:
            continue
        try:
            raw = zlib.decompressobj().decompress(data[start:end])
        except zlib.error:
            continue
        if b"BT" not in raw:
            continue
        for bt in re.findall(rb"BT(.*?)ET", raw, re.S):
            parts = [_pdf_string(s) for s in re.findall(rb"\(((?:\\.|[^\\)])*)\)", bt)]
            if parts:
                chunks.append("".join(parts))
        if sum(len(c) for c in chunks) > 200_000:
            break
    text = "\n".join(chunks)
    printable = sum(ch.isprintable() or ch.isspace() for ch in text) / max(1, len(text))
    if len(text.split()) >= 10 and printable > 0.9:
        out["text"] = text
    else:
        out["findings"].append(finding("context", 0, "PDF text not extracted",
                                       "The text uses encoded fonts or images that this in-browser parser cannot read, so only metadata, "
                                       "links and active content were checked. Paste the text in the Text tab to analyse it."))
    out["text"] += ("\n" + "\n".join(uris)) if uris else ""
    return out


# ---------------------------------------------------------------- Office ---
def _xml_text(xml, tag):
    return re.findall(rf"<{tag}(?: [^>]*)?>([^<]*)</{tag}>", xml)


def office(data):
    out = EMPTY()
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        out["findings"].append(finding("context", 0, "Not a valid Office file", "The ZIP container could not be opened."))
        return out
    names = z.namelist()
    read = lambda n: z.read(n).decode("utf-8", "replace") if n in names else ""  # noqa: E731
    app, core = read("docProps/app.xml"), read("docProps/core.xml")
    meta = {k: v[0][:120] for k, v in {
        "Application": _xml_text(app, "Application"), "Company": _xml_text(app, "Company"),
        "Creator": _xml_text(core, "dc:creator"), "LastModifiedBy": _xml_text(core, "cp:lastModifiedBy"),
        "Created": _xml_text(core, "dcterms:created"), "Description": _xml_text(core, "dc:description")}.items() if v}
    out["info"]["office_metadata"] = meta
    if "Application" in meta:
        _tool_findings("Application", meta["Application"], out)

    if any(n.lower().endswith("vbaproject.bin") for n in names):
        out["signals"]["macros"] = True
        out["indicators"].append({"label": "Document contains VBA macros", "detail": "vbaProject.bin present", "points": 25, "lure": True})
    for n in names:
        if n.endswith(".rels"):
            for target in re.findall(r'Target="([^"]+)"[^>]*TargetMode="External"', read(n)):
                if "attachedTemplate" in read(n) or target.lower().startswith(("http", "\\\\", "file:")):
                    if re.search(r"attachedTemplate|oleObject|frame", read(n)):
                        out["indicators"].append({"label": "External template / object reference", "detail": f"{target[:100]} (remote template injection, T1221)",
                                                  "points": 25, "lure": True})
                        break

    body = read("word/document.xml")
    texts, hidden = [], []
    if body:
        for run in re.findall(r"<w:r[ >].*?</w:r>", body, re.S):
            t = "".join(_xml_text(run, "w:t"))
            if not t:
                continue
            if "<w:vanish/>" in run or re.search(r'<w:color w:val="FFFFFF"', run, re.I) or re.search(r'<w:sz w:val="[12]"', run):
                hidden.append(t)
            else:
                texts.append(t)
    else:
        for n in sorted(names):
            if re.match(r"ppt/slides/slide\d+\.xml|xl/sharedStrings\.xml", n):
                texts += _xml_text(read(n), "a:t") + _xml_text(read(n), "t")
    out["text"] = " ".join(texts)
    h = " ".join(hidden)
    if len(h) >= 15:
        inj = INJECTION.search(h)
        out["findings"].append(finding("artifact", 0.0, "Hidden text in document" + (" containing AI instructions" if inj else ""),
                                       f"Runs marked hidden, white or 1-2 pt contain: \"{h[:200]}\". A reader will not see this but an AI assistant will.",
                                       security=True))
        out["signals"]["security"] = True
    return out


def _tool_findings(field, meta_text, out):
    out["findings"].extend(generator_field(field, meta_text))
    if re.search(AI_DOC_TOOLS, meta_text, re.I):
        tool = re.search(AI_DOC_TOOLS, meta_text, re.I).group(0)
        family = {"chatgpt": OPENAI, "claude": ANTHROPIC, "gemini": GOOGLE}.get(tool.lower())
        out["findings"].append(finding("provenance", 3.5, f"Document metadata names an AI tool: {tool}",
                                       f"{field}: \"{meta_text[:150]}\". Unsigned generator claim.", {family: 4} if family else {}))
    if re.search(SCRIPT_LIBS, meta_text, re.I):
        lib = re.search(SCRIPT_LIBS, meta_text, re.I).group(0)
        out["indicators"].append({"label": "Generated by a script library", "detail": f"{lib} - common for automated invoice or document fraud, "
                                  "and for legitimate billing systems", "points": 5})
        out["findings"].append(finding("context", 0, f"Produced by a script library ({lib})",
                                       "The document was generated by code rather than typed in an editor. Not evidence of AI by itself."))


def sniff(data, ext, mime):
    """Return 'eml' | 'html' | 'pdf' | 'office' | None."""
    head = data[:2048]
    if data[:5] == b"%PDF-" or ext == "pdf":
        return "pdf"
    if data[:2] == b"PK" and (b"[Content_Types].xml" in data[:4096] or ext in ("docx", "docm", "xlsx", "xlsm", "pptx", "pptm")):
        return "office"
    if ext == "eml" or mime == "message/rfc822" or re.match(rb"(?:(?:Return-Path|Received|From|Delivered-To|MIME-Version|Message-ID|X-[\w-]+|Date|Subject|To):[^\n]*\r?\n)+", head):
        return "eml"
    if ext in ("html", "htm") or mime == "text/html" or re.match(rb"\s*(<!doctype html|<html)", head, re.I):
        return "html"
    return None
