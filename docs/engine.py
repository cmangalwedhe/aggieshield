"""Entry point called from the browser (Pyodide). Returns a JSON string.

Runs entirely client-side: the file bytes are handed over from JavaScript and
never leave the visitor's device.
"""
import json

from detector import core, document, media, provenance, text, threat

IMAGE_EXT = {"png", "jpg", "jpeg", "webp", "gif", "bmp", "tif", "tiff", "avif", "heic"}
VIDEO_EXT = {"mp4", "mov", "m4v", "webm", "mkv", "avi"}
AUDIO_EXT = {"wav", "mp3", "m4a", "ogg", "flac", "aac", "opus"}
MAX_ATTACHMENTS = 5

# Watermarks that exist but cannot be verified without the vendor's detector.
WATERMARKS = {
    "text": [
        {"name": "Anthropic Claude text watermark", "status": "Not checkable here",
         "detail": "Claude models released from 2 Aug 2026 embed a statistical watermark in text (EU AI Act Code of Practice). The detector is in private preview for eligible organisations; there is no public checker."},
        {"name": "Google SynthID-Text", "status": "Not checkable here",
         "detail": "Gemini text carries a token-sampling watermark. Detection needs Google's keys; use Google's SynthID Detector portal."},
        {"name": "OpenAI text watermark", "status": "Not confirmed deployed",
         "detail": "OpenAI built a text watermark but public reporting on deployment is inconsistent. The U+202F character quirk is not a watermark."},
    ],
    "image": [
        {"name": "Google SynthID (pixels)", "status": "Not checkable here",
         "detail": "Imagen / Gemini images carry an invisible pixel watermark that survives cropping and compression. Upload the file to Google's SynthID Detector portal to check."},
        {"name": "C2PA Content Credentials", "status": "Checked (presence and claims)",
         "detail": "Manifest presence and its assertions are read here. Validate the signature chain with c2patool or contentcredentials.org/verify."},
    ],
}
WATERMARKS["video"] = WATERMARKS["image"]
WATERMARKS["document"] = WATERMARKS["text"] + [WATERMARKS["image"][1]]
WATERMARKS["audio"] = [{"name": "Google SynthID (audio) / vendor watermarks", "status": "Not checkable here",
                        "detail": "Inaudible watermarks need the vendor's detector."}, WATERMARKS["image"][1]]


def _bytes(obj):
    if obj is None:
        return None
    return bytes(obj.to_py()) if hasattr(obj, "to_py") else bytes(obj)


def _build(kind, name, findings, info):
    result = core.fuse(findings)
    result.update(kind=kind, name=name, findings=core.sort_findings(findings), info=info, watermarks=WATERMARKS.get(kind, []))
    return result


class _Case:
    """Collects artifacts plus the threat signals they contribute."""

    def __init__(self):
        self.artifacts, self.texts, self.indicators, self.signals = [], [], [], {}

    def doc(self, kind, name, parsed, data=None, depth=0):
        findings = list(parsed["findings"])
        info = dict(parsed["info"])
        if data is not None and kind != "email":
            f, i = provenance.scan(data)
            findings += f
            info.update({k: v for k, v in i.items() if v})
        body = parsed["text"].strip()
        if body:
            f, i = text.analyze(body)
            findings += f
            info.update(i)
            self.texts.append(body)
        else:
            findings.append(finding_ctx("No readable text", "Only metadata and structure were checked."))
        if data is not None:
            info["bytes"] = len(data)
        self.indicators += parsed["indicators"]
        self.signals.update({k: v for k, v in parsed["signals"].items() if v})
        self.artifacts.append(_build("document" if kind != "email" else "text", name, findings, info))
        for fn, ctype, payload in parsed["attachments"][:MAX_ATTACHMENTS]:
            if depth == 0 and payload:
                self.file(payload, fn, ctype, depth=1, label=f"Attachment: {fn}")

    def file(self, data, filename, mime, frame=None, depth=0, label=None):
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        name = label or filename or "Uploaded file"
        kind = document.sniff(data, ext, mime)
        if kind == "eml":
            return self.doc("email", name, document.eml(data), data, depth)
        if kind == "pdf":
            return self.doc("pdf", name, document.pdf(data), data, depth)
        if kind == "office":
            return self.doc("office", name, document.office(data), data, depth)
        if kind == "html":
            return self.doc("html", name, document.html(data.decode("utf-8", "replace")), data, depth)
        if ext in IMAGE_EXT or mime.startswith("image/"):
            f, info, k = *media.image(data), "image"
        elif ext in VIDEO_EXT or mime.startswith("video/"):
            f, info, k = *media.video(data, frame), "video"
        elif ext in AUDIO_EXT or mime.startswith("audio/"):
            f, info, k = *media.audio(data), "audio"
        else:  # plain text document (.txt, .md, source code)
            doc = data.decode("utf-8", "replace")
            if doc.count("�") > len(doc) * 0.05:
                if depth:
                    return None
                return f"Unsupported file type: .{ext or '?'}. Use text, email, HTML, PDF, Office, image, video or audio."
            f, info = text.analyze(doc)
            k = "text"
            self.texts.append(doc)
        info["bytes"] = len(data)
        self.artifacts.append(_build(k, name, f, info))
        return None


def finding_ctx(title, detail):
    return core.finding("context", 0, title, detail)


def analyze(vector="auto", summary="", body="", file=None, filename="", mime="", frame=None):
    summary, body, filename, mime = summary or "", body or "", filename or "", mime or ""
    case = _Case()

    if body.strip():
        f, info = text.analyze(body)
        case.artifacts.append(_build("text", "Pasted text", f, info))
        case.texts.append(body)

    data = _bytes(file)
    if data is not None:
        err = case.file(data, filename, mime, _bytes(frame))
        if err:
            return json.dumps({"error": err})

    if not case.artifacts and not summary.strip():
        return json.dumps({"error": "Provide text, a file, or a threat summary."})

    arts = case.artifacts
    top = max(arts, key=lambda a: a["score"]) if arts else None
    sec = sum(1 for a in arts for f in a["findings"] if f["security"])
    kinds = {a["kind"] for a in arts}
    kind = next((k for k in ("video", "audio", "image") if k in kinds), top["kind"] if top else "text")
    context = threat.assess(vector, summary, kind, "\n\n".join(case.texts) or None, top["score"] if top else None, sec,
                            signals=case.signals, extra_indicators=case.indicators)
    return json.dumps({"artifacts": arts, "threat": context})
