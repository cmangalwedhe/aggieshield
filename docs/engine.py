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
        self.artifacts = []
        self.candidates = []

    def add(self, artifact, body="", indicators=None, signals=None):
        signals = dict(signals or {})
        signals["security"] = signals.get("security") or any(f["security"] for f in artifact["findings"])
        se = threat.social_engineering(body, indicators) if body or indicators else None
        candidates = threat.vector_scores("auto", "", body, se, signals)
        artifact["threat"] = threat.assessment(threat.rank([("", candidates)]), se=se,
                                              ai_score=artifact["score"], security=signals["security"])
        self.candidates.append((artifact["name"], candidates))
        self.artifacts.append(artifact)

    def doc(self, kind, name, parsed, data=None, depth=0):
        findings = list(parsed["findings"])
        info = dict(parsed["info"])
        if kind == "pdf" and data is not None:
            claims, details = provenance.scan(data)
            findings.extend(claims)
            info.update({k: v for k, v in details.items() if v})
        body = parsed["text"].strip()
        if body:
            f, i = text.analyze(body)
            findings += f
            info.update(i)
        else:
            findings.append(finding_ctx("No readable text", "Only metadata and structure were checked."))
        if data is not None:
            info["bytes"] = len(data)
        self.add(_build("document" if kind != "email" else "text", name, findings, info),
                 body, parsed["indicators"], parsed["signals"])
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
        doc = ""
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
        info["bytes"] = len(data)
        self.add(_build(k, name, f, info), doc)
        return None


def finding_ctx(title, detail):
    return core.finding("context", 0, title, detail)


def analyze(vector="auto", summary="", body="", file=None, filename="", mime="", frame=None):
    summary, body, filename, mime = summary or "", body or "", filename or "", mime or ""
    case = _Case()

    if body.strip():
        f, info = text.analyze(body)
        case.add(_build("text", "Pasted text", f, info), body)

    data = _bytes(file)
    if data is not None:
        err = case.file(data, filename, mime, _bytes(frame))
        if err:
            return json.dumps({"error": err})

    if not case.artifacts and not summary.strip():
        return json.dumps({"error": "Provide text, a file, or a threat summary."})

    arts = case.artifacts
    if len(arts) == 1 and vector not in threat.VECTORS and not summary.strip():
        context = dict(arts[0]["threat"])
        context["source"] = arts[0]["name"]
    else:
        analyst = threat.vector_scores(vector, summary, "", None, {})
        ranked = threat.rank([("Analyst", analyst), *case.candidates])
        context = threat.assessment(ranked, vector, summary)
    return json.dumps({"artifacts": arts, "threat": context})
