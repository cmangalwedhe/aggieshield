"""Entry point called from the browser (Pyodide). Returns a JSON string.

Runs entirely client-side: the file bytes are handed over from JavaScript and
never leave the visitor's device.
"""
import json

from detector import core, media, text, threat

IMAGE_EXT = {"png", "jpg", "jpeg", "webp", "gif", "bmp", "tif", "tiff", "avif", "heic"}
VIDEO_EXT = {"mp4", "mov", "m4v", "webm", "mkv", "avi"}
AUDIO_EXT = {"wav", "mp3", "m4a", "ogg", "flac", "aac", "opus"}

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


def analyze(vector="auto", summary="", body="", file=None, filename="", mime="", frame=None):
    summary, body, filename, mime = summary or "", body or "", filename or "", mime or ""
    artifacts, artifact_text = [], None

    if body.strip():
        f, info = text.analyze(body)
        artifacts.append(_build("text", "Pasted text", f, info))
        artifact_text = body

    data = _bytes(file)
    if data is not None:
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        if ext in IMAGE_EXT or mime.startswith("image/"):
            f, info = media.image(data)
            kind = "image"
        elif ext in VIDEO_EXT or mime.startswith("video/"):
            f, info = media.video(data, _bytes(frame))
            kind = "video"
        elif ext in AUDIO_EXT or mime.startswith("audio/"):
            f, info = media.audio(data)
            kind = "audio"
        else:  # treat as a text document (.txt, .eml, .md, .html, source code)
            doc = data.decode("utf-8", "replace")
            if doc.count("�") > len(doc) * 0.05:
                return json.dumps({"error": f"Unsupported file type: .{ext or '?'}. Use text, image, video or audio."})
            f, info = text.analyze(doc)
            kind, artifact_text = "text", artifact_text or doc
        info["bytes"] = len(data)
        artifacts.append(_build(kind, filename or "Uploaded file", f, info))

    if not artifacts and not summary.strip():
        return json.dumps({"error": "Provide text, a file, or a threat summary."})

    top = max(artifacts, key=lambda a: a["score"]) if artifacts else None
    sec = sum(1 for a in artifacts for f in a["findings"] if f["security"])
    context = threat.assess(vector, summary, top["kind"] if top else "text", artifact_text, top["score"] if top else None, sec)
    return json.dumps({"artifacts": artifacts, "threat": context})
