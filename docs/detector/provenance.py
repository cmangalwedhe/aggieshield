"""Inspect bounded JUMBF metadata and generator tags supplied by file parsers."""
import re
from .core import finding

# Generator names accepted in software and encoder fields.
META_VENDORS = [
    (rb"Midjourney", "Midjourney"),
    (rb"Made with Google AI|Google AI Studio|Imagen \d", "Google (Imagen / Gemini / Veo)"),
    (rb"DALL[\xc2\xb7\-\. ]{0,2}E ?[23]?|gpt-image-\d", "OpenAI (GPT-Image / DALL-E / Sora)"),
    (rb"Stable Diffusion|DreamStudio|stability\.ai", "Stability AI (Stable Diffusion)"),
    (rb"Adobe Firefly", "Adobe Firefly"),
    (rb"ElevenLabs", "ElevenLabs"),
    (rb"suno\.com|Suno AI|made with suno", "Suno"),
    (rb"udio\.com", "Udio"),
    (rb"Bing Image Creator", "Microsoft (Designer / Bing Image Creator)"),
    (rb"Imagine with Meta|Made with Meta AI", "Meta AI"),
    (rb"runwayml|Runway Gen-?\d", "Runway"),
    (rb"NovelAI", "NovelAI (Stable Diffusion family)"),
    (rb"Leonardo\.?Ai", "Leonardo AI"),
    (rb"ideogram\.ai", "Ideogram"),
]

# Tool / signer names looked for inside a bounded C2PA manifest (never in pixel data).
C2PA_VENDORS = [
    (rb"OpenAI|ChatGPT|GPT-4o|gpt-image|DALL[\xc2\xb7\-\. ]{0,2}E|Sora", "OpenAI (GPT-Image / DALL-E / Sora)"),
    (rb"Imagen|Gemini|Veo[ \-]?\d|Nano Banana|Google", "Google (Imagen / Gemini / Veo)"),
    (rb"Firefly", "Adobe Firefly"),
    (rb"Bing Image Creator|Microsoft Designer|Microsoft", "Microsoft (Designer / Bing Image Creator)"),
    (rb"Black Forest Labs|FLUX", "Black Forest Labs (FLUX)"),
    (rb"Stability AI|stability\.ai|Stable Diffusion|Stable Image", "Stability AI (Stable Diffusion)"),
    (rb"Anthropic|Claude", "Anthropic (Claude)"),
    (rb"Grok|x\.ai\b", "xAI (Grok)"),
    (rb"Meta AI|Imagine with Meta", "Meta AI"),
    (rb"ElevenLabs", "ElevenLabs"),
    (rb"Midjourney", "Midjourney"),
    (rb"Runway", "Runway"),
    (rb"Ideogram", "Ideogram"),
    (rb"Leonardo\.?[Aa][Ii]", "Leonardo AI"),
]
# Manifest fields that name the tool that produced the asset (CBOR or JSON encoded).
GENERATOR_KEYS = rb"claim_generator(?:_info)?|softwareAgent"


def _c2pa_vendors(region):
    """Vendors named by the manifest's generator fields, else elsewhere in the manifest.

    Google and Microsoft also appear as camera makers and certificate authorities, so outside the
    generator fields they do not count on their own.
    """
    windows = b" ".join(region[m.end():m.end() + 200] for m in re.finditer(GENERATOR_KEYS, region))
    named = [label for pat, label in C2PA_VENDORS if re.search(pat, windows)]
    if named:
        return named, True
    anywhere = [label for pat, label in C2PA_VENDORS if re.search(pat, region)]
    return [v for v in anywhere if not v.startswith(("Google", "Microsoft"))], False


AI_SOURCE_TYPES = {
    "trainedalgorithmicmedia": "created entirely by a trained generative model",
    "compositewithtrainedalgorithmicmedia": "edited / composited using a generative model",
}
CAPTURE_SOURCE_TYPES = {"digitalcapture", "computationalcapture", "negativefilm", "positivefilm", "print"}


def scan(data: bytes):
    """Return (findings, info) for a raw file."""
    findings, info = [], {}

    # Bound the scan to a length-delimited JUMBF superbox with a description box.
    # Its presence alone cannot identify a signer or a generating model.
    region = b""
    for marker in re.finditer(b"jumb....jumd", data, re.S):
        offset = marker.start()
        if offset < 4:
            continue
        size = int.from_bytes(data[offset - 4:offset], "big")
        end = offset - 4 + size
        if size >= 20 and end <= len(data) and b"c2pa" in data[offset + 8:min(end, offset + 128)]:
            region = data[offset + 4:end]
            break
    has_c2pa = bool(region)
    source_types = {m.lower().decode() for m in re.findall(rb"digitalsourcetype/([A-Za-z]+)", region, re.I)}
    ai_types = source_types & set(AI_SOURCE_TYPES)
    capture_types = source_types & CAPTURE_SOURCE_TYPES
    info.update(c2pa=has_c2pa, digitalSourceType=sorted(source_types))
    vendors, from_generator = _c2pa_vendors(region) if has_c2pa else ([], False)
    if has_c2pa:
        info["c2pa_vendors"] = vendors
    where = "the manifest's generator field" if from_generator else "the manifest"
    if has_c2pa and ai_types:
        findings.append(finding(
            "provenance", 6.0, "C2PA Content Credentials declare AI generation",
            f"A C2PA manifest is embedded and asserts digitalSourceType = {', '.join(sorted(ai_types))} "
            f"({AI_SOURCE_TYPES[sorted(ai_types)[0]]}). "
            + (f"Tool named in {where}: {', '.join(vendors)}. " if vendors else "No known generator is named in the manifest. ")
            + "Signature not validated locally - confirm with c2patool or contentcredentials.org/verify.",
            {v: 6 for v in vendors} if not capture_types else {}))
    elif has_c2pa and capture_types and not ai_types:
        findings.append(finding(
            "provenance", -2.5, "C2PA Content Credentials declare camera capture",
            f"Manifest asserts digitalSourceType = {', '.join(sorted(capture_types))}. "
            "This is how C2PA-enabled cameras and phones label real captures. Signature not validated locally."))
    elif has_c2pa and (named := [v for v in vendors if not v.startswith(("Google", "Microsoft")) or re.search(
            rb"Imagen|Gemini|Veo[ \-]?\d|Nano Banana|Microsoft Designer|Bing Image Creator", region)]):
        # Without an AI source type, "Google" / "Microsoft" alone may be a phone camera or an editor,
        # so they only count when one of their generative products is named.
        findings.append(finding(
            "provenance", 4.5, "C2PA manifest names an AI generator",
            f"A C2PA manifest is present and {where} names {', '.join(named)}, but no AI digitalSourceType was found "
            "(some generators record only created / converted actions). Signature not validated locally.",
            {v: 5 for v in named}))
    elif has_c2pa:
        findings.append(finding("context", 0, "Content Credentials present",
                                "A manifest was found but nothing in it asserts generative AI or names a known generator. "
                                "C2PA is also used by cameras and editors, so its presence alone is not evidence of AI."))
    return findings, info


def generator_field(field, value):
    """Interpret an unsigned software or generator tag from a format parser."""
    raw = str(value).encode("utf-8")
    return [finding("provenance", 3.5, f"Generator named in {field}",
                    f"{field} contains {value!s:.120}. This is an unsigned software claim.", {label: 4})
            for pattern, label in META_VENDORS if re.search(pattern, raw, re.I)]


def _chunks(data, start, end, riff=False):
    """Iterate bounded RIFF chunks or ISO media boxes, excluding their headers."""
    while start + 8 <= end:
        if riff:
            tag = data[start:start + 4]
            size = int.from_bytes(data[start + 4:start + 8], "little")
            stop = start + 8 + size
        else:
            size = int.from_bytes(data[start:start + 4], "big")
            tag = data[start + 4:start + 8]
            if size == 0:
                size = end - start
            if size < 8:
                break
            stop = start + size
        if stop > end:
            break
        yield tag, start + 8, stop
        start = stop + (size % 2 if riff else 0)


def container_generator(data):
    if data[:4] == b"RIFF":
        end = min(len(data), 8 + int.from_bytes(data[4:8], "little"))
        for tag, start, stop in _chunks(data, 12, end, riff=True):
            if tag == b"LIST" and data[start:start + 4] == b"INFO":
                for field, a, b in _chunks(data, start + 4, stop, riff=True):
                    if field == b"ISFT":
                        return generator_field("RIFF Software", data[a:min(a + 256, b)].decode("latin1"))
    if data[4:8] == b"ftyp":
        ranges = [(0, len(data))]
        for component in (b"moov", b"udta", b"meta", b"ilst", b"\xa9too", b"data"):
            ranges = [(a + (4 if tag == b"meta" else 0), b) for start, end in ranges
                      for tag, a, b in _chunks(data, start, end) if tag == component]
        for a, b in ranges:
            value = data[a + 8:min(a + 264, b)].decode("utf-8", "replace")
            matches = generator_field("MP4 encoder", value)
            if matches:
                return matches
    return []
