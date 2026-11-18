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
def _read_string(buf, i):
    """Read the string value that starts at buf[i]: a JSON ``": "value"`` or a CBOR text string."""
    m = re.match(rb'"?\s*:\s*"((?:\\.|[^"\\]){1,200})"', buf[i:i + 260])
    if m:
        return m.group(1)
    if i >= len(buf):
        return None
    head = buf[i]
    if 0x60 <= head <= 0x77:  # CBOR text string, length in the header byte
        n, start = head - 0x60, i + 1
    elif head == 0x78 and i + 1 < len(buf):
        n, start = buf[i + 1], i + 2
    elif head == 0x79 and i + 2 < len(buf):
        n, start = int.from_bytes(buf[i + 1:i + 3], "big"), i + 3
    else:
        return None
    return buf[start:start + n] if 0 < n <= 256 else None


def _generator_values(region):
    """String values of the manifest fields that name the producing tool.

    claim_generator (a string), claim_generator_info[].name, and an action's softwareAgent (a string,
    or a map with a name). Only the value itself is returned, never surrounding text.
    """
    values = []
    for m in re.finditer(rb"claim_generator(?!_info)|softwareAgent|claim_generator_info", region):
        value = None if m.group(0) == b"claim_generator_info" else _read_string(region, m.end())
        if value is None:  # map or array of maps: take its "name" entry
            n = re.search(rb'"?name', region[m.end():m.end() + 64])
            value = _read_string(region, m.end() + n.end()) if n else None
        if value:
            values.append(value)
    return values


def _c2pa_vendors(region):
    """(vendors named in generator field values, vendors only mentioned elsewhere in the manifest).

    Only the first list attributes the asset. A vendor that appears in a title, an ingredient, a
    certificate or free text is reported for information but never names the model.
    """
    values = b" | ".join(_generator_values(region))
    named = [label for pat, label in C2PA_VENDORS if re.search(pat, values)]
    mentioned = [label for pat, label in C2PA_VENDORS if label not in named and re.search(pat, region)]
    return named, mentioned, values.decode("utf-8", "replace")[:160]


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
    vendors, mentioned, gen_text = _c2pa_vendors(region) if has_c2pa else ([], [], "")
    if has_c2pa:
        info["c2pa_generator"] = gen_text
        info["c2pa_vendors"] = vendors
    where = f"the manifest's generator field (\"{gen_text}\")"
    also = (f" The manifest also mentions {', '.join(mentioned)} outside its generator fields; that is not used to name the "
            "model." if mentioned else "")
    if has_c2pa and ai_types:
        findings.append(finding(
            "provenance", 6.0, "C2PA Content Credentials declare AI generation",
            f"A C2PA manifest is embedded and asserts digitalSourceType = {', '.join(sorted(ai_types))} "
            f"({AI_SOURCE_TYPES[sorted(ai_types)[0]]}). "
            + (f"Tool named in {where}: {', '.join(vendors)}. " if vendors
               else "Its generator field names no known AI tool" + (f" (\"{gen_text}\")" if gen_text else "") + ". ")
            + also.lstrip() + (" " if also else "")
            + "Signature not validated locally - confirm with c2patool or contentcredentials.org/verify.",
            {v: 6 for v in vendors} if not capture_types else {}))
    elif has_c2pa and capture_types and not ai_types:
        findings.append(finding(
            "provenance", -2.5, "C2PA Content Credentials declare camera capture",
            f"Manifest asserts digitalSourceType = {', '.join(sorted(capture_types))}. "
            "This is how C2PA-enabled cameras and phones label real captures. Signature not validated locally."))
    elif has_c2pa and (named := [v for v in vendors if not v.startswith(("Google", "Microsoft")) or re.search(
            r"Imagen|Gemini|Veo[ \-]?\d|Nano Banana|Microsoft Designer|Bing Image Creator", gen_text)]):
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
                                "C2PA is also used by cameras and editors, so its presence alone is not evidence of AI." + also))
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
