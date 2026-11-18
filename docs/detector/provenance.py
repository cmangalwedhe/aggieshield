"""Inspect bounded JUMBF metadata and generator tags supplied by file parsers."""
import json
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
# ---------------------------------------------------------------- C2PA ---
# The manifest is decoded as a structure (CBOR, as real manifests use, or JSON) and each fact is read
# from the field that states it. Text that merely appears nearby (titles, ingredients, certificates)
# never names a generator or asserts AI generation.

def _cbor(buf, i, depth=0):
    """Decode one CBOR data item at buf[i]. Returns (value, next index); raises ValueError if invalid."""
    if depth > 24 or i >= len(buf):
        raise ValueError("cbor")
    head = buf[i]
    major, info = head >> 5, head & 31
    i += 1
    if info < 24:
        n = info
    elif info in (24, 25, 26, 27):
        width = 1 << (info - 24)
        if i + width > len(buf):
            raise ValueError("cbor")
        n = int.from_bytes(buf[i:i + width], "big")
        i += width
    else:  # indefinite lengths and reserved values are not used by C2PA
        raise ValueError("cbor")
    if major in (0, 1):
        return (n if major == 0 else -1 - n), i
    if major in (2, 3):
        if n > len(buf) - i:
            raise ValueError("cbor")
        raw = buf[i:i + n]
        return (raw.decode("utf-8") if major == 3 else raw), i + n
    if major == 4:
        if n > 4096:
            raise ValueError("cbor")
        items = []
        for _ in range(n):
            value, i = _cbor(buf, i, depth + 1)
            items.append(value)
        return items, i
    if major == 5:
        if n > 1024:
            raise ValueError("cbor")
        out = {}
        for _ in range(n):
            key, i = _cbor(buf, i, depth + 1)
            value, i = _cbor(buf, i, depth + 1)
            if isinstance(key, (dict, list)):
                raise ValueError("cbor")
            out[key] = value
        return out, i
    if major == 6:  # tag: keep the tagged item
        return _cbor(buf, i, depth + 1)
    return {20: False, 21: True}.get(info), i  # simple values and floats; their value is not needed


_KEYS = ("claim_generator", "claim_generator_info", "actions")


def _structures(region):
    """Maps decoded from the manifest that hold claim or action fields."""
    found = []
    # CBOR: a map that starts shortly before one of the keys and contains it
    for key in _KEYS:
        enc = bytes([0x60 + len(key)]) + key.encode()
        for m in re.finditer(re.escape(enc), region):
            for back in range(1, 10):
                start = m.start() - back
                if start < 0 or not (0xA1 <= region[start] <= 0xB7 or region[start] in (0xB8, 0xB9)):
                    continue
                try:
                    value, _ = _cbor(region, start)
                except (ValueError, IndexError, UnicodeDecodeError):
                    continue
                if isinstance(value, dict) and key in value:
                    found.append(value)
                    break
    # JSON (used by some tools and by c2patool reports)
    text = region.decode("utf-8", "replace")
    decoder, pos, tries = json.JSONDecoder(), 0, 0
    while tries < 200:
        start = text.find("{", pos)
        if start < 0:
            break
        tries += 1
        try:
            value, end = decoder.raw_decode(text, start)
        except ValueError:
            pos = start + 1
            continue
        if isinstance(value, dict):
            found.append(value)
        pos = end
    return found


def _walk(obj, visit):
    if isinstance(obj, dict):
        visit(obj)
        for v in obj.values():
            _walk(v, visit)
    elif isinstance(obj, list):
        for v in obj:
            _walk(v, visit)


def _agent_name(agent):
    if isinstance(agent, str):
        return agent
    if isinstance(agent, dict) and isinstance(agent.get("name"), str):
        return agent["name"]
    return ""


def _source_type(value):
    return value.rstrip("/").rsplit("/", 1)[-1].lower() if isinstance(value, str) else ""


def _manifest_facts(region):
    """claim generator names, and actions as (action, software agent, digital source type)."""
    generators, actions = [], []

    def visit(d):
        if isinstance(d.get("claim_generator"), str):
            generators.append(d["claim_generator"])
        info = d.get("claim_generator_info")
        for entry in ([info] if isinstance(info, dict) else info if isinstance(info, list) else []):
            if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                generators.append(entry["name"])
        if isinstance(d.get("actions"), list):
            for a in d["actions"]:
                if isinstance(a, dict) and isinstance(a.get("action"), str):
                    actions.append((a["action"], _agent_name(a.get("softwareAgent")), _source_type(a.get("digitalSourceType"))))

    for s in _structures(region):
        _walk(s, visit)
    return list(dict.fromkeys(generators)), list(dict.fromkeys(actions))


def _vendors(text):
    return [label for pat, label in C2PA_VENDORS if re.search(pat, text.encode("utf-8", "replace"))]


GENERATIVE_PRODUCT = r"Imagen|Gemini|Veo[ \-]?\d|Nano Banana|Microsoft Designer|Bing Image Creator"


def _ai_vendors(text):
    """Vendors in a generator string, ignoring bare Google / Microsoft (also cameras, editors and CAs)."""
    return [v for v in _vendors(text) if not v.startswith(("Google", "Microsoft")) or re.search(GENERATIVE_PRODUCT, text)]


AI_SOURCE_TYPES = {
    "trainedalgorithmicmedia": "created entirely by a trained generative model",
    "compositewithtrainedalgorithmicmedia": "edited / composited using a generative model",
}
CAPTURE_SOURCE_TYPES = {"digitalcapture", "computationalcapture", "negativefilm", "positivefilm", "print"}
CREATE = ("c2pa.created",)


def scan(data: bytes):
    """Return (findings, info) for a raw file."""
    findings, info = [], {}

    # Bound the scan to a length-delimited JUMBF superbox with a description box.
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
    info["c2pa"] = bool(region)
    if not region:
        return findings, info

    generators, actions = _manifest_facts(region)
    info.update(c2pa_generator=generators, c2pa_actions=[f"{a}{' by ' + g if g else ''}{' (' + t + ')' if t else ''}"
                                                          for a, g, t in actions][:12])
    info["digitalSourceType"] = sorted({t for _, _, t in actions if t})
    created_ai = [(a, g, t) for a, g, t in actions if a in CREATE and t == "trainedalgorithmicmedia"]
    edited_ai = [(a, g, t) for a, g, t in actions if t == "compositewithtrainedalgorithmicmedia"]
    created = [(a, g, t) for a, g, t in actions if a in CREATE]
    capture = [(a, g, t) for a, g, t in created if t in CAPTURE_SOURCE_TYPES]
    history = [f"{a.replace('c2pa.', '')} with {g}" for a, g, t in actions if g and a not in CREATE and t not in AI_SOURCE_TYPES]
    other = sorted({v for v in _vendors(region.decode("latin-1")) if v not in _ai_vendors(" ".join(generators + [g for _, g, _ in actions]))})
    notes = ((f" Editing history: {'; '.join(history[:4])}." if history else "")
             + (f" The manifest also mentions {', '.join(other)} outside its generator and action fields; that does not "
                "name the model." if other else "") + " Signature not validated locally - confirm with c2patool or "
               "contentcredentials.org/verify.")

    def tool_of(entries):
        """The agent of the action itself, else the claim generator (the app that wrote this claim)."""
        agents = [g for _, g, _ in entries if g]
        source = agents or generators
        return source, sorted({v for s in source for v in _ai_vendors(s)})

    if created_ai:
        source, vendors = tool_of(created_ai)
        findings.append(finding(
            "provenance", 6.0, "C2PA Content Credentials record AI generation",
            "A c2pa.created action asserts digitalSourceType = trainedAlgorithmicMedia (created entirely by a trained "
            "generative model). " + (f"Generating tool: {', '.join(vendors)} (from \"{'; '.join(source)[:100]}\"). " if vendors
                                     else "No known AI tool is named by that action or the claim generator. ") + notes.strip(),
            {v: 6 for v in vendors}))
    elif edited_ai:
        source, vendors = tool_of(edited_ai)
        findings.append(finding(
            "provenance", 4.5, "C2PA Content Credentials record an AI edit",
            "An action asserts digitalSourceType = compositeWithTrainedAlgorithmicMedia: part of the asset was generated "
            "or altered by a generative model. " + (f"Tool that made the edit: {', '.join(vendors)}. " if vendors else "")
            + notes.strip(), {v: 4 for v in vendors}))
    elif capture:
        findings.append(finding(
            "provenance", -2.5, "C2PA Content Credentials record camera capture",
            f"A c2pa.created action asserts digitalSourceType = {capture[0][2]}, how C2PA cameras and phones label real "
            "captures." + notes))
    elif created and (vendors := tool_of(created)[1]):
        # Some generators record only "created" without a source type; the creating tool still counts.
        findings.append(finding(
            "provenance", 4.0, "C2PA manifest records creation by an AI tool",
            f"A c2pa.created action was performed by {', '.join(vendors)}, though no AI digitalSourceType is stated." + notes,
            {v: 4 for v in vendors}))
    else:
        findings.append(finding(
            "context", 0, "Content Credentials present",
            ("A manifest was found but no creation action in it asserts generative AI or names a known generator. "
             if generators or actions else "A manifest was found but its claim and actions could not be decoded. ")
            + "C2PA is also used by cameras and editors, so its presence alone is not evidence of AI." + notes))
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
