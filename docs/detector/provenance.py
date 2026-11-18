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


# JUMBF is a tree of ISO boxes. Each superbox ("jumb") starts with a description box ("jumd") holding
# its label, followed by content boxes ("cbor", "json", ...) or child superboxes. A C2PA manifest store
# is labelled "c2pa"; its children are manifests, and the last one is the active manifest (C2PA spec).
# Each manifest holds a "c2pa.claim" box and a "c2pa.assertions" superbox with e.g. "c2pa.actions".

def _boxes(buf, start, end):
    """Yield (type, payload start, payload end) for consecutive boxes in buf[start:end]."""
    i = start
    while i + 8 <= end:
        size, kind, header = int.from_bytes(buf[i:i + 4], "big"), buf[i + 4:i + 8], 8
        if size == 1:
            if i + 16 > end:
                return
            size, header = int.from_bytes(buf[i + 8:i + 16], "big"), 16
        elif size == 0:
            size = end - i
        if size < header or i + size > end:
            return
        yield kind, i + header, i + size
        i += size


def _label(buf, start, end):
    """Label from a jumd payload: 16-byte type UUID, toggle byte, then a NUL-terminated label if bit 1 is set."""
    if end - start < 17 or not buf[start + 16] & 0x02:
        return ""
    stop = buf.find(b"\x00", start + 17, end)
    return buf[start + 17:stop if stop >= 0 else end].decode("utf-8", "replace")


def _tree(buf, start, end, depth=0):
    node = {"label": "", "content": [], "children": []}
    if depth > 10:
        return node
    for kind, a, b in _boxes(buf, start, end):
        if kind == b"jumd":
            node["label"] = _label(buf, a, b)
        elif kind == b"jumb":
            node["children"].append(_tree(buf, a, b, depth + 1))
        else:
            node["content"].append((kind, buf[a:b]))
    return node


def _jpeg_jumbf(data):
    """Reassemble JUMBF boxes split across JPEG APP11 segments (manifests over 64 KB always are).

    Each APP11 segment carries "JP", a box instance number, a sequence number and box data; every
    segment after the first repeats the box header, which is dropped when joining.
    """
    parts, i = {}, 2
    while i + 4 <= len(data) and data[i] == 0xFF:
        marker = data[i + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        if marker == 0xDA:  # start of scan: no more metadata segments
            break
        length = int.from_bytes(data[i + 2:i + 4], "big")
        seg = data[i + 4:i + 2 + length]
        if marker == 0xEB and seg[:2] == b"JP" and len(seg) > 8:
            parts.setdefault(seg[2:4], []).append((int.from_bytes(seg[4:8], "big"), seg[8:]))
        i += 2 + length
    out = []
    for chunks in parts.values():
        chunks.sort()
        joined = chunks[0][1]
        for _, chunk in chunks[1:]:
            skip = 16 if chunk[:4] == b"\x00\x00\x00\x01" else 8
            joined += chunk[skip:]
        out.append(joined)
    return out


def _manifest_store(data):
    """The C2PA manifest store as a box tree, or None."""
    candidates = _jpeg_jumbf(data) if data[:2] == b"\xff\xd8" else []
    for m in re.finditer(b"jumb", data):  # PNG caBX, MP4 uuid box, raw .c2pa sidecars ...
        if m.start() >= 4:
            size = int.from_bytes(data[m.start() - 4:m.start()], "big")
            if 16 <= size <= len(data) - m.start() + 4:
                candidates.append(data[m.start() - 4:m.start() - 4 + size])
    for box in candidates:
        for kind, a, b in _boxes(box, 0, len(box)):
            if kind == b"jumb":
                tree = _tree(box, a, b)
                if tree["label"] == "c2pa" and tree["children"]:
                    return tree
    return None


def _decode(content):
    """Decode the first CBOR or JSON content box of a superbox."""
    for kind, payload in content:
        try:
            if kind == b"cbor":
                return _cbor(payload, 0)[0]
            if kind == b"json":
                return json.loads(payload.decode("utf-8"))
        except (ValueError, IndexError, UnicodeDecodeError):
            return None
    return None


def _agent_name(agent):
    if isinstance(agent, str):
        return agent
    if isinstance(agent, dict) and isinstance(agent.get("name"), str):
        return agent["name"]
    return ""


def _source_type(value):
    return value.rstrip("/").rsplit("/", 1)[-1].lower() if isinstance(value, str) else ""


UNRESOLVED_AGENT = "an unresolved software agent"


def _manifest_facts(manifest):
    """(claim generator names, [(action, software agent, source type)]) from one manifest node."""
    generators, actions = [], []
    for child in manifest["children"]:
        if child["label"].startswith("c2pa.claim"):
            claim = _decode(child["content"])
            if isinstance(claim, dict):
                if isinstance(claim.get("claim_generator"), str):
                    generators.append(claim["claim_generator"])
                info = claim.get("claim_generator_info")
                for entry in [info] if isinstance(info, dict) else info if isinstance(info, list) else []:
                    if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                        generators.append(entry["name"])
        elif child["label"] == "c2pa.assertions":
            for assertion in child["children"]:
                if assertion["label"].split("__")[0] in ("c2pa.actions", "c2pa.actions.v2"):
                    body = _decode(assertion["content"])
                    if not isinstance(body, dict):
                        continue
                    # C2PA 2.x actions may name their tool by index into this assertion's softwareAgents list.
                    agents = body.get("softwareAgents") if isinstance(body.get("softwareAgents"), list) else []
                    for a in body.get("actions", []) if isinstance(body.get("actions"), list) else []:
                        if not (isinstance(a, dict) and isinstance(a.get("action"), str)):
                            continue
                        agent = _agent_name(a.get("softwareAgent"))
                        index = a.get("softwareAgentIndex")
                        if not agent and index is not None:
                            valid = isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(agents)
                            # An index that does not resolve still means "a tool was named": record it as unknown
                            # so nothing (such as the claim generator) is substituted for it.
                            agent = (_agent_name(agents[index]) if valid else "") or UNRESOLVED_AGENT
                        actions.append((a["action"], agent, _source_type(a.get("digitalSourceType"))))
    return list(dict.fromkeys(generators)), actions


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
CREATE = "c2pa.created"
# Actions that change the asset's content; opened, converted, published, etc. only record history.
EDIT_ACTIONS = {"c2pa.edited", "c2pa.placed", "c2pa.drawing", "c2pa.filtered"}


def scan(data: bytes):
    """Return (findings, info) for a raw file."""
    findings, info = [], {}
    store = _manifest_store(data)
    info["c2pa"] = store is not None
    if store is None:
        return findings, info

    active, ingredients = store["children"][-1], store["children"][:-1]
    generators, actions = _manifest_facts(active)
    info.update(c2pa_generator=generators,
                c2pa_actions=[f"{a}{' by ' + g if g else ''}{' (' + t + ')' if t else ''}" for a, g, t in actions][:12])
    info["digitalSourceType"] = sorted({t for _, _, t in actions if t})

    created_ai = [x for x in actions if x[0] == CREATE and x[2] == "trainedalgorithmicmedia"]
    edited_ai = [x for x in actions if x[2] in AI_SOURCE_TYPES and (x[0] in EDIT_ACTIONS or x[0] == CREATE) and x not in created_ai]
    created = [x for x in actions if x[0] == CREATE]
    capture = [x for x in created if x[2] in CAPTURE_SOURCE_TYPES]

    history = [f"{a.replace('c2pa.', '')} with {g}" for a, g, t in actions if g and (a, g, t) not in created_ai + edited_ai]
    for ing in ingredients:
        g, acts = _manifest_facts(ing)
        if any(a == CREATE and t == "trainedalgorithmicmedia" for a, _, t in acts):
            tool = ", ".join(sorted({v for s in g + [ag for _, ag, _ in acts] for v in _ai_vendors(s)})) or "an unnamed tool"
            history.append(f"an ingredient's own manifest records AI generation by {tool}")
    notes = ((f" History: {'; '.join(history[:4])}." if history else "")
             + " Signature not validated locally - confirm with c2patool or contentcredentials.org/verify.")

    def agent_vendors(entries):
        """AI tools named by the actions themselves (inline or indexed softwareAgent). Never the claim generator."""
        return sorted({v for _, g, _ in entries if g for v in _ai_vendors(g)})

    written_by = f" Manifest written by: {'; '.join(generators)[:100]}." if generators else ""

    if created_ai:
        vendors, points, basis = agent_vendors(created_ai), 6, "named by the creation action itself"
        if not vendors and not any(g for _, g, _ in created_ai):
            # The action names no tool at all; the claim generator wrote this manifest when the asset was
            # created, so it is a weaker, labelled fallback. A named agent always takes precedence.
            vendors, points = sorted({v for s in generators for v in _ai_vendors(s)}), 4
            basis = "from the claim generator (the app that wrote this manifest); the action names no tool"
        findings.append(finding(
            "provenance", 6.0, "C2PA Content Credentials record AI generation",
            "The active manifest's c2pa.created action asserts digitalSourceType = trainedAlgorithmicMedia (created entirely "
            "by a trained generative model). " + (f"Generating tool: {', '.join(vendors)} ({basis})." if vendors
                                                  else "The generating tool is not identified.") + written_by + notes,
            {v: points for v in vendors}))
    elif edited_ai:
        vendors = agent_vendors(edited_ai)  # only an agent on the edit itself names the edit tool
        info["c2pa_ai_edit_tool"] = vendors
        findings.append(finding(
            "provenance", 4.5, "C2PA Content Credentials record an AI edit"
            + (f" made with {', '.join(vendors)}" if vendors else "; editing tool unknown"),
            "An edit in the active manifest asserts digitalSourceType = compositeWithTrainedAlgorithmicMedia: part of the asset "
            "was generated or altered by a generative model" + (f" using {', '.join(vendors)}" if vendors else "")
            + ". The model that produced the original asset is not stated, so no model family is attributed."
            + (" The original was recorded as a camera capture." if capture else "") + written_by + notes))
    elif capture:
        findings.append(finding(
            "provenance", -2.5, "C2PA Content Credentials record camera capture",
            f"The active manifest's c2pa.created action asserts digitalSourceType = {capture[0][2]}, how C2PA cameras and "
            "phones label real captures." + written_by + notes))
    else:
        # A creation record without an AI source type is not evidence of AI, whoever wrote the manifest.
        findings.append(finding(
            "context", 0, "Content Credentials present",
            ("No action in the active manifest asserts generative AI. " if generators or actions
             else "The manifest's claim and actions could not be decoded. ")
            + "C2PA is also used by cameras and editors, so its presence alone is not evidence of AI." + written_by + notes))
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
