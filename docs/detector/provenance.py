"""Byte-level provenance scan shared by image, video and audio analyzers.

Looks for:
  * C2PA / Content Credentials manifests (JUMBF boxes) and the signer / tool named in them
  * IPTC DigitalSourceType (trainedAlgorithmicMedia etc.), signed or unsigned
  * Generator names left in XMP / EXIF / container metadata

Limitation: the C2PA signature chain is NOT cryptographically validated here.
A manifest's presence and its claims are reported; verify the signature with
c2patool or https://contentcredentials.org/verify before treating it as proof.
"""
import re
from .core import finding

# (pattern, model family, human label). Patterns are kept >= 4 bytes to avoid
# chance matches inside compressed pixel data.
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

# Generator names that may sit in plain (unsigned) metadata anywhere in the file.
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

AI_SOURCE_TYPES = {
    "trainedalgorithmicmedia": "created entirely by a trained generative model",
    "compositewithtrainedalgorithmicmedia": "edited / composited using a generative model",
    "algorithmicmedia": "created by an algorithm (non-trained)",
    "compositesynthetic": "composite including synthetic elements",
}
CAPTURE_SOURCE_TYPES = {"digitalcapture", "computationalcapture", "negativefilm", "positivefilm", "print"}


def scan(data: bytes):
    """Return (findings, info) for a raw file."""
    findings, info = [], {}

    has_c2pa = b"c2pa" in data and (b"jumb" in data or b"jumd" in data or b"c2pa.claim" in data)
    source_types = {m.lower().decode() for m in re.findall(rb"digitalsourcetype/([A-Za-z]+)", data, re.I)}
    ai_types = source_types & set(AI_SOURCE_TYPES)
    capture_types = source_types & CAPTURE_SOURCE_TYPES
    info["c2pa"] = has_c2pa
    info["digitalSourceType"] = sorted(source_types)

    vendors = []
    if has_c2pa:
        first = data.find(b"c2pa")
        last = data.rfind(b"c2pa")
        region = data[max(0, first - 256): last + 8192]
        for pat, label in C2PA_VENDORS:
            if re.search(pat, region):
                vendors.append(label)
        actions = sorted({a.decode() for a in re.findall(rb"c2pa\.(created|opened|edited|placed|converted|published)", region)})
        info["c2pa_actions"] = actions
        info["c2pa_vendors"] = vendors

    if has_c2pa and ai_types:
        models = {v: 6 for v in vendors} if not capture_types else {}
        findings.append(finding(
            "provenance", 6.0, "C2PA Content Credentials declare AI generation",
            f"A C2PA manifest is embedded and asserts digitalSourceType = {', '.join(sorted(ai_types))} "
            f"({AI_SOURCE_TYPES[sorted(ai_types)[0]]}). "
            + (f"Tool / signer named in the manifest: {', '.join(vendors)}. " if vendors else "No known generator name found in the manifest. ")
            + "Signature not validated locally - confirm with c2patool or contentcredentials.org/verify.",
            models))
    elif has_c2pa and capture_types and not ai_types:
        findings.append(finding(
            "provenance", -2.5, "C2PA Content Credentials declare camera capture",
            f"Manifest asserts digitalSourceType = {', '.join(sorted(capture_types))}. "
            "This is how C2PA-enabled cameras and phones label real captures. Signature not validated locally."))
    elif has_c2pa:
        ai_only = [v for v in vendors if not v.startswith(("Google", "Microsoft"))]
        if ai_only:
            findings.append(finding(
                "provenance", 4.5, "C2PA manifest signed by / naming an AI generator",
                f"A C2PA manifest is present and names {', '.join(ai_only)}, but no explicit AI digitalSourceType "
                "was found (some generators record only c2pa.opened / c2pa.converted actions). "
                "Signature not validated locally.",
                {v: 5 for v in ai_only}))
        else:
            findings.append(finding(
                "provenance", 0.0, "C2PA manifest present, no AI assertion",
                "Content Credentials are embedded"
                + (f" (names: {', '.join(vendors)})" if vendors else "")
                + " but nothing in them asserts generative AI. C2PA is also used by cameras and editors, "
                "so its presence alone is not evidence of AI."))
    elif ai_types:
        findings.append(finding(
            "provenance", 4.0, "IPTC DigitalSourceType marks this as AI media (unsigned)",
            f"XMP/IPTC metadata contains digitalSourceType = {', '.join(sorted(ai_types))}. "
            "Midjourney, Google, OpenAI and Meta-labelled media carry this field. It is unsigned, so it is easy "
            "to strip and possible to forge, but there is little incentive to add it to a real photo."))

    seen = set(vendors)
    for pat, label in META_VENDORS:
        m = re.search(pat, data)
        if m and label not in seen:
            seen.add(label)
            findings.append(finding(
                "provenance", 3.5, f"Generator name in file metadata: {label}",
                f"The string \"{m.group(0).decode('latin1')}\" appears in the file's metadata. "
                "Unsigned metadata is trivially editable, but generator names rarely appear in authentic captures.",
                {label: 4}))

    mj = re.search(rb"Job ID: ?[0-9a-f]{8}-[0-9a-f]{4}", data)
    if mj and "Midjourney" not in seen:
        findings.append(finding(
            "provenance", 4.0, "Midjourney job metadata",
            "The description field contains a Midjourney-style \"Job ID\", which Midjourney writes alongside the prompt.",
            {"Midjourney": 5}))

    return findings, info
