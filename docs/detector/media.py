"""Image, video and audio analyzers."""
import io
import re
import wave
import xml.etree.ElementTree as ET

import numpy as np
from PIL import Image

from . import provenance
from .core import finding

SD = "Stability AI (Stable Diffusion)"
GEN_SIZES = {(512, 512), (768, 768), (1024, 1024), (1024, 1536), (1536, 1024), (1024, 1792), (1792, 1024),
             (1344, 768), (768, 1344), (832, 1216), (1216, 832), (896, 1152), (1152, 896), (2048, 2048),
             (1408, 768), (768, 1408), (1280, 1280), (1456, 816), (816, 1456), (928, 1232), (1232, 928)}


def _text(v):
    if isinstance(v, bytes):
        return v.replace(b"\x00", b"").decode("utf-8", "replace")
    return str(v)


# ----------------------------------------------------------------- images ---
def image(data: bytes, pixels_only=False):
    findings, info = ([], {}) if pixels_only else provenance.scan(data)
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception as e:  # noqa: BLE001
        findings.append(finding("context", 0, "Could not decode image pixels", f"{type(e).__name__}: {e}. Only byte-level provenance was checked."))
        return findings, info
    info.update(format=img.format, width=img.width, height=img.height)

    if not pixels_only:
        findings += _generator_metadata(img, info)
    findings += pixel_forensics(img, info)
    return findings, info


def _generator_metadata(img, info):
    out = []
    meta = {k: _text(v) for k, v in img.info.items() if isinstance(v, (str, bytes)) and k != "icc_profile"}
    exif = img.getexif()
    sub = exif.get_ifd(0x8769) if exif else {}
    make, model, software = exif.get(271), exif.get(272), exif.get(305)
    comment = _text(sub.get(37510, "")) + " " + _text(exif.get(270, ""))
    info["exif"] = {k: _text(v) for k, v in {"Make": make, "Model": model, "Software": software}.items() if v}
    info["text_chunks"] = sorted(meta.keys())

    params = meta.get("parameters", "") or (comment if "Steps:" in comment else "")
    if "Steps:" in params and ("Sampler" in params or "CFG" in params):
        ckpt = re.search(r"Model: ([^,\n]+)", params)
        fam = "Black Forest Labs (FLUX)" if ckpt and "flux" in ckpt.group(1).lower() else SD
        out.append(finding("provenance", 5.0, "Stable Diffusion WebUI generation parameters",
                           "The file stores the prompt and sampler settings the way AUTOMATIC1111 / Forge write them"
                           + (f" (checkpoint: {ckpt.group(1).strip()})" if ckpt else "") + f". Excerpt: \"{params[:140]}\"",
                           {fam: 6}))
    if any(k in meta for k in ("workflow", "prompt")) and "class_type" in (meta.get("prompt", "") + meta.get("workflow", "")):
        blob = meta.get("prompt", "") + meta.get("workflow", "")
        ckpt = re.search(r'"(?:ckpt_name|unet_name)":\s*"([^"]+)"', blob)
        name = ckpt.group(1) if ckpt else ""
        fam = "Black Forest Labs (FLUX)" if "flux" in name.lower() else SD
        out.append(finding("provenance", 5.0, "ComfyUI workflow graph embedded",
                           "ComfyUI saves its full node graph as JSON in PNG text chunks" + (f" (model file: {name})" if name else "") + ".",
                           {fam: 5, "ComfyUI pipeline (open-weight model)": 2}))
    for key, label in (("invokeai_metadata", "InvokeAI"), ("sd-metadata", "InvokeAI"), ("fooocus_scheme", "Fooocus")):
        if key in meta:
            out.append(finding("provenance", 5.0, f"{label} generation metadata", f"PNG chunk \"{key}\" is written by {label}.", {SD: 5}))
    fields = {"EXIF Software": software}
    for key in ("Software", "Generator", "CreatorTool"):
        if key in meta:
            fields[f"{img.format} {key}"] = meta[key]
    xmp = meta.get("XML:com.adobe.xmp") or meta.get("xmp")
    if xmp:
        try:
            root = ET.fromstring(xmp)
        except ET.ParseError:
            root = None
        if root is not None:
            for node in root.iter():
                for key, value in [(node.tag, node.text), *node.attrib.items()]:
                    if key == "{http://ns.adobe.com/xap/1.0/}CreatorTool" and value:
                        fields["XMP CreatorTool"] = value
                    if key == "{http://iptc.org/std/Iptc4xmpExt/2008-02-29/}DigitalSourceType" and value:
                        source = value.rstrip("/").rsplit("/", 1)[-1].lower()
                        if source in ("trainedalgorithmicmedia", "compositewithtrainedalgorithmicmedia"):
                            out.append(finding("provenance", 4, "IPTC DigitalSourceType declares AI use",
                                               f"Unsigned XMP source type: {source}."))
    for field, value in fields.items():
        if value:
            out.extend(provenance.generator_field(field, value))
    description = meta.get("Description", "") + " " + comment
    if re.search(r"Job ID: ?[0-9a-f]{8}-[0-9a-f]{4}", description, re.I):
        out.append(finding("provenance", 4, "Midjourney job metadata",
                           "The image description contains a Midjourney-style job ID.", {"Midjourney": 5}))

    if make and model and (sub.get(33434) or sub.get(33437)):
        out.append(finding("provenance", -1.5, f"Camera EXIF present ({make} {model})",
                           "Make, model and exposure settings are recorded. Consistent with a real capture, though EXIF is easily copied onto another image."))
    elif not exif and not out:
        out.append(finding("context", 0, "No EXIF or generator metadata",
                           "Metadata is absent. That is normal for AI output, but also for screenshots and anything re-saved by social media or chat apps, so it proves nothing by itself."))
    return out


def pixel_forensics(img, info):
    out = []
    w, h = img.size
    if (w, h) in GEN_SIZES:
        out.append(finding("forensic", 0.5, f"Dimensions {w}x{h} match a common generator output size",
                           "Cameras rarely produce these exact sizes; diffusion models do by default. Cropping or resizing also produces them."))
    if min(w, h) < 128:
        return out
    g = np.asarray(img.convert("L"), dtype=np.float64)
    n = min(1024, (min(w, h) // 2) * 2)
    y0, x0 = (h - n) // 2, (w - n) // 2
    g = g[y0:y0 + n, x0:x0 + n]

    # Sensor-noise floor in flat regions
    blur = (g[:-2, :-2] + g[:-2, 1:-1] + g[:-2, 2:] + g[1:-1, :-2] + g[1:-1, 1:-1] + g[1:-1, 2:] + g[2:, :-2] + g[2:, 1:-1] + g[2:, 2:]) / 9
    res = g[1:-1, 1:-1] - blur
    b = 32
    k = (res.shape[0] // b) * b
    rb = res[:k, :k].reshape(k // b, b, k // b, b).swapaxes(1, 2).reshape(-1, b * b)
    gb = g[1:k + 1, 1:k + 1].reshape(k // b, b, k // b, b).swapaxes(1, 2).reshape(-1, b * b)
    order = np.argsort(gb.std(axis=1))
    flat = order[: max(4, len(order) // 5)]
    noise = float(np.median(rb[flat].std(axis=1)))
    info["noise_floor"] = round(noise, 3)
    if noise < 0.05 or g.std() < 4:
        out.append(finding("context", 0, "Flat or graphic image - pixel forensics skipped",
                           "The image has essentially no texture or noise (a render, gradient, screenshot or logo). "
                           "Noise and spectrum statistics are only meaningful for photo-like content."))
        return out
    if noise < 0.25:
        out.append(finding("forensic", 0.5, f"Very low noise floor in flat regions ({noise:.2f})",
                           "Smooth areas contain almost no sensor noise. Typical of synthetic or digitally rendered images; also of heavy denoising, screenshots and graphics."))
    elif noise > 0.9:
        out.append(finding("forensic", -0.4, f"Sensor-like noise in flat regions ({noise:.2f})",
                           "Smooth areas carry fine-grained noise, as camera sensors produce. Noise can be added synthetically, so this is weak."))

    # Frequency spectrum: radial slope and off-axis periodic peaks
    win = np.hanning(n)
    P = np.abs(np.fft.fftshift(np.fft.fft2((g - g.mean()) * np.outer(win, win)))) ** 2
    yy, xx = np.indices(P.shape)
    c = n // 2
    r = np.hypot(yy - c, xx - c).astype(int)
    radial = np.bincount(r.ravel(), P.ravel()) / np.maximum(1, np.bincount(r.ravel()))
    lo, hi = max(4, int(0.03 * n)), int(0.45 * n)
    rr = np.arange(lo, hi)
    slope = float(np.polyfit(np.log(rr), np.log(radial[lo:hi] + 1e-9), 1)[0])
    info["spectral_slope"] = round(slope, 2)
    ratio = P / (radial[np.minimum(r, len(radial) - 1)] + 1e-9)
    mask = (r > 0.12 * n) & (r < 0.48 * n) & (np.abs(yy - c) > 3) & (np.abs(xx - c) > 3)
    peaks = int(np.count_nonzero(ratio[mask] > 35))
    info["spectral_peaks"] = peaks
    if 6 <= peaks <= 400:  # thousands of "peaks" means a degenerate spectrum, not a grid artifact
        out.append(finding("forensic", 0.7, f"Periodic peaks in the frequency spectrum ({peaks})",
                           "Isolated off-axis spikes in the 2-D Fourier spectrum are the classic fingerprint of generator upsampling layers. "
                           "Regular real-world textures (fabric, screens, fences) and halftone printing also cause them."))
    if slope < -3.6:
        out.append(finding("forensic", 0.3, f"Steep spectral fall-off (slope {slope:.2f})",
                           "High-frequency detail decays faster than in typical photographs (about -2 to -3). Seen in some diffusion output, and in blurred or heavily compressed images."))
    return out


# ------------------------------------------------------------------ video ---
def video(data: bytes, frame: bytes | None = None):
    findings, info = provenance.scan(data)
    findings.extend(provenance.container_generator(data))
    head = data[:16]
    info["container"] = ("MP4/MOV" if b"ftyp" in head else "WebM/Matroska" if head[:4] == b"\x1a\x45\xdf\xa3"
                         else "AVI" if head[:4] == b"RIFF" else "unknown")
    if re.search(rb"com\.apple\.quicktime\.(make|model)|com\.android\.(version|manufacturer)|\xa9mak|\xa9mod", data):
        findings.append(finding("provenance", -1.2, "Capture-device metadata in container",
                                "The container records a phone / camera make or OS version. Consistent with a real recording; can be copied."))
    lavf = re.search(rb"Lavf\d+\.\d+\.\d+", data)
    if lavf:
        info["encoder"] = lavf.group(0).decode()
        findings.append(finding("forensic", 0.3, f"Muxed by FFmpeg ({info['encoder']})",
                                "Generator pipelines export through FFmpeg, and so does almost every converter and downloader. Phones and cameras do not. Very weak signal."))
    if frame:
        f2, i2 = image(frame, pixels_only=True)
        for f in f2:
            f["title"] = "Sampled frame: " + f["title"]
        findings += f2
        info["frame"] = i2
    else:
        findings.append(finding("context", 0, "No frame analysed", "Only the container was inspected. Frame-level forensics need a decodable frame from the browser."))
    findings.append(finding("context", 0, "Temporal deepfake analysis not performed",
                            "Face-boundary flicker, blink rate and lip-sync checks need a trained video model; this tool reports provenance and single-frame statistics only."))
    return findings, info


# ------------------------------------------------------------------ audio ---
def audio(data: bytes):
    findings, info = provenance.scan(data)
    findings.extend(provenance.container_generator(data))
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        try:
            with wave.open(io.BytesIO(data)) as wf:
                sr, ch, sw = wf.getframerate(), wf.getnchannels(), wf.getsampwidth()
                raw = wf.readframes(min(wf.getnframes(), sr * 60))
            info.update(sample_rate=sr, channels=ch, bits=sw * 8)
            if ch == 1 and sr in (16000, 22050, 24000):
                findings.append(finding("forensic", 0.4, f"Mono {sr} Hz - a typical TTS output format",
                                        "Many speech-synthesis systems emit mono audio at 16 / 22.05 / 24 kHz. Telephony and voice memos can too."))
            if sw == 2:
                x = np.frombuffer(raw, dtype="<i2").astype(np.float64)[::ch]
                fl = max(1, sr // 50)
                k = (len(x) // fl) * fl
                if k:
                    rms = np.sqrt((x[:k].reshape(-1, fl) ** 2).mean(axis=1))
                    silent = float((rms == 0).mean())
                    info["digital_silence"] = round(silent, 3)
                    if silent > 0.02:
                        findings.append(finding("forensic", 0.6, f"Digital silence in {silent:.0%} of frames",
                                                "Pauses are exact zeros with no room tone or line noise. Microphone recordings always carry a noise floor; "
                                                "synthesized or heavily gated audio does not."))
                    elif rms.min() > 2:
                        findings.append(finding("forensic", -0.3, "Continuous noise floor", "Background noise persists through pauses, as in a microphone recording."))
        except Exception as e:  # noqa: BLE001
            findings.append(finding("context", 0, "WAV parse failed", str(e)))
    else:
        info["container"] = "MP3" if data[:3] == b"ID3" or data[:2] in (b"\xff\xfb", b"\xff\xf3") else "other"
        findings.append(finding("context", 0, "Signal analysis limited to WAV", "Compressed audio was checked for provenance and metadata only."))
    findings.append(finding("context", 0, "Inaudible watermarks cannot be read here",
                            "Google SynthID (Lyria, Gemini audio) and vendor watermarks need the vendor's detector. ElevenLabs offers an AI Speech Classifier for its own output."))
    return findings, info
