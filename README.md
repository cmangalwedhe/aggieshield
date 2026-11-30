# AggieShield: AI Provenance & Model Attribution Lab

CSCE 477 (Cybersecurity), Dr. Kumar, Texas A&M University.

## Team Alpha

- Chinmay Mangalwedhe
- Hitansh Mendiratta
- Charvi Pattila
- Kade Mertins
- Kenny Le
- Alex Pierce

## Overview

AggieShield takes suspicious content from an attack (an email, a message, a document, an image, a video or an
audio clip) and estimates:

1. **Was it AI-generated?** A 1–99% likelihood with a verdict and an evidence-strength rating.
2. **Which model or tool made it?** The vendor or model family, with the basis for that claim (embedded
   provenance, a leaked model-specific artifact, a calibrated classifier, or only a stylistic resemblance).
3. **What kind of attack is it?** The likely threat vector (phishing, BEC, vishing, deepfake, prompt
   injection and others), social-engineering pressure, MITRE ATT&CK / ATLAS techniques, and what evidence to
   collect.

Every verdict comes with the list of signals behind it, each with its weight, so a reader can see *why* the tool
reached its conclusion and how far to trust it.

It is a static website. The detection code is Python, but it runs inside the visitor's browser through
[Pyodide](https://pyodide.org) (Python compiled to WebAssembly), so nothing pasted or uploaded leaves the device
and there is no server to run.

Live site: https://cmangalwedhe.github.io/aggieshield/

## What it accepts

| Input | Formats |
|---|---|
| Text | Pasted text, `.txt`, `.md`, source code |
| Email | `.eml`, including its attachments, which are analysed too |
| Documents | HTML, PDF, Word / Excel / PowerPoint (`.docx`, `.xlsx`, `.pptx` and macro-enabled variants) |
| Images | PNG, JPEG, WebP, GIF, TIFF, AVIF and others the browser and Pillow can decode |
| Video | MP4, MOV, WebM, MKV, AVI (container metadata plus one frame extracted by the browser) |
| Audio | WAV (signal analysis), MP3 / M4A / OGG / FLAC (metadata only) |
| Incident summary | Free text describing the incident, with or without an artifact |

Files over 100 MB are refused because they have to fit in browser memory.

## How it decides

Each analyzer emits *findings*. A finding has a log-odds weight (positive points toward AI, negative toward
human), an evidence tier, and optional points toward specific models. `docs/detector/core.py` adds the weights
per tier, applies each tier's cap, and converts the total to a probability.

| Tier | Examples | Strength |
|---|---|---|
| Provenance | C2PA Content Credentials (the manifest's box structure is parsed and its actions read), IPTC `digitalSourceType: trainedAlgorithmicMedia`, Stable Diffusion `parameters` chunk, ComfyUI workflow JSON, Midjourney job IDs, generator names in metadata | Strong, uncapped |
| Artifact | ChatGPT `【4†source】` and `utm_source=chatgpt.com`, Gemini `[cite: N]`, copied "ChatGPT / Claude / Gemini can make mistakes" footers, Claude Code commit trailers, Llama / Mistral / Gemma / DeepSeek template tokens, U+202F and zero-width characters, "As an AI language model" | Strong, uncapped |
| Classifier | Character and word n-gram logistic regression trained on LMArena 2025 chat replies; names a family only above that family's calibrated confidence cut-off | Medium for naming a family; does not move the AI score |
| Stylometric | LLM-favoured vocabulary, em-dash density, "not just X, but Y", burstiness, connective openers, a few vendor-specific phrasings | Weak, capped at ±2.0 |
| Forensic | Fourier-spectrum peaks, noise floor, generator output sizes, digital silence in audio | Weak, capped at +0.9 |

The caps are the central design decision. Style or pixel statistics alone can reach at most "Likely
AI-generated" (style) or "Inconclusive" (pixels). Only provenance or a hard artifact produces a high-confidence
verdict, and the score never reaches 0% or 100% because no detector is proof.

Model attribution uses the same findings. A vendor is named outright only from provenance or a model-specific
artifact. Style hints name a model only when one clearly leads; formatting habits that every chatbot shares
(bold-label bullets, `---` dividers, em-dashes) raise the AI score but never name a vendor. When nothing
model-specific is found, the result says **Unattributed**.

The threat panel is independent of AI-origin. It infers the attack type from the artifact (email headers,
risky attachments, QR codes, macros, hidden text and so on), scores social-engineering pressure (urgency,
credential and payment requests, suspicious links), flags hidden-character smuggling and prompt injection, and
maps the vector to MITRE ATT&CK / ATLAS techniques.

## Dependencies

**To use the website:** a current desktop or mobile browser (Chrome, Edge, Firefox or Safari) and an internet
connection on first load. The page downloads the Python runtime, numpy and Pillow (about 15 MB in total) from
the jsDelivr CDN using Pyodide 0.26.4; the browser caches them after that. Nothing needs installing.

**To run it locally or run the tests:**

| Dependency | Version | Used for |
|---|---|---|
| Python | 3.10 or newer (developed on 3.14) | Local web server and the test suite |
| numpy | any recent | Image and audio signal analysis, the text classifier |
| Pillow | any recent | Image decoding and metadata |
| git | any | Cloning the repository |

numpy and Pillow are listed in `requirements.txt`. Everything else the detector uses is the Python standard
library. There are no JavaScript build tools: the front end is plain HTML, CSS and JavaScript.

## Installation

Clone the repository:

```bash
git clone https://github.com/cmangalwedhe/aggieshield.git
```

```bash
cd aggieshield
```

Create a virtual environment and install the Python dependencies (only needed for the tests; the website itself
needs nothing installed):

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -r requirements.txt
```

On Windows, use `.venv\Scripts\pip` and `.venv\Scripts\python` in place of `.venv/bin/pip` and
`.venv/bin/python`.

## Usage

### In the browser

Serve the `docs` folder with any static web server, for example Python's built-in one:

```bash
python3 -m http.server 5477 --directory docs
```

Open http://localhost:5477. Opening `docs/index.html` directly as a file does not work, because the page fetches
its Python modules over HTTP.

1. Wait for the status line to read "engine ready" (a few seconds on first load).
2. Optionally pick a **Threat vector** (or leave it on Auto-detect) and type an **Incident summary**.
3. Either paste content in the **Text** tab, or switch to the **File** tab and drop in a file.
4. Click **Analyze**.

The three sample buttons under the text box load demo inputs: an AI-written phishing email, an informal human
message, and a payload hidden in invisible Unicode characters.

Each result card shows:

- **AI-generation likelihood** and verdict, with the evidence strength (High only when provenance or a hard
  artifact was found).
- **Likely source model**, with the basis for each candidate.
- **Evidence**, every finding with its weight and tier.
- **Invisible watermarks**, stating which ones (SynthID, the Claude text watermark) cannot be checked here.
- **Threat context**: attack type, MITRE mapping, social-engineering indicators, and evidence to collect.

### From Python

The same entry point the website calls can be used directly, which is handy for batch checks:

```python
import json, sys
sys.path.insert(0, "docs")
import engine

result = json.loads(engine.analyze(body="Text to check"))
with open("suspicious.png", "rb") as fh:
    result = json.loads(engine.analyze(file=fh.read(), filename="suspicious.png", mime="image/png"))
print(result["artifacts"][0]["verdict"], result["artifacts"][0]["attribution"])
```

`analyze()` takes `vector`, `summary`, `body`, `file` (bytes), `filename`, `mime` and `frame` (PNG bytes of one
video frame), and returns a JSON string with `artifacts` (one per analysed item) and `threat`.

## Testing

The test suite calls `engine.analyze()`, the same function the website runs, on constructed inputs and checks the
verdict, the model named and the threat context. It uses only the standard library's `unittest`, so no test
framework needs installing. From the repository root:

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Expected result: `Ran 23 tests ... OK (expected failures=1)`. The run takes about a second.

| Test group | What it checks |
|---|---|
| `TextVerdicts` | An AI-written phish scores as AI with high social-engineering pressure; an informal human message does not; hidden Unicode smuggling and visible prompt-injection text are flagged as security findings |
| `TextAttributionFromArtifacts` | Leaked ChatGPT, Gemini, Claude Code, Llama and DeepSeek artifacts name the right vendor |
| `TextAttributionFromStyle` | ChatGPT, Claude and Gemini style samples never lead with a different vendor |
| `Images` | Stable Diffusion and ComfyUI/FLUX metadata and an AI C2PA manifest name the right tool; a camera C2PA manifest and a camera-EXIF photo read as human; plain images and graphics are not called AI |
| `AudioVideo` | WAV signal checks run without overclaiming; video container and frame are analysed |
| `Documents` | An email and its HTML attachment are both analysed; HTML login pages, PDF text and generator, and hidden AI instructions in a Word file are detected |
| `InputHandling` | Unsupported files and empty submissions give clear errors; a summary alone still returns threat context |

The one expected failure, `test_pdf_text_is_read_from_uncompressed_streams`, documents a known gap: text in PDFs
saved without stream compression is not extracted yet. If that is fixed, the test will report an "unexpected
success"; remove the `@unittest.expectedFailure` marker then.

All test inputs are built in `tests/samples.py`. The vendor-style text samples are imitations of each vendor's
typical formatting, not real model output, so passing tests show the logic behaves as designed; they do not
measure accuracy on real-world content.

**Reproducing the report's results.** `tests/reproduce_results.py` regenerates the numbers in Section V of the
final report: the engine's output on the 23 constructed inputs (Table III), the held-out classifier metrics stored
in `docs/detector/text_model.json` (Table IV), and local timing. From the repository root:

```bash
.venv/bin/python tests/reproduce_results.py
```

Expected: `inputs=23 scored_artifacts=24 wrong_vendor=0/24`, held-out AUC 0.983 on 4,412 replies, and precision
when a family is named of 0.782. Timing varies by machine.

**Retraining the classifier.** `tools/` contains the pipeline that produced `docs/detector/text_model.json`.
It needs scikit-learn, scipy, pyarrow, fsspec and aiohttp in addition to `requirements.txt`. The detector head
(human vs AI) trains on a sample of RAID (Dugan et al., ACL 2024) plus LMArena replies; the family head trains on
LMArena `arena-human-preference-140k` (2025). The TextSight 2026 control set is used only for evaluation, and
gates the detector's weight in the AI score (AUC >= 0.8 and FPR <= 5% required; it scored 0.799, so the weight is 0).

```bash
python tools/fetch_raid_sample.py --groups 90 --per-model 450 --out data/raid_sample.jsonl
python tools/fetch_arena_sample.py --groups 42 --per-family 2000 --out data/arena_large.jsonl
python tools/fetch_benchmark.py
python tools/train_text_classifier.py --detector data/raid_sample.jsonl data/arena_large.jsonl --family data/arena_large.jsonl
```

Splits use a fixed seed (477). Neither head trains on the other's held-out rows.

**Browser check.** The unit tests run the Python code directly, not through Pyodide. After changing
`docs/app.js` or anything Pyodide loads, also start the local server, wait for "engine ready", and run each of
the three sample buttons plus one image upload, checking the browser console for errors.

**Adding a test.** Add a method to the matching class in `tests/test_engine.py`, building its input in
`tests/samples.py` if it is a file. Assert on the score band and the model named rather than on exact
percentages, which shift whenever weights are tuned.

## Deploying to GitHub Pages

The site is published from the `docs` folder of the `main` branch.

1. Repository Settings → Pages → Source: "Deploy from a branch", branch `main`, folder `/docs`.
2. To use a custom subdomain, enter it under Custom domain (for example `aggieshield.mangalwedhe.com`). GitHub
   commits a `docs/CNAME` file.
3. At the DNS provider, add a CNAME record: name `aggieshield`, value `cmangalwedhe.github.io`. A record for the
   main site does not cover a new subdomain.
4. Once GitHub's DNS check passes, tick "Enforce HTTPS".

`docs/.nojekyll` must stay; without it GitHub Pages skips files whose names start with an underscore.

## Project layout

```
docs/                       the website (published by GitHub Pages)
  index.html, style.css     page and Texas A&M / terminal styling
  app.js                    loads Pyodide, passes input to engine.analyze(), renders results
  engine.py                 entry point: routes each input to its analyzer, returns JSON
  detector/core.py          evidence model, capped log-odds fusion, model attribution
  detector/provenance.py    C2PA manifest parsing, IPTC and generator metadata (all file types)
  detector/text.py          hidden characters, chat artifacts, stylometry, vendor phrasing
  detector/classifier.py    trained n-gram classifier (weights in text_model.json)
  detector/document.py      email, HTML, PDF and Office parsers
  detector/media.py         image, video and audio analyzers
  detector/threat.py        attack-type inference, social-engineering scoring, MITRE mapping
tests/
  test_engine.py            end-to-end test suite
  samples.py                constructed test inputs
  reproduce_results.py      regenerates the report's Section V results
tools/
  fetch_*.py                download the RAID, LMArena and TextSight samples
  train_text_classifier.py  trains both classifier heads and writes text_model.json
requirements.txt            numpy and Pillow, for local runs and tests
```

## Known limits

- **Invisible watermarks are not read.** Google SynthID (image, audio, video, text) and Anthropic's Claude text
  watermark need the vendor's detector and keys. Anthropic's detector is in private preview; Google's is a web
  portal. The site says "not checkable here" instead of guessing. A static site cannot call Google's paid
  Vertex AI verification endpoint, because that needs a secret key on a server.
- **C2PA signatures are not validated.** The manifest's claims and actions are read, but the cryptographic
  signature chain is not checked. Confirm it with `c2patool` or contentcredentials.org/verify.
- **Absence proves nothing.** Screenshots, re-saves and social platforms strip metadata. Paraphrasing removes
  style tells. Unsigned metadata can be forged.
- **Text attribution from style is weak.** Plain prose with no leaked artifact usually comes back
  Unattributed. The classifier's measured precision when it names a family ranges from about 65% (DeepSeek) to
  87% (Claude) on held-out 2025 chat replies, and it never names Cohere. Vocabulary habits also drift with each model
  release.
- **Training data is not committed.** `tools/` holds the full training pipeline, but the datasets are
  downloaded at training time (`data/` is git-ignored), so retraining needs network access and the three
  public datasets below.
- **Video and audio are shallow.** Video gets container metadata plus single-frame pixel statistics; there is
  no temporal deepfake model. Signal analysis for audio covers WAV only.
- **Browser limits.** Files over 100 MB are refused, and analysis runs on the page's main thread, so a large
  file freezes the page briefly.
- **Tested on constructed samples.** See Testing above; there are no measured false-positive or false-negative
  rates on real-world attack content.
- **MITRE technique IDs** were written from memory of the frameworks; check them against attack.mitre.org and
  atlas.mitre.org before citing.

## Sources

- C2PA guidance and manifest format: https://spec.c2pa.org/specifications/specifications/2.3/guidance/Guidance.html , https://opensource.contentauthenticity.org/docs/manifest/assertions-actions
- Which generators embed C2PA: https://help.bfl.ai/articles/3705384267-c2pa-in-flux-generated-images , https://c2paviewer.com/articles/ai-tools-c2pa-support
- Google SynthID Detector: https://blog.google/technology/ai/google-synthid-ai-content-detector/
- Anthropic watermarking: https://support.claude.com/en/articles/16266773-how-claude-marks-ai-generated-content , https://techcrunch.com/2026/08/11/anthropic-says-it-will-watermark-text-generated-by-its-ai-models/
- Watermarks without public verification: https://arxiv.org/pdf/2609.09604
- Em-dash and Markdown fingerprints by model: https://arxiv.org/abs/2603.27006
- Stylometry on short samples: https://arxiv.org/html/2507.00838v2
- Generator metadata (SD `parameters`, ComfyUI, Midjourney IPTC): https://fast.io/resources/ai-generated-image-metadata-detection-tools/
- Spectral artifacts and their limits: https://openaccess.thecvf.com/content/CVPR2021/papers/Chandrasegaran_A_Closer_Look_at_Fourier_Spectrum_Discrepancies_for_CNN-Generated_Images_CVPR_2021_paper.pdf , https://arxiv.org/pdf/2505.12335
- LLM-generated phishing detection: https://arxiv.org/pdf/2401.09727v1 , https://arxiv.org/pdf/2508.21457v2

Unofficial student project; not affiliated with or endorsed by Texas A&M University.
