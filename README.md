# AggieShield: AI Provenance & Model Attribution Lab

CSCE 477 (Cybersecurity), Dr. Kumar, Texas A&M University.

Given a threat vector, an incident summary, and/or an artifact (text, image, video, audio), AggieShield estimates
whether the content was AI-generated, which model family most likely produced it, and how that fits the attack.
It is a static site: the Python detection code runs in the visitor's browser through Pyodide (WebAssembly), so
nothing pasted or uploaded leaves their device and there is no server to run.

## Run locally

```bash
python3 -m http.server 5477 --directory docs
```

Open http://localhost:5477. The first load downloads the Python runtime (about 15 MB) from the jsDelivr CDN;
after that the browser caches it. The three sample buttons under the text box demo an AI-written phish, a human
message, and a hidden-character prompt-injection payload.

## Deploy to GitHub Pages on a subdomain

1. Push this folder to its own GitHub repository.
2. Repository Settings -> Pages -> Source: "Deploy from a branch", branch `main`, folder `/docs`.
3. In the same Pages settings, set Custom domain to the subdomain (for example `aggieshield.mangalwedhe.com`).
   GitHub adds a `docs/CNAME` file for you.
4. At the DNS provider, add a CNAME record: name `aggieshield`, value `<github-username>.github.io`. The
   existing record for the main site does not cover a new subdomain.
5. Wait for DNS to propagate, then tick "Enforce HTTPS" in Pages settings.

`docs/.nojekyll` must stay: without it GitHub Pages skips files starting with an underscore.

## How it decides

Each analyzer emits *findings*. A finding has a log-odds weight (positive = AI, negative = human), an evidence
tier, and optional per-model attribution points. `detector/core.py` sums them and converts to a probability.

| Tier | Examples | Strength |
|---|---|---|
| Provenance | C2PA Content Credentials, IPTC `digitalSourceType: trainedAlgorithmicMedia`, Stable Diffusion `parameters` chunk, ComfyUI workflow JSON, Midjourney Job ID, generator names in metadata | Strong, uncapped |
| Artifact | ChatGPT `oaicite` / `【4†source】` / `utm_source=chatgpt.com`, Gemini `[cite: N]`, Claude artifact markup, Llama / Mistral / Gemma / DeepSeek template tokens, U+202F and zero-width characters, "As an AI language model" | Strong, uncapped |
| Stylometric | LLM-favoured vocabulary, em-dash density, "not just X, but Y", burstiness, connective openers, model-specific phrasing | Weak, capped at ±2.0 |
| Forensic | Fourier-spectrum peaks, noise floor, generator output sizes, digital silence in audio | Weak, capped at +0.9 |

The caps are the central design decision: style or pixel statistics alone can reach at most "Likely AI-generated"
(style) or "Inconclusive" (pixels). Only provenance or a hard artifact produces a high-confidence verdict. The
score is clamped to 1–99% because no detector is proof.

Model attribution uses the same findings. Each result states its basis: an embedded provenance claim, a
model-specific artifact, or only a stylistic resemblance.

The threat panel is independent of AI-origin: it scores social-engineering pressure (urgency, credential and
payment requests, suspicious links), flags Unicode tag-character smuggling and bidi overrides, and maps the
vector to MITRE ATT&CK / ATLAS techniques.

## Known limits (worth stating in the presentation)

- **Invisible watermarks are not read.** Google SynthID (image, audio, video, text) and Anthropic's Claude text
  watermark need the vendor's detector and keys. Anthropic's detector is in private preview; Google's is a web
  portal. The UI reports these as "not checkable here" instead of guessing. A static site cannot call
  Google's paid Vertex AI verification endpoint, because that needs a secret key on a server.
- **C2PA signatures are not validated.** The tool reads the manifest's claims by byte scan. Confirm the
  signature chain with `c2patool` or contentcredentials.org/verify.
- **Absence proves nothing.** Screenshots, re-saves and social platforms strip metadata. Paraphrasing removes
  style tells. Unsigned metadata can be forged.
- **Stylometry drifts.** Favoured words change with every model generation ("delve" has already faded). The
  word lists in `detector/text.py` need periodic refresh, and formal human writing can trip them.
- **Browser limits.** Files over 100 MB are refused, and analysis runs on the page's main thread, so a large
  image freezes the page for a moment.
- **Video and audio are shallow.** Video gets container provenance plus single-frame pixel statistics (frame
  extracted in the browser). There is no temporal deepfake model. Signal analysis for audio covers WAV only.
- **Tested on synthetic samples only.** The analyzers were exercised with constructed test files (see below),
  not a labelled real-world corpus, so there are no measured false-positive / false-negative rates.
- **MITRE technique IDs** were written from memory of the frameworks; check them against attack.mitre.org and
  atlas.mitre.org before citing.

## Layout

```
docs/index.html, style.css, app.js   single-page UI; app.js loads Pyodide and calls engine.analyze()
docs/engine.py                       entry point: routes input to analyzers, returns JSON
docs/detector/core.py                evidence model, capped log-odds fusion, attribution
docs/detector/provenance.py          C2PA / IPTC / metadata byte scan (all file types)
docs/detector/text.py                hidden characters, chat artifacts, stylometry, model quirks
docs/detector/media.py               image, video, audio analyzers
docs/detector/threat.py              threat vectors, social-engineering scoring, framework mapping
```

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
