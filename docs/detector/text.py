"""Text analyzer: hidden characters, chat-product artifacts, stylometry, model quirks."""
import math
import re
import statistics

from . import classifier
from .core import finding

OPENAI = "OpenAI (GPT / ChatGPT)"
ANTHROPIC = "Anthropic (Claude)"
GOOGLE = "Google (Gemini)"
LLAMA = "Meta (Llama)"
MISTRAL = "Mistral"
DEEPSEEK = "DeepSeek"

# --- Hard artifacts: (regex, title, weight, models, explanation) -------------
ARTIFACTS = [
    (r"\boaicite\b|contentReference\[|【\d+[†:][^】]{0,40}】|\bturn\d+(search|view|news)\d+", "ChatGPT citation tokens", 6.0, {OPENAI: 6},
     "Internal citation markers that ChatGPT's browsing/file tools emit and that leak when a reply is copied."),
    (r"utm_source=(chatgpt\.com|openai)", "ChatGPT link tracking parameter", 5.0, {OPENAI: 6},
     "ChatGPT appends utm_source=chatgpt.com to links it cites."),
    (r"\[cite_start\]|\[cite: ?\d+", "Gemini citation tokens", 5.0, {GOOGLE: 6},
     "Gemini's grounding markers ([cite_start], [cite: N]) leak into copied output."),
    (r"</?antArtifact|\bantml:", "Claude artifact markup", 6.0, {ANTHROPIC: 6},
     "Markup used by Claude's artifact / tool-call format."),
    (r"Co-Authored-By: Claude|Generated with \[?Claude Code", "Claude Code attribution line", 6.0, {ANTHROPIC: 6},
     "The attribution trailer Claude Code adds to commits and pull requests."),
    (r"<\|eot_id\|>|<\|begin_of_text\|>|<\|start_header_id\|>", "Llama 3 chat-template tokens", 6.0, {LLAMA: 6},
     "Special tokens from the Llama 3 prompt template - a raw model completion was pasted."),
    (r"\[/?INST\]|<<SYS>>", "Llama 2 / Mistral instruction tokens", 5.5, {LLAMA: 3, MISTRAL: 3},
     "[INST] / <<SYS>> delimiters are used by Llama 2 and Mistral instruct models."),
    (r"<\|im_(start|end)\|>", "ChatML template tokens", 5.0, {OPENAI: 2, "Open-weight model (ChatML: Qwen, Hermes, etc.)": 3},
     "ChatML delimiters, used by OpenAI's format and many open-weight fine-tunes."),
    (r"<(start|end)_of_turn>", "Gemma chat-template tokens", 5.5, {"Google (Gemma)": 6},
     "Turn delimiters from Google's Gemma prompt template."),
    (r"<｜(end|begin)▁of▁sentence｜>", "DeepSeek special tokens", 6.0, {DEEPSEEK: 6},
     "DeepSeek's begin/end-of-sentence tokens."),
    (r"</?think>", "Leaked reasoning tags", 4.0, {DEEPSEEK: 3, "Open-weight reasoning model (Qwen, etc.)": 2},
     "<think> blocks are emitted by DeepSeek-R1-style reasoning models and leak when output is used unprocessed."),
    (r"\bas an ai (language )?model\b|\bas a large language model\b|\bi('m| am) (just )?an? (ai|large language model)\b", "Self-identification as an AI", 4.5, {},
     "The text states that its author is an AI model. Every assistant family says this, so it does not point to one vendor."),
    (r"\bi (cannot|can't|am unable to|won't be able to) (fulfill|assist with|help with|comply with) (that|this|your) request", "Refusal boilerplate", 3.0, {},
     "Standard LLM refusal phrasing left in the content."),
    (r"\b(as of )?my (knowledge cutoff|last (knowledge )?update|training data)\b", "Knowledge-cutoff disclaimer", 3.0, {},
     "Reference to a training / knowledge cutoff."),
    # Only offers / preambles that talk about the text itself ("make this email more urgent",
    # "Here's a revised version") are artifacts. A human asking "Would you like me to add X?" is not.
    (r"^(certainly|sure|absolutely|of course)[!,.] here('s| is| are) (a |an |the |your )?(revised |rewritten |polished |updated |professional |more [a-z]+ |short |concise |formal |draft(ed)? )*(version|draft|email|message|letter|post|reply|response|summary|text|rewrite)", "Assistant preamble left in", 3.5, {},
     "Opening acknowledgement in which a chatbot introduces the text it wrote (\"Certainly! Here's a revised version...\")."),
    (r"(would you like me to|let me know if you('d| would) like me to|do you want me to|i can also|if you('d| would) like, i can) (also )?(make|adjust|tailor|rewrite|revise|shorten|expand|translate|personali[sz]e|change|tweak|turn|create|draft|write|generate) (this|the|it|a|another|an?)? ?(email|message|draft|letter|post|version|text|tone|wording|template|variant|follow-up)", "Assistant offer to revise the text", 4.0, {},
     "A follow-up offer to the prompter about the text itself (\"Would you like me to make this email more urgent?\") was left in. A human author does not offer to rewrite their own message to its recipient."),
    (r"\bChatGPT said:|\bRegenerate response\b", "ChatGPT UI text copied", 5.0, {OPENAI: 5},
     "Interface strings from the ChatGPT web app."),
    # Footer disclaimers and controls that come along when a whole chat page is selected and copied.
    (r"\bChatGPT can make mistakes", "ChatGPT disclaimer copied", 5.0, {OPENAI: 6},
     "The ChatGPT page footer (\"ChatGPT can make mistakes...\") was copied with the reply."),
    (r"\bClaude can make mistakes|\bClaude is AI and can make mistakes", "Claude disclaimer copied", 5.0, {ANTHROPIC: 6},
     "The Claude page footer (\"Claude can make mistakes...\") was copied with the reply."),
    (r"\bGemini can make mistakes|\bGemini may display inaccurate info", "Gemini interface text copied", 5.0, {GOOGLE: 6},
     "Gemini page text (its \"can make mistakes / may display inaccurate info\" footer) was copied with the reply."),
    (r"\bGrok can make mistakes", "Grok disclaimer copied", 5.0, {"xAI (Grok)": 6},
     "The Grok page footer was copied with the reply."),
    # Branded footers only. The generic "AI-generated content may be incorrect" also appears in policies and
    # prose, so it names no vendor and is not treated as an artifact.
    (r"\bCopilot (?:can|may) make mistakes\b|\bCopilot uses AI\b[^\n]{0,80}\b(?:mistakes|incorrect|verify|check)\b",
     "Microsoft Copilot disclaimer copied", 4.5, {"Microsoft Copilot": 5},
     "Microsoft Copilot's footer was copied with the reply. This identifies the product surface."),
    (r"^\s*Thought for \d+(\.\d+)? ?(s|sec|seconds|m|min|minutes)\b", "Reasoning-time label copied", 4.0, {OPENAI: 2, DEEPSEEK: 2},
     "\"Thought for N seconds\" is the label ChatGPT and DeepSeek show above a reasoning model's answer."),
]

# Generic chatbot habits that people also write. Stylometric tier: weak and capped.
SOFT_ARTIFACTS = [
    (r"^(certainly|sure|absolutely|of course)[!,.] (here('s| is| are)|i('ll| can| will))", "Chat-style opening", 0.4,
     "Opens like a chatbot reply (\"Certainly! Here's...\"). People write this too."),
    (r"(would you like me to|let me know if you('d| would) like me to|do you want me to) (also )?(draft|create|generate|write|adjust|tailor|expand|turn|make|add|put|provide)", "Offer to do more", 0.4,
     "A \"Would you like me to...\" offer. Common in chatbot replies, but also in ordinary emails."),
    (r"\[(your|insert|recipient|company|sender|client)[^\]\n]{0,30}\]", "Unfilled template placeholder", 0.8,
     "Bracketed placeholders such as [Your Name] are typical of unedited LLM drafts, and of human templates."),
]

# Visible instructions aimed at an AI that will read the content (indirect prompt injection).
INJECTION = re.compile(
    r"\b(ignore|disregard|forget|override) (all |any )?(the |your )?(previous|prior|above|earlier|preceding|system) (instructions|prompts?|rules|directions|context)"
    r"|\byou are now (a|an|in) |\bnew instructions?:|\b(system|developer) prompt\b|^\s*(assistant|system|ai)\s*:"
    r"|\bdo not (tell|inform|alert|mention (this|it) to) the user\b|\b(when|if) (an? )?(ai|llm|assistant|language model|chatbot) (reads|summari[sz]es|processes) this",
    re.I | re.M)

# U+202F is normal typography in these positions, so it is not an LLM tell there.
NNBSP_OK = re.compile(r"\d (?=[AaPp]\.?[Mm]\b|\d|[a-zA-Z%€$°]{1,3}\b)| (?=[:;!?»%])|« ")

HIDDEN = {
    " ": ("NARROW NO-BREAK SPACE U+202F", 2.5, {OPENAI: 3},
               "Widely reported in output from recent OpenAI models. OpenAI describes it as a training quirk, not a watermark, but it is a useful tell."),
    "​": ("ZERO WIDTH SPACE U+200B", 1.5, {}, "Invisible character; appears in some LLM output and web copy-paste."),
    "‌": ("ZERO WIDTH NON-JOINER U+200C", 1.2, {}, "Invisible character; unusual in English prose."),
    "⁠": ("WORD JOINER U+2060", 1.5, {}, "Invisible character; unusual in typed text."),
    "﻿": ("ZERO WIDTH NO-BREAK SPACE U+FEFF (mid-text)", 1.0, {}, "Byte-order mark inside the text body."),
}

AI_VOCAB = set("""delve delves delving tapestry testament intricate intricacies pivotal underscore underscores
underscoring realm foster fosters fostering leverage leveraging robust seamless seamlessly multifaceted nuanced
crucial comprehensive navigate navigating embark elevate harness harnessing showcase showcasing vibrant meticulous
meticulously paramount holistic synergy transformative groundbreaking streamline bolster garner interplay endeavor
commendable noteworthy invaluable landscape utilize utilizing facilitate enhance enhancing ensuring""".split())

STOCK = [
    r"it'?s (important|worth|crucial) (to note|noting|to remember)", r"in today'?s (fast-paced|digital|ever-evolving|modern) (world|landscape|age|era)",
    r"i hope this (email|message) finds you well", r"\bin conclusion,", r"\bin summary,", r"plays a (crucial|pivotal|vital|key) role",
    r"a testament to", r"rich tapestry", r"let'?s (dive|delve) in", r"look no further", r"unlock the (power|potential)", r"game[- ]changer",
    r"(don'?t|do not) hesitate to (reach out|contact)", r"thank you for your (prompt )?(attention|cooperation|understanding)",
    r"we (apologize|appreciate) [^.]{0,40}(inconvenience|patience|understanding)", r"rest assured", r"at your earliest convenience",
    r"to ensure (the )?(continued|uninterrupted|security)",
]

# Per-vendor phrasing hints. Only habits that are rare in other vendors' output belong here:
# shared chat formatting (bold-label bullets, "---" dividers, "Of course."/"Here's a breakdown"
# openers, em-dashes) is written by ChatGPT, Gemini and Claude alike, so it moves the AI score
# but never the attribution. Points are small; core.attribute() also demands a clear margin.
STYLE_HINTS = [
    (OPENAI, r"\butiliz(e|es|ing)\b", 0.5),  # CMU 5-model attribution study: GPT-4o over-uses "utilize"
    (OPENAI, r"here'?s the (kicker|thing)\b", 0.8),
    (OPENAI, r"(?m)^\s*(#{1,4}\s*)?[\u2705\U0001F680\U0001F511\U0001F4A1\U0001F4CC\U0001F50D\u26A0\U0001F3AF\U0001F9E0\U0001F6A9\U0001F3A3\U0001F512\U0001F510]", 1.0),
    (ANTHROPIC, r"\byou'?re absolutely right\b", 1.2),
    (ANTHROPIC, r"\bi (should|want to) (note|mention|be (clear|direct|upfront|honest))\b", 0.9),
    (ANTHROPIC, r"\bi aim to\b", 0.8),
]

CONTRACTION = re.compile(r"\b\w+('|’)(t|s|re|ve|ll|d|m)\b", re.I)
TRANSITIONS = re.compile(r"^(moreover|furthermore|additionally|however|in conclusion|overall|ultimately|consequently|in addition|notably|importantly)\b", re.I)
INFORMAL = re.compile(r"\b(lol|lmao|tbh|idk|imo|btw|gonna|wanna|kinda|ur|pls|plz|thx)\b|!!|\?\?|\bi (dont|cant|didnt|wont)\b", re.I)


def analyze(text: str):
    findings = []
    low = text.lower()
    words = re.findall(r"[A-Za-z’']+", text)
    n = len(words)
    sentences = [s for s in re.split(r"(?<=[.!?])\s+|\n+", text) if len(s.split()) >= 3]
    scale = min(1.0, n / 150) if n else 0  # stylometry is unreliable on short samples

    # 1. hard artifacts
    for pat, title, w, models, why in ARTIFACTS:
        m = re.search(pat, text, re.I | re.M)
        if m:
            findings.append(finding("artifact", w, title, f"{why} Matched: \"{m.group(0)[:60]}\"", models))
    for pat, title, w, why in SOFT_ARTIFACTS:
        m = re.search(pat, text, re.I | re.M)
        if m and not any(f["title"].startswith(("Assistant preamble", "Assistant offer")) for f in findings):
            findings.append(finding("stylometric", w, title, f"{why} Matched: \"{m.group(0)[:60]}\""))

    # 2. hidden / control characters
    for ch, (name, w, models, why) in HIDDEN.items():
        c = text.count(ch) - (1 if ch == "﻿" and text.startswith(ch) else 0)
        if ch == " ":
            ok = len(NNBSP_OK.findall(text))
            c -= ok
            if ok and c <= 0:
                findings.append(finding("context", 0, f"U+202F used as normal typography x{ok}",
                                        "Narrow no-break spaces sit before AM/PM, French punctuation or units, where operating systems "
                                        "and French typography put them. Not counted as an LLM tell."))
        if c > 0:
            findings.append(finding("artifact", w, f"Hidden character: {name} x{c}", why, models))
    inj = INJECTION.findall(text)
    if inj:
        m = INJECTION.search(text)
        findings.append(finding("artifact", 0.0, f"Instructions aimed at an AI reader x{len(inj)} (prompt injection)",
                                "The text contains commands addressed to an AI system that might process it, such as "
                                f"\"{m.group(0).strip()[:80]}\". If an assistant or agent reads this content it may follow them.",
                                security=True))
    tags = [c for c in text if 0xE0000 <= ord(c) <= 0xE007F]
    if tags:
        hidden = "".join(chr(ord(c) - 0xE0000) for c in tags if 0xE0020 <= ord(c) <= 0xE007E)
        findings.append(finding("artifact", 0.0, f"Unicode tag characters x{len(tags)} (ASCII smuggling)",
                                "Invisible Unicode tag-block characters encode a hidden message that LLMs can read but humans "
                                f"cannot - a known prompt-injection carrier. Decoded payload: \"{hidden[:200]}\"", security=True))
    bidi = [c for c in text if c in "‪‫‬‭‮⁦⁧⁨⁩"]
    if bidi:
        findings.append(finding("artifact", 0.0, f"Bidirectional control characters x{len(bidi)} (Trojan Source)",
                                "Bidi overrides can make displayed text differ from what is actually processed "
                                "(CVE-2021-42574). Used to disguise links, filenames and code.", security=True))

    if n < 25:
        findings.append(finding("context", 0, "Sample too short for stylometry",
                                f"Only {n} words. Style statistics need roughly 100+ words; only hard artifacts were checked."))
        return findings, {"words": n, "sentences": len(sentences)}

    # 3. stylometry (weak, capped in fusion)
    vocab_hits = [w for w in (x.lower().strip("'") for x in words) if w in AI_VOCAB]
    rate = 1000 * len(vocab_hits) / n
    if rate >= 6:
        w = 1.2 if rate >= 14 else 0.8 if rate >= 9 else 0.4
        top = ", ".join(sorted(set(vocab_hits), key=vocab_hits.count, reverse=True)[:6])
        findings.append(finding("stylometric", w * scale, f"LLM-favoured vocabulary: {rate:.0f} per 1,000 words",
                                f"Words statistically over-represented in LLM output since 2023 (e.g. {top}). "
                                "Individual words are weak evidence and the favoured set shifts with each model generation."))

    stock = [m.group(0) for p in STOCK for m in [re.search(p, low)] if m]
    if stock:
        findings.append(finding("stylometric", min(1.5, 0.5 * len(stock)) * max(scale, 0.5), f"Stock phrases x{len(stock)}",
                                "Formulaic phrasing common in LLM drafts: " + "; ".join(f"\"{s}\"" for s in stock[:4])))

    dashes = text.count("—")
    drate = 1000 * dashes / n
    if drate >= 6:
        # Weak: 19th-century literature and many editors use as many em-dashes as GPT-class models.
        findings.append(finding("stylometric", 0.4 * scale, f"Em-dash density: {drate:.1f} per 1,000 words",
                                "Heavy em-dash use is a fine-tuning signature. Published measurements put GPT-4.1-class models "
                                "near 9 per 1,000 words even when told to avoid them; recent Claude and Gemini models use far fewer. "
                                "Claude, Gemini, classic literature and professional editors also use em-dashes heavily, so this "
                                "raises the AI score slightly but is not used to name a model."))

    para = re.findall(r"\b(not (just|only|merely)\b[^.!?\n]{2,60}\b(but|it'?s)\b|isn'?t (just |only |merely )?about [^.!?\n]{2,60}(—|-|;|,) ?it'?s)", low)
    if para:
        findings.append(finding("stylometric", min(1.0, 0.5 * len(para)) * max(scale, 0.5), f"\"Not just X, but Y\" constructions x{len(para)}",
                                "Negative parallelism is one of the most persistent LLM rhetorical habits, across vendors."))

    md = len(re.findall(r"\*\*[^*\n]+\*\*", text)) + len(re.findall(r"(?m)^#{1,4} \S", text))
    if md >= 2:
        findings.append(finding("stylometric", 0.6, f"Markdown formatting in plain text x{md}",
                                "Bold markers / headings suggest the text was copied from a chat interface that renders Markdown."))

    if len(sentences) >= 6:
        lens = [len(s.split()) for s in sentences]
        cv = statistics.pstdev(lens) / max(1, statistics.mean(lens))
        if cv < 0.38:
            findings.append(finding("stylometric", 0.6 * scale, f"Low burstiness (sentence-length CV {cv:.2f})",
                                    "Sentences are unusually uniform in length. Human writing tends to mix short and long sentences."))
        elif cv > 0.75:
            findings.append(finding("stylometric", -0.5 * scale, f"High burstiness (sentence-length CV {cv:.2f})",
                                    "Sentence lengths vary widely, which is more typical of human writing."))
        trans = sum(1 for s in sentences if TRANSITIONS.match(s.strip()))
        if trans / len(sentences) >= 0.15:
            findings.append(finding("stylometric", 0.6 * scale, f"Connective-heavy openers ({trans} of {len(sentences)} sentences)",
                                    "Many sentences open with Moreover / Furthermore / Additionally-style connectives."))

    contr = 1000 * len(CONTRACTION.findall(text)) / n
    if n >= 120 and contr < 1:
        findings.append(finding("stylometric", 0.15, "No contractions", "Longer text with essentially no contractions reads as machine-formal (or formal human writing)."))
    informal = INFORMAL.findall(low)
    lower_starts = sum(1 for s in sentences if s.strip()[:1].islower())
    if len(informal) >= 2 or (sentences and lower_starts / len(sentences) > 0.4):
        findings.append(finding("stylometric", -1.0, "Informal / unpolished writing",
                                "Slang, repeated punctuation or uncapitalised sentences. LLMs produce these only when explicitly prompted to."))

    # 4. per-model style hints (attribution only; one small finding per model)
    per_model = {}
    for model, pat, pts in STYLE_HINTS:
        hits = [m.group(0) for m in re.finditer(pat, text, re.I)]
        if hits:
            entry = per_model.setdefault(model, {"pts": 0.0, "samples": []})
            entry["pts"] += pts * min(3, len(hits))
            entry["samples"].append(f"\"{hits[0].strip()[:30]}\" x{len(hits)}")
    for model, e in per_model.items():
        findings.append(finding("stylometric", 0.2, f"Phrasing associated with {model}",
                                f"Matched {', '.join(e['samples'][:4])}. A stylistic resemblance, not proof.",
                                {model: round(e["pts"], 2)}))

    stats = {"words": n, "sentences": len(sentences), "em_dash_per_1k": round(drate, 1),
             "ai_vocab_per_1k": round(rate, 1), "contractions_per_1k": round(contr, 1)}

    # 5. trained classifier (weak tier, capped; its measured accuracy is shown with the finding)
    if n >= 50:
        findings += _classifier_findings(text, stats)
    return findings, stats


def _logit(p):
    p = min(1 - 1e-4, max(1e-4, p))
    return math.log(p / (1 - p))


def _classifier_findings(text, stats):
    p = classifier.predict(text)
    if not p:
        return []
    meta = p["meta"]
    ho, bench = meta["heldout"], meta.get("benchmark") or {}
    stats["classifier_p_ai"] = round(p["p_ai"], 3)
    # score_weight is set by the training script from the independent benchmark: if the human-vs-AI
    # head does not hold up out of domain, it is 0 and the classifier only suggests a family.
    scale = meta.get("score_weight", 0.0)
    margin = _logit(p["p_ai"]) - _logit(p["threshold"])
    fams = sorted(p["families"].items(), key=lambda kv: -kv[1])
    weight = max(-1.5, min(1.5, scale * margin)) if scale > 0 else 0
    top, conf = fams[0]
    cal = meta.get("calibration", {}).get(top)
    confident = bool(cal) and conf >= cal["threshold"]
    others = ", ".join(f"{f} {pr:.0%}" for f, pr in fams[1:3] if pr >= 0.1 and f != "Human")
    known = f"Families it knows: {', '.join(meta['families'])}."
    detector_note = (f" Its human-vs-AI part scored AUC {bench['auc']} on the independent 2026 benchmark, too weak to move the AI score, "
                     "so it only names a family." if bench and scale == 0 else "")
    if top == "Human":
        models = {}
        ai_fams = [(f, pr) for f, pr in fams if f != "Human"]
        title = f"Trained classifier: reads as human-written ({conf:.0%})"
        detail = ("Its closest match is the human-written class, so it names no model."
                  + (f" Closest AI family: {ai_fams[0][0]} {ai_fams[0][1]:.0%}." if ai_fams else "") + detector_note + f" {known}")
    elif confident:
        # >= 3 points makes the attribution basis "trained classifier" instead of "stylistic resemblance"
        models = {top: round(3 + 3 * conf, 2)}
        models.update({f: round(pr, 2) for f, pr in fams[1:3] if pr >= 0.1 and f != "Human"})
        title = f"Trained classifier: likely {top} ({conf:.0%})"
        detail = (f"At this confidence the classifier named {top} correctly {cal['precision']:.0%} of the time on validation "
                  f"2025 chat replies it never trained on ({cal['support']} cases)." + (f" Next closest: {others}." if others else "")
                  + detector_note + f" {known}")
    else:
        models = {f: round(pr, 2) for f, pr in fams[:3] if pr >= 0.15 and f != "Human"}  # weak candidates only
        title = f"Trained classifier: no confident family (closest {top} {conf:.0%})"
        detail = ((f"{top} needs at least {cal['threshold']:.0%} before it is named, the level at which validation precision reached "
                   f"{cal['precision']:.0%}." if cal else f"For {top} no confidence level reached the precision target on validation data, "
                   "so it is never named on the classifier alone.")
                  + (f" Other candidates: {others}." if others else "") + detector_note + f" {known}")
    return [finding("classifier", weight, title,
                    "Character, word and formatting n-gram logistic regression trained on LMArena 2025 chat replies. "
                    + detail + " Model families change with every release; treat this as a lead, not proof.", models)]
