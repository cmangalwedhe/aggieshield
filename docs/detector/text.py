"""Text analyzer: hidden characters, chat-product artifacts, stylometry, model quirks."""
import re
import statistics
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
    (r"\bas an ai (language )?model\b|\bas a large language model\b|\bi('m| am) (just )?an? (ai|large language model)\b", "Self-identification as an AI", 4.5, {OPENAI: 1, GOOGLE: 1},
     "The text states that its author is an AI model."),
    (r"\bi (cannot|can't|am unable to|won't be able to) (fulfill|assist with|help with|comply with) (that|this|your) request", "Refusal boilerplate", 3.5, {},
     "Standard LLM refusal phrasing left in the content."),
    (r"\b(as of )?my (knowledge cutoff|last (knowledge )?update|training data)\b", "Knowledge-cutoff disclaimer", 3.5, {},
     "Reference to a training / knowledge cutoff."),
    (r"^(certainly|sure|absolutely|of course)[!,.] (here('s| is| are)|i('ll| can| will))", "Assistant preamble left in", 3.0, {OPENAI: 1, GOOGLE: 1},
     "Opening acknowledgement typical of a chatbot reply (\"Certainly! Here's...\")."),
    (r"(would you like me to|let me know if you('d| would) like me to|do you want me to|want me to) (also )?(draft|create|generate|write|adjust|tailor|expand|turn|make|add|put|provide)", "Trailing assistant offer", 3.0, {OPENAI: 1.5, GOOGLE: 1},
     "A follow-up offer to the prompter (\"Would you like me to...\") was left in the text."),
    (r"\bChatGPT said:|\bRegenerate response\b", "ChatGPT UI text copied", 5.0, {OPENAI: 5},
     "Interface strings from the ChatGPT web app."),
    (r"\[(your|insert|recipient|company|sender|client)[^\]\n]{0,30}\]", "Unfilled template placeholder", 2.0, {},
     "Bracketed placeholders such as [Your Name] are typical of unedited LLM drafts."),
]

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

STYLE_HINTS = [
    (OPENAI, r"\butiliz(e|es|ing)\b", 0.5), (OPENAI, r"here'?s the (kicker|thing|catch)", 0.8),
    (OPENAI, r"(?m)^\s*[✅\U0001F680\U0001F511\U0001F4A1\U0001F4CC\U0001F50D⚠\U0001F3AF\U0001F9E0]", 1.0),
    (ANTHROPIC, r"\bi'd be happy to\b", 0.8), (ANTHROPIC, r"\bgenuinely\b", 0.6), (ANTHROPIC, r"\bstraightforward\b", 0.5),
    (ANTHROPIC, r"\bi (should|want to) (note|mention|be (clear|direct|upfront|honest))", 0.9), (ANTHROPIC, r"\byou'?re absolutely right\b", 1.2),
    (ANTHROPIC, r"\bi aim to\b", 0.8), (ANTHROPIC, r"\bthat said,", 0.3), (ANTHROPIC, r"\bi appreciate (you|your|the)\b", 0.5),
    (GOOGLE, r"here'?s a (breakdown|summary) of", 0.8), (GOOGLE, r"(?m)^\s*[\*\-] \*\*[^*\n]{2,40}:\*\* ", 0.5),
    (GOOGLE, r"(?m)^---\s*$", 0.3), (GOOGLE, r"^of course[.!]", 0.8),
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

    # 2. hidden / control characters
    for ch, (name, w, models, why) in HIDDEN.items():
        c = text.count(ch) - (1 if ch == "﻿" and text.startswith(ch) else 0)
        if c > 0:
            findings.append(finding("artifact", w, f"Hidden character: {name} x{c}", why, models))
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
    if drate >= 3:
        findings.append(finding("stylometric", (0.8 if drate >= 6 else 0.4) * scale, f"Em-dash density: {drate:.1f} per 1,000 words",
                                "Heavy em-dash use is a fine-tuning signature. Published measurements put GPT-4.1-class models "
                                "near 9 per 1,000 words even when told to avoid them; recent Claude and Gemini models use far fewer.",
                                {OPENAI: 1.5 if drate >= 6 else 0.8}))

    para = re.findall(r"\b(not (just|only|merely)\b[^.!?\n]{2,60}\b(but|it'?s)\b|isn'?t (just |only |merely )?about [^.!?\n]{2,60}(—|-|;|,) ?it'?s)", low)
    if para:
        findings.append(finding("stylometric", min(1.0, 0.5 * len(para)) * max(scale, 0.5), f"\"Not just X, but Y\" constructions x{len(para)}",
                                "Negative parallelism is one of the most persistent LLM rhetorical habits.", {OPENAI: 0.5}))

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
        findings.append(finding("stylometric", 0.3, "No contractions", "Longer text with essentially no contractions reads as machine-formal (or formal human writing)."))
    informal = INFORMAL.findall(low)
    lower_starts = sum(1 for s in sentences if s.strip()[:1].islower())
    if len(informal) >= 2 or (sentences and lower_starts / len(sentences) > 0.4):
        findings.append(finding("stylometric", -1.0, "Informal / unpolished writing",
                                "Slang, repeated punctuation or uncapitalised sentences. LLMs produce these only when explicitly prompted to."))

    # 4. per-model style hints (attribution only; tiny score weight)
    for model, pat, pts in STYLE_HINTS:
        hits = re.findall(pat, text, re.I)
        if hits:
            sample = hits[0] if isinstance(hits[0], str) else hits[0][0]
            findings.append(finding("stylometric", 0.15, f"Phrasing associated with {model}",
                                    f"Matched \"{str(sample).strip()[:40]}\" x{len(hits)}. A stylistic resemblance, not proof.",
                                    {model: pts * min(3, len(hits))}))

    stats = {"words": n, "sentences": len(sentences), "em_dash_per_1k": round(drate, 1),
             "ai_vocab_per_1k": round(rate, 1), "contractions_per_1k": round(contr, 1)}
    return findings, stats
