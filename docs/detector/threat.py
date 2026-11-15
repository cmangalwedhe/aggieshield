"""Threat-vector context: social-engineering indicators and framework mapping.

Technique IDs follow MITRE ATT&CK Enterprise and MITRE ATLAS naming; check the
live matrices (attack.mitre.org, atlas.mitre.org) before citing them formally.
"""
import re
from urllib.parse import urlparse

VECTORS = {
    "phishing": {
        "label": "Phishing / spear-phishing email",
        "keywords": r"phish|email|e-mail|inbox|credential|login page|password reset|link",
        "mitre": [("T1566", "Phishing"), ("T1566.002", "Spearphishing Link"), ("T1598", "Phishing for Information"),
                  ("T1588.007", "Obtain Capabilities: Artificial Intelligence"), ("AML.T0052", "ATLAS: Phishing (LLM-generated)")],
        "collect": ["Full message source with headers (.eml)", "Landing-page URL and screenshot", "Any attachments (hash first)"],
        "ai_role": "LLMs remove the grammar and spelling errors legacy filters keyed on, localise lures into any language, and personalise at scale from scraped OSINT.",
    },
    "bec": {
        "label": "Business email compromise / invoice fraud",
        "keywords": r"\bbec\b|invoice|wire transfer|vendor|payment|bank details|ceo fraud|payroll|gift card",
        "mitre": [("T1566", "Phishing"), ("T1656", "Impersonation"), ("T1534", "Internal Spearphishing"),
                  ("T1588.007", "Obtain Capabilities: Artificial Intelligence")],
        "collect": ["The email thread with headers", "Any changed bank-detail documents (PDF/image)", "Voicemail or call recordings that accompanied it"],
        "ai_role": "LLMs imitate an executive's tone from a few samples; synthetic invoices and cloned voices are used to corroborate the request.",
    },
    "vishing": {
        "label": "Vishing / voice-clone call",
        "keywords": r"vish|voice|phone call|called|voicemail|audio|clone|sounded like",
        "mitre": [("T1566.004", "Spearphishing Voice"), ("T1656", "Impersonation"), ("T1588.007", "Obtain Capabilities: Artificial Intelligence")],
        "collect": ["Call recording or voicemail file (original, not re-recorded)", "Caller ID / SIP headers", "A known-genuine sample of the impersonated voice"],
        "ai_role": "A few seconds of public audio is enough for a convincing clone; real-time voice conversion lets an operator hold a live conversation.",
    },
    "deepfake_video": {
        "label": "Deepfake video / synthetic meeting participant",
        "keywords": r"deepfake|video|zoom|teams call|meeting|face swap|lip.?sync|webcam",
        "mitre": [("T1656", "Impersonation"), ("T1566.003", "Spearphishing via Service"), ("T1588.007", "Obtain Capabilities: Artificial Intelligence")],
        "collect": ["Original video file (not a screen recording)", "Platform meeting logs", "Still frames around face boundaries and hands"],
        "ai_role": "Face-swap and fully generated video are used for fake executives in meetings, fake job candidates and KYC bypass.",
    },
    "synthetic_image": {
        "label": "Synthetic image / forged document or ID",
        "keywords": r"image|photo|picture|screenshot|\bid\b|passport|licen[sc]e|kyc|receipt|document|profile pic",
        "mitre": [("T1585", "Establish Accounts"), ("T1656", "Impersonation"), ("T1588.007", "Obtain Capabilities: Artificial Intelligence")],
        "collect": ["Original file as received (messaging apps strip metadata)", "Where it was first posted", "Reverse image search results"],
        "ai_role": "Generated faces back fake personas; generated documents and receipts support fraud and insurance / expense claims.",
    },
    "disinformation": {
        "label": "Disinformation / influence operation",
        "keywords": r"disinfo|misinfo|propaganda|influence|bot network|fake news|astroturf|election|social media campaign",
        "mitre": [("T1585.001", "Establish Accounts: Social Media Accounts"), ("T1588.007", "Obtain Capabilities: Artificial Intelligence"),
                  ("DISARM", "See DISARM framework: Develop Content / AI-generated text and images")],
        "collect": ["Multiple posts from the suspected network (compare for shared phrasing)", "Account creation dates", "Attached media originals"],
        "ai_role": "LLMs produce many distinct-looking posts on one narrative; shared phrasing quirks across accounts reveal the common generator.",
    },
    "malicious_code": {
        "label": "Malicious code / script",
        "keywords": r"malware|script|payload|ransomware|powershell|macro|code|dropper|stealer",
        "mitre": [("T1587.001", "Develop Capabilities: Malware"), ("T1027", "Obfuscated Files or Information"),
                  ("T1588.007", "Obtain Capabilities: Artificial Intelligence")],
        "collect": ["The sample (handle in a sandbox only)", "Comments and variable names intact", "Delivery email or page"],
        "ai_role": "LLM-written malware tends to be over-commented and textbook-structured; leftover explanatory comments are the usual tell.",
    },
    "prompt_injection": {
        "label": "Prompt injection / hidden instructions",
        "keywords": r"prompt injection|jailbreak|hidden text|invisible|instructions to the (ai|model|assistant)",
        "mitre": [("AML.T0051", "ATLAS: LLM Prompt Injection"), ("AML.T0054", "ATLAS: LLM Jailbreak"), ("T1027", "Obfuscated Files or Information")],
        "collect": ["Raw bytes of the document or page (do not retype)", "The AI system that processed it and its tool permissions"],
        "ai_role": "Here the AI system is the target: invisible Unicode, white-on-white text or metadata carries instructions for an assistant to follow.",
    },
}

AI_ENABLEMENT_CUES = [
    (r"perfect (grammar|english|spelling)|no (typos|spelling mistakes)|well[- ]written|flawless", "Unusually polished language"),
    (r"sounded (exactly |just )?like|voice (of|was) (the|my|our)|cloned?", "Convincing voice or likeness"),
    (r"personali[sz]ed|knew (my|our|their)|referenced (my|our|a recent)|tailored", "High personalisation"),
    (r"hundreds|thousands|at scale|mass|many (variants|versions)|each (one|email) (was )?(slightly )?different", "Scale with per-target variation"),
    (r"multiple languages|translated|native[- ]sounding", "Fluent multilingual content"),
    (r"lip.?sync|blink|glitch|artifact|unnatural|robotic|flat tone|odd pauses", "Reported audio/visual artifacts"),
    (r"deepfake|ai[- ]generated|chatgpt|generated by ai|synthetic", "Reporter already suspects AI"),
]

URGENCY = r"urgent|immediately|within \d+ (hours?|minutes?|days?)|as soon as possible|asap|final (notice|warning)|act now|expires?|suspended|locked|deadline|right away|time[- ]sensitive"
CRED = r"verify your (account|identity|password)|confirm your (account|identity|credentials|details)|password|log ?in|sign ?in|credentials|ssn|social security|one[- ]time (code|passcode)|mfa code|2fa"
MONEY = r"wire transfer|bank (account|details)|invoice|payment|gift cards?|bitcoin|crypto|routing number|payroll|direct deposit"
AUTHORITY = r"\b(ceo|cfo|it (support|department|help ?desk)|security team|human resources|\bhr\b|administrator|compliance|irs|microsoft|apple|paypal|amazon|bank)\b"
SECRECY = r"confidential|do not (share|discuss|tell)|keep this (between|private|quiet)|discreet"
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "rb.gy", "cutt.ly", "ow.ly", "shorturl.at"}


def infer_vector(vector, summary, kind):
    if vector in VECTORS:
        return vector
    s = (summary or "").lower()
    best, hits = None, 0
    for key, v in VECTORS.items():
        c = len(re.findall(v["keywords"], s))
        if c > hits:
            best, hits = key, c
    if best:
        return best
    return {"image": "synthetic_image", "video": "deepfake_video", "audio": "vishing", "text": "phishing"}.get(kind, "phishing")


def social_engineering(text):
    """Score social-engineering pressure in an artifact's text. Independent of AI-origin."""
    low = text.lower()
    indicators, score = [], 0
    for pat, label, pts in [(URGENCY, "Urgency / time pressure", 20), (CRED, "Credential or identity request", 25),
                            (MONEY, "Payment or financial request", 20), (AUTHORITY, "Authority / brand impersonation cue", 10),
                            (SECRECY, "Secrecy request", 10)]:
        hits = sorted(set(m.group(0) for m in re.finditer(pat, low)))
        if hits:
            score += pts
            indicators.append({"label": label, "detail": ", ".join(hits[:5])})

    for url in re.findall(r"https?://[^\s<>\"')\]]+", text):
        host = (urlparse(url).hostname or "").lower()
        flags = []
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            flags.append("raw IP address host")
        if "xn--" in host:
            flags.append("punycode (possible homoglyph domain)")
        if host in SHORTENERS:
            flags.append("URL shortener hides destination")
        if host.count("-") >= 2 or re.search(r"(login|secure|verify|account|update)[.-]", host):
            flags.append("credential-themed hostname")
        if host.count(".") >= 4:
            flags.append("deep subdomain chain")
        if "@" in url.split("//", 1)[1].split("/", 1)[0]:
            flags.append("userinfo '@' trick in URL")
        if flags:
            score += 15
            indicators.append({"label": "Suspicious link", "detail": f"{host}: {'; '.join(flags)}"})
    for shown, target in re.findall(r"\[([^\]]*https?://[^\]]+)\]\((https?://[^)]+)\)", text):
        if urlparse(shown.strip()).hostname != urlparse(target).hostname:
            score += 20
            indicators.append({"label": "Link text / target mismatch", "detail": f"shows {shown.strip()} but goes to {target}"})

    return {"score": min(100, score), "indicators": indicators}


def assess(vector, summary, kind, artifact_text=None, ai_score=None, security_findings=0):
    key = infer_vector(vector, summary, kind)
    v = VECTORS[key]
    out = {"vector": key, "label": v["label"], "mitre": [{"id": i, "name": n} for i, n in v["mitre"]],
           "collect": v["collect"], "ai_role": v["ai_role"], "inferred": vector not in VECTORS}

    if summary and summary.strip():
        cues = [label for pat, label in AI_ENABLEMENT_CUES if re.search(pat, summary.lower())]
        out["summary_cues"] = cues
        out["ai_enablement"] = "High" if len(cues) >= 3 else "Moderate" if cues else "Not indicated by the description"

    se = social_engineering(artifact_text) if artifact_text else None
    out["social_engineering"] = se

    notes = []
    if se and ai_score is not None:
        if se["score"] >= 40 and ai_score >= 65:
            notes.append("High social-engineering pressure combined with strong AI-generation indicators: treat as an AI-assisted lure. Expect many per-recipient variants, so block on infrastructure (sender, URL, domain) rather than wording.")
        elif se["score"] >= 40:
            notes.append("Social-engineering indicators are present regardless of who or what wrote it. AI-origin is secondary to the fact that this is a lure.")
        elif ai_score >= 65:
            notes.append("AI-generation indicators without social-engineering pressure. AI-written content is not malicious in itself; judge intent from context.")
    if security_findings:
        notes.append("Hidden or control characters were found. If this content will be read by an AI assistant or agent, treat it as a prompt-injection attempt and sanitise before processing.")
    out["notes"] = notes
    return out
