"""Threat-vector context: which attack(s) the evidence fits, social-engineering indicators,
and framework mapping.

The vector is inferred from analyst context and observations from individual artifacts.
A file's delivery format alone does not establish an attack.
An incident can fit more than one vector (an AI-written BEC email with a cloned-voice follow-up),
so a primary vector plus up to two secondary ones are returned.

Technique IDs follow MITRE ATT&CK Enterprise / Mobile and MITRE ATLAS naming; check the live
matrices (attack.mitre.org, atlas.mitre.org) before citing them formally.
"""
import re
from urllib.parse import urlparse


def _host(url):
    """Hostname of a URL, or "" if it is malformed (e.g. an unclosed IPv6 bracket). Never raises."""
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""

AI_CAP = ("T1588.007", "Obtain Capabilities: Artificial Intelligence")

VECTORS = {
    "phishing": {
        "label": "Phishing / spear-phishing email",
        "summary": [r"phish", r"\be-?mail", r"inbox", r"login page|fake (login|site|page)", r"password reset", r"\blink\b", r"credential"],
        "mitre": [("T1566", "Phishing"), ("T1566.002", "Spearphishing Link"), ("T1598", "Phishing for Information"),
                  AI_CAP, ("AML.T0052", "ATLAS: Phishing (LLM-generated)")],
        "collect": ["Full message source with headers (.eml)", "Landing-page URL and screenshot", "Any attachments (hash first)"],
        "ai_role": "LLMs remove the grammar and spelling errors legacy filters keyed on, localise lures into any language, and personalise at scale from scraped OSINT.",
    },
    "bec": {
        "label": "Business email compromise / invoice fraud",
        "summary": [r"\bbec\b", r"invoice", r"wire( transfer)?", r"vendor", r"bank (details|account)", r"ceo fraud|\b(ceo|cfo|executive)\b", r"payroll|direct deposit", r"gift cards?"],
        "mitre": [("T1566", "Phishing"), ("T1656", "Impersonation"), ("T1534", "Internal Spearphishing"), AI_CAP],
        "collect": ["The email thread with headers", "Any changed bank-detail documents (PDF/image)", "Voicemail or call recordings that accompanied it"],
        "ai_role": "LLMs imitate an executive's tone from a few samples; synthetic invoices and cloned voices are used to corroborate the request.",
    },
    "smishing": {
        "label": "Smishing / messaging-app lure",
        "summary": [r"\bsms\b|text message|\btexts?\b|texted", r"whatsapp|imessage|telegram|signal app|\bdm\b", r"package|delivery|parcel|toll|usps|fedex|ups\b"],
        "mitre": [("T1660", "Mobile ATT&CK: Phishing"), ("T1566.002", "Spearphishing Link"), ("T1656", "Impersonation"), AI_CAP],
        "collect": ["Screenshot plus the raw message export (sender number, timestamp)", "The link, defanged, and where it redirects", "Carrier spam report reference"],
        "ai_role": "LLMs write short, fluent lures in any language and run the follow-up chat when the victim replies.",
    },
    "quishing": {
        "label": "QR-code phishing (quishing)",
        "summary": [r"\bqr\b", r"scan(ned)? (a|the) code"],
        "mitre": [("T1566.001", "Spearphishing Attachment"), ("T1566.002", "Spearphishing Link"), ("T1204.001", "User Execution: Malicious Link"), AI_CAP],
        "collect": ["The original image or PDF containing the QR code", "The decoded URL (decode offline, do not open)", "Which device scanned it"],
        "ai_role": "The QR code moves the link off the inspected email onto a personal phone; AI writes the surrounding pretext (parking fines, MFA re-enrolment, HR notices).",
    },
    "callback": {
        "label": "Callback phishing (telephone-oriented attack)",
        "summary": [r"call(ed)? (the|a) (number|support|helpline)", r"subscription|renewal|auto-?renew", r"refund", r"remote (access|desktop)|anydesk|teamviewer|screen ?share"],
        "mitre": [("T1566.004", "Spearphishing Voice"), ("T1656", "Impersonation"), ("T1219", "Remote Access Tools"), AI_CAP],
        "collect": ["The email or invoice with the phone number", "Call recording or notes", "Any remote-access tool that was installed"],
        "ai_role": "Fake invoices are generated in bulk; AI voice agents can now answer the call-back line and walk victims through installing remote-access tools.",
    },
    "vishing": {
        "label": "Vishing / voice-clone call",
        "summary": [r"vish", r"\bvoice\b", r"phone call|\bcalled\b|\bcall\b|\bcaller\b|over the phone|on the phone|phoned", r"voicemail",
                    r"(mfa|2fa|one[- ]time|verification) code|password|gift cards?", r"\baudio\b", r"clone", r"sounded (exactly |just )?like"],
        "mitre": [("T1566.004", "Spearphishing Voice"), ("T1656", "Impersonation"), AI_CAP],
        "collect": ["Call recording or voicemail file (original, not re-recorded)", "Caller ID / SIP headers", "A known-genuine sample of the impersonated voice"],
        "ai_role": "A few seconds of public audio is enough for a convincing clone; real-time voice conversion lets an operator hold a live conversation.",
    },
    "deepfake_video": {
        "label": "Deepfake video / synthetic meeting participant",
        "summary": [r"deepfake", r"\bvideo\b", r"zoom|teams call|google meet|webex|video call", r"meeting", r"face ?swap|\bface\b", r"lip.?sync", r"webcam|camera"],
        "mitre": [("T1656", "Impersonation"), ("T1566.003", "Spearphishing via Service"), AI_CAP],
        "collect": ["Original video file (not a screen recording)", "Platform meeting logs", "Still frames around face boundaries and hands"],
        "ai_role": "Face-swap and fully generated video are used for fake executives in meetings, fake job candidates and KYC bypass.",
    },
    "fake_candidate": {
        "label": "Fake job candidate / hiring fraud",
        "summary": [r"candidate|applicant", r"interview", r"r[eé]sum[eé]|\bcv\b|hiring|recruit", r"new hire|onboard", r"remote (worker|employee|contractor)|it worker"],
        "mitre": [("T1656", "Impersonation"), ("T1585", "Establish Accounts"), ("T1078", "Valid Accounts"), AI_CAP],
        "collect": ["Interview recording and the candidate's application documents", "ID documents submitted (check for synthetic images)", "Login locations and device details once onboarded"],
        "ai_role": "Generated résumés, face-swapped interviews and AI-written answers let operators get hired under false identities and then use legitimate access.",
    },
    "synthetic_image": {
        "label": "Synthetic image / forged document or ID",
        "summary": [r"\bimage\b|photo|picture", r"screenshot", r"\bid\b|passport|licen[sc]e|kyc", r"receipt|document", r"profile pic"],
        "mitre": [("T1585", "Establish Accounts"), ("T1656", "Impersonation"), AI_CAP],
        "collect": ["Original file as received (messaging apps strip metadata)", "Where it was first posted", "Reverse image search results"],
        "ai_role": "Generated faces back fake personas; generated documents and receipts support fraud and insurance / expense claims.",
    },
    "disinformation": {
        "label": "Disinformation / influence operation",
        "summary": [r"disinfo|misinfo", r"propaganda", r"influence", r"bot network|\bbots\b", r"fake news", r"astroturf", r"election", r"social media campaign"],
        "mitre": [("T1585.001", "Establish Accounts: Social Media Accounts"), AI_CAP,
                  ("DISARM", "See DISARM framework: Develop Content / AI-generated text and images")],
        "collect": ["Multiple posts from the suspected network (compare for shared phrasing)", "Account creation dates", "Attached media originals"],
        "ai_role": "LLMs produce many distinct-looking posts on one narrative; shared phrasing quirks across accounts reveal the common generator.",
    },
    "malicious_code": {
        "label": "Malicious code / script",
        "summary": [r"malware", r"script", r"payload", r"ransomware", r"powershell", r"macro", r"dropper|stealer|loader"],
        "mitre": [("T1587.001", "Develop Capabilities: Malware"), ("T1027", "Obfuscated Files or Information"), ("T1204.002", "User Execution: Malicious File"), AI_CAP],
        "collect": ["The sample (handle in a sandbox only)", "Comments and variable names intact", "Delivery email or page"],
        "ai_role": "LLM-written malware tends to be over-commented and textbook-structured; leftover explanatory comments are the usual tell.",
    },
    "prompt_injection": {
        "label": "Prompt injection / hidden instructions",
        "summary": [r"prompt injection", r"jailbreak", r"hidden text", r"invisible", r"instructions to the (ai|model|assistant)", r"copilot|\bagent\b|assistant"],
        "mitre": [("AML.T0051", "ATLAS: LLM Prompt Injection"), ("AML.T0054", "ATLAS: LLM Jailbreak"), ("T1027", "Obfuscated Files or Information")],
        "collect": ["Raw bytes of the document or page (do not retype)", "The AI system that processed it and its tool permissions"],
        "ai_role": "Here the AI system is the target: invisible Unicode, white-on-white text or metadata carries instructions for an assistant to follow.",
    },
}
# On equal scores, prefer the more specific vector.
PRIORITY = ["prompt_injection", "quishing", "callback", "bec", "fake_candidate", "smishing", "deepfake_video",
            "vishing", "malicious_code", "synthetic_image", "disinformation", "phishing"]

# A media word ("video", "call", "photo") only counts toward deepfake / synthetic image / vishing when the
# description also reports something wrong with it, or an attack around it.
# Deepfake and synthetic-media vectors need evidence about the media or the person in it: an
# impersonation cue or an audiovisual anomaly. A payment request alone is a financial lure, not a
# deepfake. Voice phishing also accepts a suspicious request made on the call.
IMPERSONATION = (r"deepfake|synthetic|forg(ed|ery)|\bfake\b|impersonat|clone|face ?swap|pos(ed|ing) as|pretend(ed|ing) to be"
                 r"|claim(ed|ing) to be|sounded (exactly |just )?like|looked (exactly |just )?like|didn'?t (sound|look) like")
AV_ANOMALY = (r"lip.?sync|unnatural|robotic|blink|odd (pauses|lighting|movements?)"
              # an anomaly in a person, not in the stream: "face looked off", "voice sounded robotic"
              r"|(face|faces|voice|eyes|mouth|lips|skin|expression|hands?|he|she|they) (looked|seemed|sounded|felt|was|were) "
              r"(off|wrong|weird|strange|unnatural|fake|robotic|distorted|blurry)"
              r"|(face|faces|mouth|lips)[^.]{0,40}(glitch|warp|flicker|blur)|(glitch|warp|flicker|blur)[^.]{0,40}(face|mouth|lips)")
SUSPICIOUS_REQUEST = (r"(asked|asking|requested|requesting|told \w+ to|urged|pressur\w+)[^.]{0,50}"
                      r"(\bwire|gift cards?|password|credential|one[- ]time code|verification code|\bmfa\b|bank details|urgent(ly)? pay)")
MEDIA_EVIDENCE = {
    "deepfake_video": IMPERSONATION + "|" + AV_ANOMALY,
    "synthetic_image": IMPERSONATION + r"|ai[- ]generated|generated by ai|edited|doctored|altered",
    "vishing": IMPERSONATION + "|" + AV_ANOMALY + "|" + SUSPICIOUS_REQUEST + r"|fraud|vish",
}
# Routine call trouble ("the video froze", "the camera was off") or routine business ("asked for a payment
# on our regular invoice") is not evidence of synthetic media.
EXPLICIT_ATTACK = r"phish|vish|fraud|jailbreak|prompt injection|deepfake|impersonat|forg(ed|ery)|clone|malware|ransomware|disinfo|misinfo|fake |unpaid toll|^bec$"

AI_ENABLEMENT_CUES = [
    (r"perfect (grammar|english|spelling)|no (typos|spelling mistakes)|well[- ]written|flawless", "Unusually polished language"),
    (r"sounded (exactly |just )?like|voice (of|was) (the|my|our)|cloned?", "Convincing voice or likeness"),
    (r"personali[sz]ed|knew (my|our|their)|referenced (my|our|a recent)|tailored", "High personalisation"),
    (r"hundreds|thousands|at scale|mass|many (variants|versions)|each (one|email) (was )?(slightly )?different", "Scale with per-target variation"),
    (r"multiple languages|translated|native[- ]sounding", "Fluent multilingual content"),
    (r"lip.?sync|blink|glitch|artifact|unnatural|robotic|flat tone|odd pauses", "Reported audio/visual artifacts"),
    (r"deepfake|ai[- ]generated|chatgpt|generated by ai|synthetic", "Reporter already suspects AI"),
]

URGENCY = r"urgent(ly)?|immediately|within \d+ (hours?|minutes?)|as soon as possible|\basap\b|final (notice|warning)|act now|suspended|locked|right away|time[- ]sensitive|today only"
URGENCY_WEAK = r"deadline|expires?|by (end of )?(today|tomorrow|friday|monday)"
CRED = r"verify your (account|identity|password)|confirm your (account|identity|credentials|details|password)|(enter|provide|reset|update) your (password|credentials|login)|social security|\bssn\b|one[- ]time (code|passcode)|mfa code|2fa code|verification code"
MONEY = r"wire transfer|bank (account|details)|invoice|payment|gift cards?|bitcoin|crypto|routing number|payroll|direct deposit"
PAY_CHANGE = r"(new|updated|changed?|different) (bank(ing)?|account|remittance|payment) (details|information|account|instructions|partner)|update (our|the) (bank|payment) (details|information)"
AUTHORITY = r"\b(ceo|cfo|it (support|department|help ?desk)|security team|human resources|\bhr\b|administrator|compliance|irs|microsoft|apple|paypal|amazon|bank)\b"
SECRECY = r"confidential|do not (share|discuss|tell)|keep this (between|private|quiet)|discreet"
QR = r"scan (the|this|our)? ?(qr|code)|qr[- ]code"
PHONE = r"(\+?1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}"
CALLBACK = r"(call|contact|reach) (us|our (billing|support|helpline)|the (number|helpline)|customer (care|support))|to cancel|cancel (this|your) (order|subscription|renewal)|been charged|auto-?renew"
SMS_LURE = r"\b(usps|fedex|dhl|ups)\b|package|parcel|delivery (attempt|failed)|unpaid toll|reply stop|reply y\b"
HIRING = r"\b(interview|candidate|applicant|r[eé]sum[eé]|position|offer letter|onboarding)\b"
CODE = r"powershell|invoke-(expression|webrequest)|frombase64string|-enc(odedcommand)? |\beval\(|document\.write|wscript|cmd\.exe|curl .*\| *(ba)?sh|base64 -d"
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "rb.gy", "cutt.ly", "ow.ly", "shorturl.at"}


def social_engineering(text, extra=None):
    """Score social-engineering pressure in an artifact's text. Independent of AI-origin."""
    low = text.lower()
    indicators, score, lure = [], 0, False
    for pat, label, pts, core in [(URGENCY, "Urgency / time pressure", 20, False), (URGENCY_WEAK, "Deadline mentioned", 5, False),
                                  (CRED, "Credential or identity request", 25, True), (PAY_CHANGE, "Change of payment details", 30, True),
                                  (MONEY, "Payment or financial request", 15, False), (AUTHORITY, "Authority / brand impersonation cue", 10, False),
                                  (SECRECY, "Secrecy request", 15, True), (QR, "Asks the reader to scan a QR code", 20, True),
                                  (CALLBACK, "Call-back request", 15, False)]:
        hits = sorted(set(m.group(0) for m in re.finditer(pat, low)))
        if hits:
            score += pts
            lure |= core
            indicators.append({"label": label, "detail": ", ".join(hits[:5])})

    for url in re.findall(r"https?://[^\s<>\"')\]]+", text):
        host = _host(url)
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
            lure = True
            indicators.append({"label": "Suspicious link", "detail": f"{host}: {'; '.join(flags)}"})
    for shown, target in re.findall(r"\[([^\]]*https?://[^\]]+)\]\((https?://[^)]+)\)", text):
        if _host(shown.strip()) != _host(target):
            score += 20
            lure = True
            indicators.append({"label": "Link text / target mismatch", "detail": f"shows {shown.strip()} but goes to {target}"})

    for ind in extra or []:  # email-header and document indicators from detector/document.py
        score += ind.get("points", 10)
        lure |= ind.get("lure", False)
        indicators.append({"label": ind["label"], "detail": ind["detail"]})

    return {"score": min(100, score), "indicators": indicators, "lure": lure}


def _hits(patterns, text):
    return [m.group(0) for p in patterns for m in [re.search(p, text)] if m]


def vector_scores(vector, summary, text, se, signals):
    """Collect supporting observations from one source."""
    scores = {k: 0.0 for k in VECTORS}
    reasons = {k: [] for k in VECTORS}

    def add(k, pts, why):
        scores[k] += pts
        reasons[k].append(why)

    if vector in VECTORS:
        add(vector, 100, "selected by the analyst")
    s = (summary or "").lower()
    for k, v in VECTORS.items():
        h = _hits(v["summary"], s)
        if k in MEDIA_EVIDENCE and not re.search(MEDIA_EVIDENCE[k], s):
            continue
        if h and (len(h) >= 2 or any(re.search(EXPLICIT_ATTACK, hit) for hit in h)):
            add(k, 2 * len(h), "summary mentions " + ", ".join(f"\"{x}\"" for x in h[:3]))

    low = (text or "").lower()
    labels = {i["label"] for i in (se or {}).get("indicators", [])}
    if low:
        if "Change of payment details" in labels:
            add("bec", 5, "asks to change payment details")
        if "Payment or financial request" in labels and se["lure"]:
            add("bec", 2.5 + (1 if "Authority / brand impersonation cue" in labels else 0) + (1.5 if "Secrecy request" in labels else 0),
                "requests a payment" + (" from an authority figure" if "Authority / brand impersonation cue" in labels else "")
                + (" and asks for secrecy" if "Secrecy request" in labels else ""))
        if "Credential or identity request" in labels:
            add("phishing", 3, "asks for credentials or identity details")
        if "Suspicious link" in labels or "Link text / target mismatch" in labels:
            add("phishing", 2, "contains a suspicious link")
        if re.search(QR, low) and (labels & {"Credential or identity request", "Suspicious link", "Urgency / time pressure", "Payment or financial request"} or re.search(r"mfa|re-register", low)):
            add("quishing", 6, "tells the reader to scan a QR code")
        if re.search(PHONE, low) and re.search(CALLBACK, low):
            add("callback", 6, "gives a phone number and asks the reader to call it")
        if re.search(SMS_LURE, low) and len(low.split()) < 90 and (se["lure"] or re.search(r"unpaid toll|reply y\b", low)):
            add("smishing", 3, "short delivery / toll style message")
        if re.search(HIRING, low) and re.search(r"fake identit|impersonat|face.?swap|forged", low):
            add("fake_candidate", 2, "hiring / interview content")
        if re.search(CODE, low) and (se["lure"] or re.search(r"encodedcommand|frombase64string|curl .*\| *(ba)?sh", low)):
            add("malicious_code", 4, "contains script or command-line code")
    if signals.get("security"):
        add("prompt_injection", 6, "hidden characters or instructions aimed at an AI reader")
    if signals.get("macros") and (signals.get("security") or (se or {}).get("lure")):
        add("malicious_code", 4, "active document content accompanies a lure or hidden instructions")
    if labels & {"Phishing-framework mailer header", "Display-name spoofing"}:
        add("phishing", 3, "email headers indicate spoofing or a phishing tool")
    return [(k, scores[k], reasons[k]) for k in scores if scores[k]]


def rank(scores_by_source):
    scores, reasons = {}, {}
    for source, candidates in scores_by_source:
        for key, points, observations in candidates:
            scores[key] = scores.get(key, 0) + points
            reasons.setdefault(key, []).extend(f"{source}: {why}" if source else why for why in observations)
    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], PRIORITY.index(kv[0])))
    if not ranked:
        return [("unknown", 0, ["Insufficient attack-specific evidence."])]
    top = ranked[0][1]
    keep = [ranked[0]] + [r for r in ranked[1:] if r[1] >= max(2.0, 0.4 * min(top, 20))][:2]
    return [(k, sc, reasons[k]) for k, sc in keep]


def assessment(ranked, vector="auto", summary="", se=None, ai_score=None, security=False):
    key, _, why = ranked[0]
    v = VECTORS.get(key, {"label": "Insufficient evidence for an attack", "mitre": [], "collect": [], "ai_role": ""})
    out = {"vector": key, "label": v["label"], "mitre": [{"id": i, "name": n} for i, n in v["mitre"]],
           "collect": v["collect"], "ai_role": v["ai_role"], "inferred": vector not in VECTORS, "reasons": why,
           "also": [{"vector": k, "label": VECTORS[k]["label"], "reasons": r,
                     "mitre": [{"id": i, "name": n} for i, n in VECTORS[k]["mitre"] if i not in {m[0] for m in v["mitre"]}]}
                    for k, _, r in ranked[1:]]}

    if summary and summary.strip():
        cues = [label for pat, label in AI_ENABLEMENT_CUES if re.search(pat, summary.lower())]
        out["summary_cues"] = cues
        out["ai_enablement"] = "High" if len(cues) >= 3 else "Moderate" if cues else "Not indicated by the description"

    out["social_engineering"] = se

    notes = []
    if se and ai_score is not None:
        lure = key != "unknown" and se["score"] >= 40 and se["lure"]
        if lure and ai_score >= 65:
            notes.append("Strong social-engineering indicators combined with strong AI-generation indicators: treat as an AI-assisted lure. Expect many per-recipient variants, so block on infrastructure (sender, URL, domain) rather than wording.")
        elif lure:
            notes.append("Social-engineering indicators are present regardless of who or what wrote it. AI-origin is secondary to the fact that this looks like a lure.")
        elif se["score"] >= 40:
            notes.append("Pressure words are present (deadlines, payments, authority) but none of the core lure signs (credential request, payment-detail change, suspicious link, secrecy). Legitimate business mail often looks like this; verify through a known channel if unsure.")
        elif ai_score >= 65:
            notes.append("AI-generation indicators without social-engineering pressure. AI-written content is not malicious in itself; judge intent from context.")
    if security:
        notes.append("Hidden content or instructions aimed at an AI were found. If this content will be read by an AI assistant or agent, treat it as a prompt-injection attempt and sanitise before processing.")
    out["notes"] = notes
    return out
