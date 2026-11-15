"""Evidence model and fusion.

Every analyzer emits findings. A finding carries a log-odds weight (positive =
points toward AI generation, negative = points toward human origin), an
evidence tier, and optional per-model attribution points.

Tiers, strongest first:
  provenance  - signed / embedded provenance claims (C2PA, IPTC, generator metadata)
  artifact    - model- or product-specific leftovers (citation tokens, chat template tokens)
  stylometric - writing-style statistics (weak, capped)
  forensic    - pixel / signal statistics (weak, capped)
  context     - informational only

Heuristic tiers are capped so that style or pixel statistics alone can never
produce a "high confidence" verdict. Only hard evidence can.
"""
import math

PRIOR = -0.4  # ~40%: no evidence either way leans slightly toward "not shown to be AI"
CAPS = {"stylometric": (-2.0, 2.0), "forensic": (-1.0, 0.9), "context": (0.0, 0.0)}
TIER_ORDER = ["provenance", "artifact", "stylometric", "forensic", "context"]
TIER_BASIS = {
    "provenance": "High - embedded provenance / generator metadata claim",
    "artifact": "Medium-High - model-specific output artifact",
    "stylometric": "Low - stylistic resemblance only",
    "forensic": "Low - signal statistics only",
}


def finding(tier, weight, title, detail, models=None, security=False):
    return {
        "tier": tier,
        "weight": round(float(weight), 2),
        "direction": "ai" if weight > 0 else "human" if weight < 0 else "neutral",
        "title": title,
        "detail": detail,
        "models": models or {},
        "security": security,
    }


def fuse(findings):
    sums = {}
    for f in findings:
        sums[f["tier"]] = sums.get(f["tier"], 0.0) + f["weight"]
    logit = PRIOR
    for tier, total in sums.items():
        lo, hi = CAPS.get(tier, (-99, 99))
        logit += max(lo, min(hi, total))
    score = min(99.0, max(1.0, 100.0 / (1.0 + math.exp(-logit))))  # never claim certainty

    hard = [f for f in findings if f["tier"] in ("provenance", "artifact") and abs(f["weight"]) >= 3]
    if hard:
        confidence = "High"
    elif abs(logit - PRIOR) >= 1.4:
        confidence = "Medium"
    else:
        confidence = "Low"

    if score >= 85:
        verdict = "AI-generated"
    elif score >= 65:
        verdict = "Likely AI-generated"
    elif score >= 40:
        verdict = "Inconclusive"
    elif score >= 20:
        verdict = "No strong AI evidence"
    else:
        verdict = "Likely human-origin"

    return {
        "score": round(score, 1),
        "verdict": verdict,
        "confidence": confidence,
        "attribution": attribute(findings) if score >= 40 or hard else [],
    }


def attribute(findings):
    points, best_tier = {}, {}
    for f in findings:
        for model, pts in f["models"].items():
            points[model] = points.get(model, 0.0) + pts
            # weak hints (<3 pts) only ever count as a stylistic resemblance
            tier = f["tier"] if pts >= 3 else "stylometric" if f["tier"] != "forensic" else "forensic"
            cur = best_tier.get(model)
            if cur is None or TIER_ORDER.index(tier) < TIER_ORDER.index(cur):
                best_tier[model] = tier
    total = sum(points.values())
    if total <= 0:
        return []
    ranked = sorted(points.items(), key=lambda kv: -kv[1])
    return [
        {"model": m, "share": round(100 * p / total), "basis": TIER_BASIS.get(best_tier[m], "Low")}
        for m, p in ranked[:5]
    ]


def sort_findings(findings):
    return sorted(findings, key=lambda f: (TIER_ORDER.index(f["tier"]), -abs(f["weight"])))
