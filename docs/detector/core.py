"""Evidence model and fusion.

Every analyzer emits findings. A finding carries a log-odds weight (positive =
points toward AI generation, negative = points toward human origin), an
evidence tier, and optional per-model attribution points.

Tiers, strongest first:
  provenance  - signed / embedded provenance claims (C2PA, IPTC, generator metadata)
  artifact    - model- or product-specific leftovers (citation tokens, chat template tokens)
  classifier  - trained statistical text classifier (measured, but weak out of domain; capped)
  stylometric - hand-written writing-style rules (weak, capped)
  forensic    - pixel / signal statistics (weak, capped)
  context     - informational only

Heuristic tiers are capped so that style, classifier or pixel statistics alone can never
produce a "high confidence" verdict. Only hard evidence can.
"""
import math

PRIOR = -0.4  # ~40%: no evidence either way leans slightly toward "not shown to be AI"
CAPS = {"classifier": (-1.2, 1.2), "stylometric": (-2.0, 2.0), "forensic": (-1.0, 0.9), "context": (0.0, 0.0)}
HARD = 4.0  # a single provenance / artifact finding at least this strong gives "High" evidence strength
TIER_ORDER = ["provenance", "artifact", "classifier", "stylometric", "forensic", "context"]
TIER_BASIS = {
    "provenance": "High - embedded provenance / generator metadata claim",
    "artifact": "Medium-High - model-specific output artifact",
    "classifier": "Medium - trained classifier above its calibrated confidence (see its measured precision)",
    "stylometric": "Low - stylistic resemblance only",
    "forensic": "Low - signal statistics only",
}
UNATTRIBUTED = "Unattributed"
# Probability mass reserved for "could be any model" when no model-specific hard evidence exists,
# so weak hints can never show up as "100% Claude".
UNKNOWN_POINTS = {"classifier": 3.0, "stylometric": 6.0, "forensic": 6.0}
# Tiers whose model names need a clear lead over the runner-up. The classifier is not listed: it only
# credits a family above that family's calibrated cut-off (measured precision), and on unseen replies
# applying the clear-lead rule on top removed correct names without making the remaining ones more precise.
WEAK_TIERS = ("stylometric", "forensic")
MIN_WEAK_POINTS = 1.3  # weakest total a style-only lead may have before it names a model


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

    hard = [f for f in findings if f["tier"] in ("provenance", "artifact") and abs(f["weight"]) >= HARD]
    if hard:
        confidence = "High"
    elif abs(logit - PRIOR) >= 1.4:
        confidence = "Medium"
    else:
        confidence = "Low"

    # The prior alone sits at 40%, so the "Inconclusive" band starts above it: no evidence reads as
    # "No strong AI evidence", not as a coin flip.
    if score >= 85:
        verdict = "AI-generated"
    elif score >= 65:
        verdict = "Likely AI-generated"
    elif score >= 47:
        verdict = "Inconclusive"
    elif score >= 20:
        verdict = "No strong AI evidence"
    else:
        verdict = "Likely human-origin"

    specific = any(f["models"] and f["tier"] in ("provenance", "artifact") and f["weight"] > 0 for f in findings)
    return {
        "score": round(score, 1),
        "verdict": verdict,
        "confidence": confidence,
        "attribution": attribute(findings) if score >= 55 or specific else [],
    }


def attribute(findings):
    points, best_tier = {}, {}
    for f in findings:
        for model, pts in f["models"].items():
            if pts <= 0:
                continue
            points[model] = points.get(model, 0.0) + pts
            # weak hints (<3 pts) from a hard tier only count as a stylistic resemblance
            tier = f["tier"] if pts >= 3 or f["tier"] in ("stylometric", "forensic") else "stylometric"
            cur = best_tier.get(model)
            if cur is None or TIER_ORDER.index(tier) < TIER_ORDER.index(cur):
                best_tier[model] = tier
    if not points:
        return []
    strongest = min((best_tier[m] for m in points), key=TIER_ORDER.index)
    ranked = sorted(points.items(), key=lambda kv: -kv[1])
    if strongest in WEAK_TIERS:
        # Style and classifier hints only name a model when one clearly leads; otherwise a
        # near-tie between vendors would be shown as a confident-looking split.
        p1 = ranked[0][1]
        p2 = ranked[1][1] if len(ranked) > 1 else 0.0
        if p1 < MIN_WEAK_POINTS or p1 < 2 * p2:
            return [{"model": UNATTRIBUTED, "share": 100,
                     "basis": "Style hints do not single out one model. Naming a vendor needs a model-specific artifact, "
                              "provenance metadata, or a clear stylistic lead."}]
    unknown = UNKNOWN_POINTS.get(strongest, 0.0)
    total = sum(points.values()) + unknown
    ranked = ranked[:5]
    out = [{"model": m, "share": round(100 * p / total), "basis": TIER_BASIS.get(best_tier[m], "Low")} for m, p in ranked]
    if unknown:
        out.append({"model": UNATTRIBUTED, "share": round(100 * unknown / total),
                    "basis": "No model-specific artifact or provenance - the evidence is consistent with many models"})
        out.sort(key=lambda a: -a["share"])
    return out


def sort_findings(findings):
    return sorted(findings, key=lambda f: (TIER_ORDER.index(f["tier"]), -abs(f["weight"])))
