"""Train the text classifier used by docs/detector/classifier.py.

    python tools/fetch_raid_sample.py                       # -> data/raid_sample.jsonl  (human + 2023 models)
    python tools/fetch_arena_sample.py --groups 42 --per-family 2000 --out data/arena_large.jsonl
    python tools/train_text_classifier.py --detector data/raid_sample.jsonl data/arena_large.jsonl \
                                          --family data/arena_large.jsonl

Input rows: {"text", "label": "human"|"ai", "family"}.

Two heads are trained:
  detector - human vs AI (binary, balanced). Its threshold is set on a validation split for ~2% false
             positives, and it only influences the AI score if it also holds up on the independent
             benchmark in data/benchmark (score_weight gate).
  family   - which family, trained only on the --family files (recent chat models). Each family gets a
             confidence cut-off chosen on a validation split so that, above it, the family name was
             right at least TARGET_PRECISION of the time. Below its cut-off the family is shown only
             as a low-weight candidate.

Writes docs/detector/text_model.json, data/holdout.jsonl (detector) and data/family_holdout.jsonl
(family), neither of which is used for training or calibration. Needs scikit-learn and scipy.
"""
import argparse
import base64
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "docs"))
from detector import classifier  # noqa: E402

TARGET_FPR = 0.02
TARGET_PRECISION = 0.7
MIN_SUPPORT = 15


def deduplicate(rows):
    seen = set()
    for row in rows:
        key = row["text"][:200]
        if key not in seen:
            seen.add(key)
            yield row


def load(files):
    rows = []
    for filename in files:
        with open(filename, encoding="utf-8") as fh:
            rows.extend(json.loads(line) for line in fh if line.strip())
    return list(deduplicate(rows))


def matrix(texts):
    rows, cols, vals = [], [], []
    for r, t in enumerate(texts):
        for c, v in classifier.featurize(t).items():
            rows.append(r)
            cols.append(c)
            vals.append(v)
    return csr_matrix((vals, (rows, cols)), shape=(len(texts), classifier.DIM), dtype=np.float32)


def export(clf):
    W = clf.coef_.astype(np.float32)
    scales = np.maximum(np.abs(W).max(axis=1), 1e-9) / 127.0
    q = np.clip(np.round(W / scales[:, None]), -127, 127).astype(np.int8)
    return {"classes": [str(c) for c in clf.classes_], "scales": scales.tolist(),
            "intercepts": clf.intercept_.astype(float).tolist(), "weights": base64.b64encode(q.tobytes()).decode()}


def save(rows, name):
    with open(ROOT / "data" / name, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")


def train_detector(rows):
    lab = np.array(["Human" if r["label"] == "human" else r["family"] for r in rows])
    idx = np.arange(len(rows))
    rest, ho = train_test_split(idx, test_size=0.2, random_state=477, stratify=lab)
    tr, va = train_test_split(rest, test_size=0.15, random_state=477, stratify=lab[rest])
    save([rows[i] for i in ho], "holdout.jsonl")
    holdout_keys = {rows[i]["text"][:200] for i in ho}
    X = matrix([r["text"] for r in rows])
    y = (lab != "Human").astype(int)
    det = LogisticRegression(C=4.0, max_iter=3000, class_weight="balanced").fit(X[tr], y[tr])
    threshold = float(np.quantile(det.predict_proba(X[va])[:, 1][y[va] == 0], 1 - TARGET_FPR))
    ph = det.predict_proba(X[ho])[:, 1]
    m = {"auc": round(float(roc_auc_score(y[ho], ph)), 3),
         "fpr": round(float(((ph >= threshold) & (y[ho] == 0)).sum() / max(1, (y[ho] == 0).sum())), 3),
         "tpr": round(float(((ph >= threshold) & (y[ho] == 1)).sum() / max(1, y[ho].sum())), 3), "n": int(len(ho))}
    print(f"detector held-out: AUC {m['auc']}  FPR {m['fpr']:.1%}  TPR {m['tpr']:.1%}  (threshold {threshold:.3f})")
    return det, threshold, m, holdout_keys


def calibrate(P, y, classes):
    """Per family: lowest top-probability cut-off at which precision on validation >= TARGET_PRECISION."""
    top = P.argmax(axis=1)
    conf = P.max(axis=1)
    cal = {}
    for k, c in enumerate(classes):
        sel = np.where(top == k)[0]
        order = sel[np.argsort(-conf[sel])]
        best = None
        hits = 0
        for n, i in enumerate(order, 1):
            hits += y[i] == c
            if n >= MIN_SUPPORT and hits / n >= TARGET_PRECISION:
                best = (float(conf[i]), hits / n, n)
        cal[c] = {"threshold": round(best[0], 4), "precision": round(best[1], 3), "support": best[2]} if best else None
    return cal


def train_family(rows, detector_keys, holdout_keys):
    rows = list(deduplicate(rows))
    lab = np.array([r["family"] for r in rows])
    keep = [f for f, n in Counter(lab).items() if n >= 150]
    # Keep the classes roughly balanced: cap every class (including Human) at the largest AI family size.
    cap = max(n for f, n in Counter(lab).items() if f != "Human")
    rng = np.random.default_rng(477)
    order = rng.permutation(len(rows))
    seen = Counter()
    rows = [rows[i] for i in order if (seen.update([rows[i]["family"]]) or seen[rows[i]["family"]] <= cap)]
    lab = np.array([r["family"] for r in rows])
    rows = [r for r in rows if r["family"] in keep]
    lab = np.array([r["family"] for r in rows])
    print("family rows:", dict(Counter(lab.tolist())))
    # Reuse the detector's test assignment for shared passages. Only family-only
    # passages need a new split, so neither head trains on the other's test rows.
    rest, ho, new = [], [], []
    for i, row in enumerate(rows):
        key = row["text"][:200]
        if key in holdout_keys:
            ho.append(i)
        elif key in detector_keys:
            rest.append(i)
        else:
            new.append(i)
    if new:
        extra_train, extra_test = train_test_split(new, test_size=0.2, random_state=477)
        rest.extend(extra_train)
        ho.extend(extra_test)
    tr, va = train_test_split(rest, test_size=0.2, random_state=477, stratify=lab[rest])
    save([rows[i] for i in ho], "family_holdout.jsonl")
    X = matrix([r["text"] for r in rows])
    best = None
    for C in (1.0, 3.0, 8.0, 20.0):
        clf = LogisticRegression(C=C, max_iter=4000, class_weight="balanced").fit(X[tr], lab[tr])
        acc = float(np.mean(clf.predict(X[va]) == lab[va]))
        print(f"  C={C:<5} validation accuracy {acc:.1%}")
        if best is None or acc > best[1]:
            best = (C, acc, clf)
    C, _, clf = best
    classes = [str(c) for c in clf.classes_]
    cal = calibrate(clf.predict_proba(X[va]), lab[va], classes)
    # held-out report, using the calibrated cut-offs exactly as the site does
    P = clf.predict_proba(X[ho])
    pred = np.array(classes)[P.argmax(axis=1)]
    conf = P.max(axis=1)
    named = np.array([cal[p] is not None and c >= cal[p]["threshold"] for p, c in zip(pred, conf)])
    acc = float(np.mean(pred == lab[ho]))
    prec = float(np.mean(pred[named] == lab[ho][named])) if named.any() else float("nan")
    per = {}
    for c in classes:
        t = lab[ho] == c
        per[c] = {"recall_top1": round(float(np.mean(pred[t] == c)), 3),
                  "named_confidently": int((named & (pred == c)).sum()),
                  "precision_when_named": round(float(np.mean(lab[ho][named & (pred == c)] == c)), 3) if (named & (pred == c)).any() else None}
    named &= pred != "Human"  # "Human" is never shown as a model name
    prec = float(np.mean(pred[named] == lab[ho][named])) if named.any() else float("nan")
    is_h = lab[ho] == "Human"
    human_named = float(np.mean(named[is_h])) if is_h.any() else float("nan")
    print(f"family held-out (C={C}): top-1 accuracy {acc:.1%}; named confidently {named.mean():.1%} of rows, "
          f"precision when named {prec:.1%}; human rows given a model name {human_named:.1%}")
    for c in classes:
        print(f"  {c:<26} cut-off {cal[c]['threshold'] if cal[c] else '-':<8} {per[c]}")
    metrics = {"family_accuracy": round(acc, 3), "coverage": round(float(named.mean()), 3), "human_named": round(human_named, 3),
               "precision_when_named": round(prec, 3), "per_family": per, "n": int(len(ho)), "C": C}
    return clf, cal, metrics


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--detector", nargs="+", required=True, help="JSONL with human and AI rows")
    ap.add_argument("--family", nargs="+", required=True, help="JSONL with AI rows from recent models")
    ap.add_argument("--out", default=str(ROOT / "docs" / "detector" / "text_model.json"))
    a = ap.parse_args()
    (ROOT / "data").mkdir(exist_ok=True)

    det_rows = load(a.detector)
    print("detector rows:", dict(Counter("Human" if r["label"] == "human" else "AI" for r in det_rows)))
    det, threshold, det_m, holdout_keys = train_detector(det_rows)
    fam_rows = [dict(r, family="Human") if r["label"] == "human" else r for r in load(a.family)]
    fam_rows.extend(dict(r, family="Human") for r in det_rows if r["label"] == "human")
    detector_keys = {r["text"][:200] for r in det_rows}
    fam, cal, fam_m = train_family(fam_rows, detector_keys, holdout_keys)

    out = {"version": 3, "dim": classifier.DIM, "threshold": threshold,
           "detector": export(det), "family": export(fam), "families": [str(c) for c in fam.classes_ if c != "Human"],
           "family_calibration": cal, "target_precision": TARGET_PRECISION,
           "trained_on": sorted({f"{r.get('source', '?')}:{r.get('model', r.get('family'))}" for r in det_rows}),
           "heldout": {**det_m, **fam_m}, "score_weight": 0.0}

    bench = sorted((ROOT / "data" / "benchmark").glob("*.jsonl"))
    if bench:
        brows = [json.loads(line) for f in bench for line in open(f, encoding="utf-8") if line.strip()]
        bp = det.predict_proba(matrix([r["text"] for r in brows]))[:, 1]
        by = np.array([r["label"] == "ai" for r in brows])
        b_auc = float(roc_auc_score(by, bp))
        b_fpr = float(((bp >= threshold) & ~by).sum() / max(1, (~by).sum()))
        out["benchmark"] = {"name": "TextSight 2026 control set", "auc": round(b_auc, 3), "fpr": round(b_fpr, 3), "n": len(brows)}
        out["score_weight"] = 0.5 if b_auc >= 0.8 and b_fpr <= 0.05 else 0.0
        print(f"benchmark detector: AUC {b_auc:.3f}  FPR {b_fpr:.1%}  -> score_weight {out['score_weight']}")

    Path(a.out).write_text(json.dumps(out))
    print("wrote", a.out, f"{Path(a.out).stat().st_size / 1e6:.2f} MB")


if __name__ == "__main__":
    main()
