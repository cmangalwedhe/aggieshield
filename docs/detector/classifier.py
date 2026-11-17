"""Trained text classifier: hashed character and word n-grams -> multinomial logistic regression.

The same `featurize` function is used by tools/train_text_classifier.py, so training and the
browser see identical features. Weights live in text_model.json (int8, base64) and are loaded
lazily. Only numpy is needed, so it runs under Pyodide.

The classes are "Human" plus the model families present in the training data. The model file
records which families it knows and its measured accuracy, and the UI shows both: a family the
classifier never saw (for example Claude or Gemini if the data had none) cannot be predicted.
"""
import base64
import json
import math
import os
import re
import zlib

import numpy as np

DIM = 1 << 16
MAX_CHARS = 4000
_WORD = re.compile(r"[a-z0-9']+|[^\sa-z0-9]")
_model = None


def _h(s):
    return zlib.crc32(s.encode("utf-8")) & (DIM - 1)


def featurize(text):
    """Sparse feature dict {index: value}: char 2-4 grams inside words, word 1-2 grams, punctuation habits."""
    t = re.sub(r"\s+", " ", text[:MAX_CHARS].lower()).strip()
    counts = {}

    def add(key):
        i = _h(key)
        counts[i] = counts.get(i, 0) + 1

    toks = _WORD.findall(t)
    for w in toks:
        padded = f" {w} "
        for n in (2, 3, 4):
            for k in range(len(padded) - n + 1):
                add("c" + padded[k:k + n])
    for k, w in enumerate(toks):
        add("w" + w)
        if k:
            add("b" + toks[k - 1] + " " + w)
    # length-normalised style counts, hashed into the same space
    raw = text[:MAX_CHARS]
    for name, pat in (("emdash", "—"), ("endash", "–"), ("semicolon", ";"), ("colon", ":"), ("excl", "!"),
                      ("quest", "?"), ("paren", "("), ("bullet", "\n-"), ("star", "**"), ("newline", "\n\n")):
        c = raw.count(pat)
        if c:
            add("s" + name)
            counts[_h("s" + name)] += min(5, c)

    if not counts:
        return {}
    feats = {i: 1.0 + math.log(c) for i, c in counts.items()}
    norm = math.sqrt(sum(v * v for v in feats.values()))
    return {i: v / norm for i, v in feats.items()}


def _head(h, dim):
    q = np.frombuffer(base64.b64decode(h["weights"]), dtype=np.int8).reshape(-1, dim)
    return {"classes": h["classes"], "W": q.astype(np.float32) * np.asarray(h["scales"], dtype=np.float32)[:, None],
            "b": np.asarray(h["intercepts"], dtype=np.float32)}


def load(path=None):
    global _model
    if _model is None:
        path = path or os.path.join(os.path.dirname(__file__), "text_model.json")
        if not os.path.exists(path):
            _model = False
            return None
        with open(path, encoding="utf-8") as fh:
            m = json.load(fh)
        m["det"] = _head(m.pop("detector"), m["dim"])
        m["fam"] = _head(m.pop("family"), m["dim"])
        _model = m
    return _model or None


def _scores(head, idx, val):
    z = head["W"][:, idx] @ val + head["b"]
    if len(head["classes"]) == 2 and z.shape[0] == 1:  # binary sklearn model stores one row
        z = np.array([0.0, z[0]], dtype=np.float32)
    z = np.exp(z - z.max())
    return z / z.sum()


def predict(text):
    """Return {"p_ai", "threshold", "families": {family: prob}, "meta"} or None if no model is present."""
    m = load()
    if not m:
        return None
    f = featurize(text)
    if not f:
        return None
    idx = np.fromiter(f.keys(), dtype=np.int64)
    val = np.fromiter(f.values(), dtype=np.float32)
    p_ai = float(_scores(m["det"], idx, val)[1])
    fam = _scores(m["fam"], idx, val)
    return {"p_ai": p_ai, "threshold": m["threshold"],
            "families": {c: float(v) for c, v in zip(m["fam"]["classes"], fam)},
            "meta": {"families": m["families"], "heldout": m["heldout"], "benchmark": m.get("benchmark"),
                     "score_weight": m.get("score_weight", 0.0)}}
