"""Download a labelled, balanced sample of the RAID benchmark for training the text classifier.

RAID (Dugan et al., ACL 2024, MIT licence) has human text plus output from 11 LLMs across
several genres. This script reads a random subset of the Hugging Face parquet row groups over
HTTP (about 1 MB each), keeps only un-attacked English prose, and writes a JSONL file:

    {"text": ..., "label": "human" | "ai", "family": "...", "model": "...", "domain": "..."}

Usage:
    python tools/fetch_raid_sample.py --groups 90 --per-model 450 --out data/raid_sample.jsonl

Needs: pyarrow, fsspec, aiohttp (local Python only; not used by the website).
Note: RAID's models date from 2023 (GPT-3.5/4, Llama 2, Mistral 7B, Cohere, MPT). They do not
include Claude or Gemini, so a classifier trained on this sample only knows those families.
"""
import argparse
import json
import random
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

import fsspec
import pyarrow.parquet as pq

FAMILY = {
    "human": "Human",
    "gpt2": "OpenAI (GPT / ChatGPT)", "gpt3": "OpenAI (GPT / ChatGPT)",
    "chatgpt": "OpenAI (GPT / ChatGPT)", "gpt4": "OpenAI (GPT / ChatGPT)",
    "llama-chat": "Meta (Llama)",
    "mistral": "Mistral", "mistral-chat": "Mistral",
    "cohere": "Cohere", "cohere-chat": "Cohere",
    "mpt": "MosaicML (MPT)", "mpt-chat": "MosaicML (MPT)",
}
PROSE = {"abstracts", "books", "news", "reddit", "reviews", "wiki", "recipes"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--groups", type=int, default=90, help="parquet row groups to read (~1 MB each)")
    ap.add_argument("--per-model", type=int, default=450)
    ap.add_argument("--seed", type=int, default=477)
    ap.add_argument("--out", default="data/raid_sample.jsonl")
    a = ap.parse_args()

    meta = json.load(urllib.request.urlopen("https://datasets-server.huggingface.co/parquet?dataset=liamdugan/raid"))
    shards = [f["url"] for f in meta["parquet_files"] if f["config"] == "raid" and f["split"] == "train"]
    fs = fsspec.filesystem("http")
    files = [pq.ParquetFile(fs.open(u, block_size=1 << 20)) for u in shards]
    # Row groups are sorted by attack / model / domain. Use the footer statistics (no data download)
    # to keep only groups that are entirely un-attacked prose.
    pairs = []
    for i, f in enumerate(files):
        md = f.metadata
        col = {md.schema.column(k).name: k for k in range(md.num_columns)}
        for g in range(md.num_row_groups):
            st = lambda name: md.row_group(g).column(col[name]).statistics  # noqa: E731
            at, dm = st("attack"), st("domain")
            if at is not None and at.has_min_max and at.min == at.max == "none" and dm.min in PROSE and dm.max in PROSE:
                pairs.append((i, g))
    rng = random.Random(a.seed)
    rng.shuffle(pairs)
    print(f"{len(pairs)} clean row groups available; reading {min(a.groups, len(pairs))}", flush=True)

    by_model = defaultdict(list)
    for n, (i, g) in enumerate(pairs[: a.groups], 1):
        t = files[i].read_row_group(g, columns=["model", "attack", "domain", "decoding", "generation"]).to_pylist()
        for r in t:
            text = (r["generation"] or "").strip()
            if r["attack"] == "none" and r["domain"] in PROSE and r["model"] in FAMILY and len(text.split()) >= 40:
                by_model[r["model"]].append({"text": text, "label": "human" if r["model"] == "human" else "ai",
                                             "family": FAMILY[r["model"]], "model": r["model"], "domain": r["domain"],
                                             "source": "raid"})
        print(f"group {n}/{a.groups}: " + ", ".join(f"{m}={len(v)}" for m, v in sorted(by_model.items())), flush=True)

    rows = []
    for m, v in by_model.items():
        rng.shuffle(v)
        # human text is the class the false-positive rate depends on, so keep more of it
        rows += v[: a.per_model * (4 if m == "human" else 1)]
    rng.shuffle(rows)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print("wrote", len(rows), "rows to", a.out, Counter(r["family"] for r in rows))


if __name__ == "__main__":
    main()
