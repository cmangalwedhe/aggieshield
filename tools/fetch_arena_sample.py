"""Download recent chatbot output with model labels from LMArena (arena-human-preference-140k, 2025).

Gives the classifier families that RAID lacks (Claude, Gemini, Grok, Qwen, DeepSeek) and newer
versions of the ones it has. Reads a few parquet row groups over HTTP and keeps the first reply
of each conversation when it is English prose (no code blocks, 60-700 words).

Licence: prompts CC-BY-4.0; model outputs are governed by each provider's terms of use. Used
here only to train a small detector for research; the text itself is not redistributed (data/
is git-ignored and the shipped model file holds only hashed feature weights).

    python tools/fetch_arena_sample.py --groups 10 --per-family 450 --out data/arena_sample.jsonl
"""
import argparse
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path

import fsspec
import pyarrow.parquet as pq

URL = "https://huggingface.co/datasets/lmarena-ai/arena-human-preference-140k/resolve/main/data/train-0000{}-of-00007.parquet"
FAMILIES = [  # (model-name prefix regex, family label used by the detector)
    (r"^claude", "Anthropic (Claude)"), (r"^(gemini|gemma)", "Google (Gemini)"),
    (r"^(gpt|chatgpt|o\d)", "OpenAI (GPT / ChatGPT)"), (r"^llama", "Meta (Llama)"),
    (r"^(mistral|magistral|mixtral|codestral)", "Mistral"), (r"^(qwen|qwq)", "Qwen (Alibaba)"),
    (r"^deepseek", "DeepSeek"), (r"^grok", "xAI (Grok)"), (r"^(command|cohere)", "Cohere"),
]


def family(model):
    m = (model or "").lower()
    return next((f for p, f in FAMILIES if re.match(p, m)), None)


def first_reply(conv):
    for turn in conv or []:
        if turn["role"] == "assistant":
            return "\n".join(c["text"] for c in turn["content"] if c.get("type") == "text" and c.get("text"))
    return ""


def first_prompt(conv):
    for turn in conv or []:
        if turn["role"] == "user":
            return "\n".join(c["text"] for c in turn["content"] if c.get("type") == "text" and c.get("text"))
    return ""


def usable_prompt(t):
    """Human-written user prompts (CC-BY-4.0): long enough to analyse, no pasted code or chat formatting."""
    words = len(t.split())
    if not 40 <= words <= 700 or "```" in t or "**" in t or re.search(r"(?m)^#{1,4} |^\s*[*-] \S.*\n\s*[*-] \S", t):
        return False
    return sum(ch.isascii() for ch in t) / max(1, len(t)) >= 0.97


def usable(t):
    words = len(t.split())
    if "```" in t or not 60 <= words <= 700:
        return False
    if sum(ch.isascii() for ch in t) / max(1, len(t)) < 0.97:  # English-ish only
        return False
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--groups", type=int, default=10)
    ap.add_argument("--per-family", type=int, default=450)
    ap.add_argument("--seed", type=int, default=477)
    ap.add_argument("--out", default="data/arena_sample.jsonl")
    ap.add_argument("--prompts", action="store_true", help="also keep human-written user prompts as label 'human'")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    fs = fsspec.filesystem("http")
    shards = list(range(7))
    rng.shuffle(shards)
    by_fam = defaultdict(list)
    seen = set()
    read = 0
    for s in shards:
        f = pq.ParquetFile(fs.open(URL.format(s), block_size=1 << 20))
        groups = list(range(f.metadata.num_row_groups))
        rng.shuffle(groups)
        for g in groups[: max(3, -(-a.groups // len(shards)))]:
            t = f.read_row_group(g, columns=["model_a", "model_b", "conversation_a", "conversation_b"]).to_pylist()
            for r in t:
                for side in ("a", "b"):
                    fam, text = family(r[f"model_{side}"]), first_reply(r[f"conversation_{side}"]).strip()
                    if fam and usable(text) and text[:200] not in seen:
                        seen.add(text[:200])
                        by_fam[fam].append({"text": text, "label": "ai", "family": fam, "model": r[f"model_{side}"],
                                            "source": "lmarena-140k"})
                text = first_prompt(r["conversation_a"]).strip()
                if a.prompts and usable_prompt(text) and text[:200] not in seen:
                    seen.add(text[:200])
                    by_fam["Human"].append({"text": text, "label": "human", "family": "Human", "model": "human",
                                            "source": "lmarena-140k-prompt"})
            read += 1
            print(f"group {read}: " + ", ".join(f"{k.split(' ')[0]}={len(v)}" for k, v in sorted(by_fam.items())), flush=True)
            if read >= a.groups:
                break
        if read >= a.groups:
            break
    rows = []
    for v in by_fam.values():
        rng.shuffle(v)
        rows += v[: a.per_family]
    rng.shuffle(rows)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print("wrote", len(rows), "rows", Counter(r["family"] for r in rows))
    print("models:", Counter(r["model"] for r in rows).most_common(40))


if __name__ == "__main__":
    main()
