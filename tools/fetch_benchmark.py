"""Download the TextSight 2026 AI-text detection control set (CC BY-SA 4.0) for evaluation.

700 English passages: 644 human (pre-2022 Wikipedia, CC-BY papers by non-native English
writers, public-domain literature) and 56 AI passages from current models (Claude Opus 5,
Claude Haiku 4.5, GPT-4.1, gpt-oss-120b, Qwen 3.8), genre-matched to the human text.
https://huggingface.co/datasets/textsightai/ai-text-detection-benchmark-2026

It is used only for evaluation, never for training, so the numbers stay honest.

Usage: python tools/fetch_benchmark.py  ->  data/benchmark/*.jsonl
"""
import urllib.request
from pathlib import Path

BASE = "https://huggingface.co/datasets/textsightai/ai-text-detection-benchmark-2026/resolve/main/data/"
FILES = ["ai_generated_2026-09-29.jsonl", "human_wikipedia_pre2022.jsonl",
         "human_pmc_ccby_nonanglophone.jsonl", "human_literature_publicdomain.jsonl"]

out = Path(__file__).resolve().parent.parent / "data" / "benchmark"
out.mkdir(parents=True, exist_ok=True)
for f in FILES:
    urllib.request.urlretrieve(BASE + f, out / f)
    print("saved", out / f)
