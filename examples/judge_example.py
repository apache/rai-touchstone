#!/usr/bin/env python3
"""Example judge for `touchstone score --judge-cmd`: reads one item and its rule
candidates as JSON on stdin, writes {"target", "relation", "reason"} on stdout.

It asks a model twice, with the candidates in opposite orders, and keeps an
answer only when both agree; otherwise it says "related" so a person decides.
That removes position bias, the best-documented judge bias (Zheng et al. 2023).

Use a model the pipeline under test does NOT use. Credentials come from the
environment (never from a file in the repo):

    # llmao (or any OpenAI-compatible server)
    export JUDGE_URL=https://<llmao host>/v1 JUDGE_KEY=<your key> JUDGE_MODEL=qwen3.5-9b
    # or Anthropic's API
    export ANTHROPIC_API_KEY=... JUDGE_MODEL=claude-sonnet-5-5
    touchstone score --fixture F RUN --judge-cmd "python3 examples/judge_example.py" \
        --judge-model "$JUDGE_MODEL" --judge-prompt examples/judge_prompt.txt

Thinking models (qwen3.5-9b thinks by default) answer after a <think> block;
it is dropped before the JSON is read, and JUDGE_MAX_TOKENS (default 4000)
leaves room for it.
"""
import json
import os
from pathlib import Path
import re
import sys
import urllib.request

PROMPT = (Path(__file__).with_name("judge_prompt.txt")).read_text(encoding="utf-8")


def describe(item: dict) -> str:
    return (f"title: {item['title']}\nseverity: {item.get('severity')}\nfiles: {', '.join(item.get('files', []))}\n"
            f"category: {item.get('category')}\nrequirements: {', '.join(item.get('requirements', []))}\n"
            f"description: {item.get('description', '')[:1500]}")


def ask(item: dict, candidates: list[dict]) -> dict:
    listing = "\n\n".join(f"[{c['id']}]\n{describe(c)}" for c in candidates)
    message = f"{PROMPT}\n\nFINDING\n{describe(item)}\n\nCANDIDATES\n{listing}\n\nAnswer with JSON only."
    model = os.environ["JUDGE_MODEL"]
    if os.environ.get("JUDGE_URL"):  # any OpenAI-compatible endpoint, e.g. a local vLLM
        body = {"model": model, "temperature": 0, "max_tokens": int(os.environ.get("JUDGE_MAX_TOKENS") or 4000),
                "messages": [{"role": "user", "content": message}]}
        request = urllib.request.Request(os.environ["JUDGE_URL"].rstrip("/") + "/chat/completions", data=json.dumps(body).encode(),
                                         headers={"Content-Type": "application/json", "Authorization": f"Bearer {os.environ.get('JUDGE_KEY', 'none')}"})
        text = json.loads(urllib.request.urlopen(request, timeout=300).read())["choices"][0]["message"]["content"] or ""
    else:
        import anthropic

        reply = anthropic.Anthropic().messages.create(model=model, max_tokens=300, temperature=0, messages=[{"role": "user", "content": message}])
        text = reply.content[0].text
    return parse_answer(text)


def parse_answer(text: str) -> dict:
    """The last JSON object in the reply, after dropping any <think> block."""
    text = re.sub(r"<think>[\s\S]*?(</think>|$)", "", text or "")
    for match in reversed(list(re.finditer(r"\{[^{}]*\}", text))):
        try:
            return json.loads(match.group())
        except ValueError:
            continue
    return {"target": None, "relation": "none", "reason": "no JSON in the judge's reply"}


def main() -> None:
    request = json.load(sys.stdin)
    item, candidates = request["item"], request["candidates"]
    first = ask(item, candidates)
    second = ask(item, list(reversed(candidates)))
    if (first.get("relation"), first.get("target")) == (second.get("relation"), second.get("target")):
        answer = first
    else:
        answer = {"target": first.get("target") or second.get("target"), "relation": "related",
                  "reason": "judge answers changed with candidate order; left for a person"}
    json.dump(answer, sys.stdout)


if __name__ == "__main__":
    main()
