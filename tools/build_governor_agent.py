"""Build governor/touchstone_score.py from the template and Touchstone's own modules.

    python3 tools/build_governor_agent.py            # writes governor/touchstone_score.py
    python3 tools/build_governor_agent.py --check    # exit 1 if the generated file is stale (for CI)

The modules are embedded as source strings and loaded inside run() under a
private package name, so the agent needs nothing installed in Governor and
computes exactly what `touchstone score` computes.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
MODULES = {"stats": "stats.py", "formats": "formats.py", "match": "match.py", "metrics": "metrics.py",
           "fingerprint": "fingerprint.py", "adapters": "adapters/__init__.py", "adapters.asvs": "adapters/asvs.py"}


def build() -> str:
    sys.path.insert(0, str(ROOT))
    from touchstone import __version__

    template = (ROOT / "governor" / "touchstone_score.template.py").read_text(encoding="utf-8")
    sources = {name: (ROOT / "touchstone" / rel).read_text(encoding="utf-8") for name, rel in MODULES.items()}
    body = "{\n" + "".join(f"        {name!r}: {src!r},\n" for name, src in sources.items()) + "    }"
    return (template.replace("__TOUCHSTONE_SOURCES__", body).replace("__TOUCHSTONE_VERSION__", __version__))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    out = ROOT / "governor" / "touchstone_score.py"
    text = build()
    if args.check:
        if not out.is_file() or out.read_text(encoding="utf-8") != text:
            print(f"{out} is stale: run python3 tools/build_governor_agent.py")
            return 1
        return 0
    out.write_text(text, encoding="utf-8")
    print(f"wrote {out} ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
