"""Command-line lookup, for testing without the web app.

    python -m discovery "BetterHelp"
    python -m discovery com.betterhelp --collect
"""

from __future__ import annotations

import argparse
import json
import sys

from .collector import collect_evidence, discover
from .contract_adapter import to_contract


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m discovery")
    p.add_argument("query", help="app name, package ID, or Play Store link")
    p.add_argument("--collect", action="store_true",
                   help="collect evidence for the resolved package (you are confirming it)")
    args = p.parse_args(argv)

    result = discover(args.query)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    if not args.collect:
        return 0
    if result.get("status") != "resolved":
        print("\nNot collecting: pick one package ID above and rerun with it and --collect.", file=sys.stderr)
        return 2
    bundle = collect_evidence(result["package_id"])
    print(json.dumps(to_contract(bundle), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
