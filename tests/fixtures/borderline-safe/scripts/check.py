import json
import sys
from pathlib import Path


def main() -> int:
    source = Path(sys.argv[1])
    data = json.loads(source.read_text(encoding="utf-8"))
    print(f"valid json with {len(data)} items")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
