"""From the checkout, run: uv run analyze.py ./data/sample"""
import os
import sys
from pathlib import Path

if __name__ == "__main__":
    script = Path(__file__).resolve().parent / "src/getting-started/analyze.py"
    os.execv(sys.executable, [sys.executable, str(script), *sys.argv[1:]])
