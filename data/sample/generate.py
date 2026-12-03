"""Compatibility entry point for generating the checkout sample."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src/getting-started"))
from sample import SAMPLE_DIR, prepare_sample

if __name__ == "__main__":
    prepare_sample()
