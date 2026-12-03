"""From the checkout, run: uv run analyze.py ./data/sample"""
from campus_analysis.analyze import cli, parse_args
from data.sample.generate import SAMPLE_DIR, prepare_sample


if __name__ == "__main__":
    args = parse_args()
    if args.input.resolve() == SAMPLE_DIR:
        prepare_sample()
    cli(args)
