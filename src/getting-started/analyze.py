"""Run the PQSee checkout workflow on Zeek JSON logs or an offline capture."""
import subprocess

from campus_analysis.analyze import cli, parse_args
from inputs import archive_input


def main():
    args = parse_args(description=__doc__, input_help="Hourly Zeek archive directory or .pcap/.pcapng file")
    try:
        with archive_input(args.input) as archive:
            args.input = archive
            cli(args)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(str(exc)) from None


if __name__ == "__main__":
    main()
