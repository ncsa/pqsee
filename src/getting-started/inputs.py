"""Prepare a sample, an hourly archive, plain Zeek logs, or an offline packet capture for PQSee."""
import gzip
import json
import subprocess
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from itertools import groupby
from pathlib import Path

from sample import SAMPLE_DIR, prepare_sample

PROTOCOLS = ("ssh", "ssl", "x509")


def utc_hour(line):
    try:
        ts = json.loads(line)["ts"]
    except (ValueError, KeyError, TypeError):
        raise ValueError("Zeek logs must be JSON, one record per line (LogAscii::use_json=T).") from None
    return datetime.fromtimestamp(ts, timezone.utc).replace(minute=0, second=0, microsecond=0)


def hourly_archive(logs, archive):
    """Split ssh.log, ssl.log and x509.log, as Zeek writes them, into hourly archives."""
    for proto in PROTOCOLS:
        log = logs / f"{proto}.log"
        if not log.exists():
            continue
        with log.open("rb") as stream:
            for hour, lines in groupby(stream, key=utc_hour):
                day = archive / hour.date().isoformat()
                day.mkdir(parents=True, exist_ok=True)
                name = f"{proto}.{hour:%H}:00:00-{(hour.hour + 1) % 24:02}:00:00.log.gz"
                with gzip.open(day / name, "ab") as dest:
                    dest.writelines(lines)
    return archive.exists()


@contextmanager
def archive_input(source):
    if source.is_dir():
        if source.resolve() == SAMPLE_DIR:
            prepare_sample()
        if any((source / f"{proto}.log").is_file() for proto in PROTOCOLS):
            # Logs that Zeek has not rotated: the output of `zeek -r`, or a sensor's current logs.
            with tempfile.TemporaryDirectory() as scratch:
                archive = Path(scratch) / "archive"
                if not hourly_archive(source, archive):
                    raise ValueError("The Zeek logs hold no SSH, TLS or X.509 records.")
                yield archive
            return
        yield source
        return
    if not source.is_file() or source.suffix.lower() not in {".pcap", ".pcapng", ".cap"}:
        raise ValueError("Supply an hourly Zeek archive directory, a directory of Zeek JSON logs, or a .pcap/.pcapng capture.")

    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        archive = work / "archive"
        try:
            subprocess.run(["zeek", "-C", "-r", source.resolve(), "LogAscii::use_json=T"],
                           cwd=work, check=True)
        except FileNotFoundError:
            raise ValueError("Install Zeek 8.2.0 or newer to read a packet capture.") from None
        if not hourly_archive(work, archive):
            raise ValueError("Zeek found no SSH, TLS or X.509 records in the capture.")
        yield archive
