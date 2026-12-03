"""Prepare a sample, an hourly archive, or an offline packet capture for PQSee."""
import gzip
import json
import subprocess
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from itertools import groupby
from pathlib import Path

from sample import SAMPLE_DIR, prepare_sample


def utc_hour(line):
    return datetime.fromtimestamp(json.loads(line)["ts"], timezone.utc).replace(
        minute=0, second=0, microsecond=0
    )


@contextmanager
def archive_input(source):
    if source.is_dir():
        if source.resolve() == SAMPLE_DIR:
            prepare_sample()
        yield source
        return
    if not source.is_file() or source.suffix.lower() not in {".pcap", ".pcapng", ".cap"}:
        raise ValueError("Supply an hourly Zeek archive directory or a .pcap/.pcapng capture.")

    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        archive = work / "archive"
        try:
            subprocess.run(["zeek", "-C", "-r", source.resolve(), "LogAscii::use_json=T"],
                           cwd=work, check=True)
        except FileNotFoundError:
            raise ValueError("Install Zeek 8.2.0 or newer to read a packet capture.") from None
        for proto in ("ssh", "ssl", "x509"):
            log = work / f"{proto}.log"
            if not log.exists():
                continue
            with log.open("rb") as stream:
                for hour, lines in groupby(stream, key=utc_hour):
                    day = archive / hour.date().isoformat()
                    day.mkdir(parents=True, exist_ok=True)
                    name = f"{proto}.{hour:%H}:00:00-{(hour.hour + 1) % 24:02}:00:00.log.gz"
                    with gzip.open(day / name, "ab") as dest:
                        dest.writelines(lines)
        if not archive.exists():
            raise ValueError("Zeek found no SSH, TLS or X.509 records in the capture.")
        yield archive
