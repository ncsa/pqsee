#!/usr/bin/env python3
"""Rewrite src/pqsee-rs/data/domain-suffixes.txt from the Public Suffix List.

    curl -fsSo /tmp/list.dat https://publicsuffix.org/list/public_suffix_list.dat
    python3 scripts/update-suffixes.py /tmp/list.dat
"""
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
version = re.search(r"^// VERSION: (\S+)", text, re.M)[1]
section = text.split("// ===BEGIN ICANN DOMAINS===")[1].split("// ===END ICANN DOMAINS===")[0]
rules = [line.split()[0] for line in section.splitlines() if line.strip() and not line.startswith("//")]
encoded = {rule if rule.isascii() else rule.encode("idna").decode() for rule in rules if "." in rule}
header = f"""\
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// From https://publicsuffix.org/list/public_suffix_list.dat, version {version}:
// the rules of the ICANN section that have more than one label, with
// international names in Punycode. Made by scripts/update-suffixes.py.
"""
output = pathlib.Path(__file__).parent.parent / "src/pqsee-rs/data/domain-suffixes.txt"
output.write_text(header + "\n".join(sorted(encoded)) + "\n")
print(f"{len(encoded)} rules in {output}")
