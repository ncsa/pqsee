#!/usr/bin/env python3
"""Compare PQSee's transition rules with the status data that NIST publishes.

    scripts/check-transition-rules.py          read the file from NIST
    scripts/check-transition-rules.py FILE     read a saved copy

Exit status 0: they agree. 1: they differ, or NIST lists something new. 2: the data cannot be read.
The joint statement of the agencies has no data file, so check that page by hand.
The key sizes and curves of certificates are in src/pqsee-rs/src/transition.rs, not in the rules file.
"""

import fnmatch
import json
import pathlib
import re
import sys
import urllib.request

URL = "https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.json"
RULES = pathlib.Path(__file__).resolve().parent.parent / "src/pqsee-rs/data/transition-rules.csv"

# The timelines that the priorities and their descriptions in DETAILS.md stand for: status, first and last day.
NOW = (("disallowed", None, None),)
AFTER_2027 = (("deprecated", None, "2027-12-31"), ("disallowed", "2028-01-01", None))
AFTER_2032 = (("deprecated", None, "2032-12-31"), ("disallowed", "2033-01-01", None))
FROM_2029 = (("acceptable", None, "2028-12-31"), ("deprecated", "2029-01-01", "2032-12-31"), ("disallowed", "2033-01-01", None))
PRIORITY = {
    NOW: "mitigate-immediately",
    AFTER_2027: "transition-quickly",
    AFTER_2032: "transition-quickly",
    FROM_2029: "deprecated-after-2028",
}
# Only these curves are deprecated now and disallowed after 2032.
LATE_CURVES = {"K-409", "K-571", "B-409", "B-571"}

# Records of NIST for signatures and key establishment. One that is not here is new.
QUANTUM_VULNERABLE = {
    "ffdh", "ffmqv", "ffc-ka-nonconforming", "ecdh", "ecmqv", "ecc-ka-nonconforming", "rsa-kas", "rsa-oaep",
    "rsa-ke-nonconforming", "dsa", "ecdsa", "eddsa", "rsassa-pkcs1-v1_5", "rsassa-pss", "rsa-x9-31",
}
POST_QUANTUM = {"ml-kem", "ml-dsa", "slh-dsa", "lms", "hss", "xmss", "xmss-mt"}
PUBLIC_KEY = {"key-agreement", "key-transport", "kem", "digital-signature"}
NEW_USES = {"ke-initiate", "key-establish", "sign"}
# The uses that a post-quantum record must list, by function.
POST_QUANTUM_USES = {"kem": {"key-establish"}, "digital-signature": {"sign", "verify"}}

# Logged names for each field, with the record of NIST and the parameters that they stand for.
SMALL_DH = ("ffdh", {"p_bits": 1024, "domain_parameters": "safe-prime"})
def large_dh(bits):
    return ("ffdh", {"p_bits": bits, "domain_parameters": "safe-prime"})


# The size of p of the SSH groups that SHA-512 is used with (RFC 8268).
SSH_GROUPS = {14: 2048, 15: 3072, 16: 4096, 17: 6144, 18: 8192}
P256, P384, P521 = ({"curve": f"P-{size}"} for size in (256, 384, 521))
ED25519, ED448 = {"curve": "edwards25519"}, {"curve": "edwards448"}
NAMES = [
    *(("curve", f"ffdhe{bits}", *large_dh(bits)) for bits in (2048, 3072, 4096, 6144, 8192)),
    ("kex_alg", "ecdh-sha2-nistp256", "ecdh", P256),
    ("kex_alg", "ecdh-sha2-nistp384", "ecdh", P384),
    ("kex_alg", "ecdh-sha2-nistp521", "ecdh", P521),
    ("kex_alg", "gss-nistp256-sha256-x", "ecdh", P256),
    ("kex_alg", "gss-nistp384-sha384-x", "ecdh", P384),
    ("kex_alg", "gss-nistp521-sha512-x", "ecdh", P521),
    ("kex_alg", "diffie-hellman-group1-sha1", *SMALL_DH),
    ("kex_alg", "gss-group1-sha1-x", *SMALL_DH),
    *(("kex_alg", f"diffie-hellman-group{n}-sha512", *large_dh(bits)) for n, bits in SSH_GROUPS.items()),
    *(("kex_alg", f"gss-group{n}-sha512-x", *large_dh(bits)) for n, bits in SSH_GROUPS.items()),
    ("kex_alg", "rsa1024-sha1", "rsa-oaep", {"modulus_bits": 1024}),
    ("kex_alg", "rsa2048-sha256", "rsa-oaep", {"modulus_bits": 2048}),
    ("host_key_alg", "ssh-dss", "dsa", {}),
    ("host_key_alg", "x509v3-ssh-dss", "dsa", {}),
    ("host_key_alg", "ssh-ed25519", "eddsa", ED25519),
    ("host_key_alg", "sk-ssh-ed25519@openssh.com", "eddsa", ED25519),
    ("host_key_alg", "ssh-ed448", "eddsa", ED448),
    ("host_key_alg", "ecdsa-sha2-nistp256", "ecdsa", P256),
    ("host_key_alg", "ecdsa-sha2-nistp384", "ecdsa", P384),
    ("host_key_alg", "ecdsa-sha2-nistp521", "ecdsa", P521),
    ("host_key_alg", "sk-ecdsa-sha2-nistp256@openssh.com", "ecdsa", P256),
    ("host_key_alg", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com", "ecdsa", P256),
    ("host_key_alg", "x509v3-ecdsa-sha2-nistp256", "ecdsa", P256),
    ("host_key_alg", "x509v3-ecdsa-sha2-nistp384", "ecdsa", P384),
    ("host_key_alg", "x509v3-ecdsa-sha2-nistp521", "ecdsa", P521),
    ("host_key_alg", "x509v3-rsa2048-sha256", "rsassa-pkcs1-v1_5", {"modulus_bits": 2048}),
    ("certificate.sig_alg", "dsa_with_SHA256", "dsa", {}),
    ("certificate.sig_alg", "ED25519", "eddsa", ED25519),
    ("certificate.sig_alg", "ED448", "eddsa", ED448),
    ("dnssec", "DSA", "dsa", {}),
    ("dnssec", "ECDSAP256SHA256", "ecdsa", P256),
    ("dnssec", "ECDSAP384SHA384", "ecdsa", P384),
    ("dnssec", "ED25519", "eddsa", ED25519),
    ("dnssec", "ED448", "eddsa", ED448),
    *(("ike", f"modp{bits}", *(large_dh(bits) if bits >= 2048 else SMALL_DH)) for bits in (768, 1024, 1536, 2048, 3072, 4096, 6144, 8192)),
    ("ike", "modp1024s160", "ffdh", {"p_bits": 1024, "domain_parameters": "FIPS 186-type"}),
    ("ike", "modp2048s224", "ffdh", {"p_bits": 2048, "domain_parameters": "FIPS 186-type"}),
    ("ike", "modp2048s256", "ffdh", {"p_bits": 2048, "domain_parameters": "FIPS 186-type"}),
    *(("ike", f"ecp{size}", "ecdh", {"curve": f"P-{size}"}) for size in (192, 224, 256, 384, 521)),
]
# Curves that the data does not list, with an order under the 224 bits that NIST requires.
UNLISTED_SMALL = {("curve", "secp160*"), ("curve", "sect193*")}


def read_rules():
    lines = [line for line in RULES.read_text().splitlines() if line and not line.startswith("#")]
    return [line.split(",") for line in lines[1:]]


def fits(wanted, given):
    for name, allowed in wanted.items():
        value = given.get(name)
        if value is None:
            return False
        if isinstance(allowed, list):
            if value not in allowed:
                return False
        elif isinstance(allowed, dict) and set(allowed) <= {"gte", "lt"}:
            if value < allowed.get("gte", value) or value >= allowed.get("lt", value + 1):
                return False
        else:
            raise ValueError(f"unknown parameter {name}: {allowed}")
    return True


def steps_of(status):
    return tuple((step["status"], step.get("from"), step.get("until")) for step in status["timeline"])


def new_use(record):
    return [status for status in record["status"] if NEW_USES & set(status["uses"])]


def timeline(record, given):
    """What NIST says about new use of a record with these parameters: one timeline, if the data is complete."""
    return tuple(sorted({steps_of(s) for s in new_use(record) if fits(s.get("parameters", {}), given)}, key=str))


def sizes(record, name):
    """A key size in each range that the data tells apart, and the sizes in common use."""
    found = {1024, 2048, 3072, 4096, 6144, 7680, 8192, 15360}
    for status in record["status"]:
        limits = status.get("parameters", {}).get(name, {})
        for limit in limits.values() if isinstance(limits, dict) else limits:
            found |= {limit - 1, limit}
    return sorted(found)


def words(found):
    """The timelines that `timeline` found, for a message."""
    if len(found) != 1:
        return f"{len(found)} timelines, expected one"
    return ", ".join(
        status + (f" from {start}" if start else "") + (f" until {end}" if end else "") for status, start, end in found[0]
    )


def compare(data):
    records = {record["id"]: record for record in data["records"]}
    curves = next(p["values"] for p in data["parameters"] if p["id"] == "curve")
    rules = read_rules()
    problems, used = [], set()
    noted = re.search(r"data version (\S+)", RULES.read_text())
    version = data["dataset"]["version"]
    if noted is None or noted[1] != version:
        problems.append(f"data version: the rules file says {noted and noted[1]}, NIST has {version}")

    names = list(NAMES)
    for curve in curves:
        for alias in curve.get("aliases", []):
            if alias.startswith(("secp", "sect")):
                names.append(("curve", alias, "ecdh", {"curve": curve["value"]}))
    for field, name, record, given in names:
        if record not in records:
            problems.append(f"{field} {name}: NIST has no record {record}")
            continue
        steps = timeline(records[record], given)
        priority = PRIORITY.get(steps[0]) if len(steps) == 1 else None
        row = next((i for i, rule in enumerate(rules) if rule[0] == field and fnmatch.fnmatchcase(name, rule[1])), None)
        used.add(row)
        if priority is None or (steps[0] == AFTER_2032) != (given.get("curve") in LATE_CURVES):
            problems.append(f"{field} {name}: NIST has new dates: {words(steps)}")
            continue
        if row is None:
            problems.append(f"{field} {name}: no rule; NIST: {words(steps)}")
            continue
        # A rule that cites only the agencies has an earlier date than NIST.
        if rules[row][2] != priority and "NIST" in rules[row][3].split(";"):
            problems.append(f"{field} {name}: the rule says {rules[row][2]}; NIST: {words(steps)}")
    for row, (field, name, priority, source) in enumerate(rules):
        if "NIST" in source and priority != "not-determined" and row not in used and (field, name) not in UNLISTED_SMALL:
            problems.append(f"{field} {name}: cites NIST, but no name here tests it")

    public_key = {i for i, r in records.items() if r["function"] in PUBLIC_KEY or r["quantum_vulnerable"]}
    for new in sorted(public_key - QUANTUM_VULNERABLE - POST_QUANTUM):
        problems.append(f"{new}: a new record of NIST")
    for gone in sorted((QUANTUM_VULNERABLE | POST_QUANTUM) - public_key):
        problems.append(f"{gone}: NIST no longer lists it")
    for name in sorted(POST_QUANTUM & public_key):
        record, listed = records[name], set()
        for status in record["status"]:
            listed |= set(status["uses"])
            if steps_of(status) != (("acceptable", None, None),) or status.get("parameters"):
                problems.append(f"{name}: no longer acceptable without conditions for {', '.join(status['uses'])}")
        for use in sorted(POST_QUANTUM_USES[record["function"]] - listed):
            problems.append(f"{name}: NIST gives no status for {use}")
    for name in sorted(QUANTUM_VULNERABLE & public_key):
        entries = new_use(records[name])
        if not entries:
            problems.append(f"{name}: NIST gives no status for new use")
        for status in entries:
            if steps_of(status) not in PRIORITY:
                problems.append(f"{name} {status.get('parameters', '')}: NIST has new dates: {words([steps_of(status)])}")
    # The text gives one date for all sizes from 2,048 bits, also where a name does not show the size.
    for name in ("rsassa-pkcs1-v1_5", "rsassa-pss", "rsa-kas", "rsa-oaep", "ffdh"):
        if name not in records:
            continue
        size = "p_bits" if name == "ffdh" else "modulus_bits"
        for bits in sizes(records[name], size):
            steps = timeline(records[name], {size: bits, "domain_parameters": "safe-prime"})
            if steps != (NOW if bits < 2048 else FROM_2029,):
                problems.append(f"{name} of {bits} bits: NIST has new dates: {words(steps)}")
    return len(names), problems


def main():
    try:
        if len(sys.argv) > 1:
            text = pathlib.Path(sys.argv[1]).read_bytes()
        else:
            # NIST refuses the default name of Python's client.
            request = urllib.request.Request(URL, headers={"User-Agent": "check-transition-rules/1.0"})
            with urllib.request.urlopen(request, timeout=30) as reply:
                text = reply.read()
        data = json.loads(text)
        count, problems = compare(data)
    except (OSError, ValueError, KeyError, StopIteration, TypeError, AttributeError) as error:
        print(f"error: cannot read NIST's data: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    for problem in problems:
        print(problem)
    if problems:
        print(f"Differences: {len(problems)}. Check {URL.rsplit('/csrc/', 1)[0]}/projects/crypto-transitions/timelines, "
              "then change the rules, RULES_DATE in src/transition.rs, DETAILS.md and the release notes together.")
        return 1
    print(f"The transition rules agree with NIST for {count} names (data version {data['dataset']['version']}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
