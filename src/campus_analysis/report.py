"""Write public counts. Only catalog labels, protocol fields, dates and counts reach CSVs."""
import csv
from collections import Counter, defaultdict

UNAVAILABLE = {"(missing)", "Algorithm negotiation failed"}
DAILY_HEADER = ("archive_date", "hours", "protocol", "measure", "log_records_in_scope",
                "records_with_algorithm", "pqc_records", "pqc_pct_of_records_with_algorithm",
                "pqsee_full_log_matches")
TLS_HEADER = ("dimension", "value", "records", "established_false", "established_true",
              "with_recorded_group", "hybrid_group", "established_with_recorded_group",
              "established_with_hybrid_group")


def write_table(path, header, rows):
    with path.open("w", newline="") as stream:
        table = csv.writer(stream)
        table.writerow(header)
        table.writerows(rows)


def daily_row(day, n, protocol, measure, hist, index, labels, screen=""):
    population = sum(hist.values())
    known = sum(count for key, count in hist.items() if key[index] not in UNAVAILABLE)
    hybrid = sum(count for key, count in hist.items() if labels.get(key[index]))
    percent = f"{100 * hybrid / known:.6f}" if known else ""
    return day, n.hours, protocol, measure, population, known, hybrid, percent, screen


def publish(directory, daily, totals, labels):
    daily_rows, host_rows = [], []
    scopes = list(sorted(daily.items())) + [(("TOTAL", p), n) for p, n in sorted(totals.items())]
    for (day, proto), n in scopes:
        hist = n.algorithms
        if proto == "ssl":
            established = {k: v for k, v in hist.items() if k[3] == "true"}
            daily_rows.append(daily_row(day, n, "TLS", "hybrid_key_exchange", hist, 2, labels["curve"], n.screen))
            daily_rows.append(daily_row(day, n, "TLS", "hybrid_key_exchange_established_only",
                                        established, 2, labels["curve"]))
        elif proto == "ssh":
            daily_rows.append(daily_row(day, n, "SSH", "hybrid_key_exchange", hist, 0, labels["kex_alg"], n.screen))
            host = daily_row(day, n, "SSH", "host_key", hist, 1, labels["host_key_alg"])
            daily_rows.append(host)
            host_rows.append((day, host[6], n.pq_host_with_hybrid, n.pq_host_with_address, len(n.responders)))
        else:
            daily_rows.append(daily_row(day, n, "X.509", "certificate_public_key", hist, 0, labels["certificate.key_alg"]))
            daily_rows.append(daily_row(day, n, "X.509", "certificate_signature", hist, 1, labels["certificate.sig_alg"], n.screen))
    write_table(directory/"daily-adoption.csv", DAILY_HEADER, daily_rows)
    write_table(directory/"ssh-host-key-summary.csv",
                ("archive_date", "pqc_host_key_records", "with_hybrid_kex", "with_responder_address",
                 "distinct_responder_addresses"), host_rows)

    fields = {"ssl": [(2,"curve"), (3,"established")], "ssh": [(0,"kex_alg"), (1,"host_key_alg")],
              "x509": [(0,"certificate.key_alg"), (1,"certificate.sig_alg")]}
    alg_rows = []
    for proto, columns in fields.items():
        if proto not in totals:
            continue
        for index, field in columns:
            counts = Counter()
            for key, n in totals[proto].algorithms.items():
                counts[key[index]] += n
            alg_rows.extend((proto, field, value, n) for value, n in
                            sorted(counts.items(), key=lambda item: (-item[1], item[0])))
    write_table(directory/"algorithm-totals.csv", ("protocol_log","field","value","records"), alg_rows)

    pq_fields = ("kex_alg", "host_key_alg", "curve", "certificate.key_alg", "certificate.sig_alg")
    pq_counts = defaultdict(Counter)
    for _, field, value, count in alg_rows:
        if field in pq_fields and labels[field].get(value):
            pq_counts[value][field] += count
    write_table(directory/"pqc-algorithms.csv", ("algorithm", *pq_fields),
                ((value, *(counts[field] for field in pq_fields))
                 for value, counts in sorted(pq_counts.items())))

    pairs, outcomes = defaultdict(Counter), defaultdict(Counter)
    if "ssl" in totals:
        for (version, cipher, group, status), count in totals["ssl"].algorithms.items():
            pairs[version, cipher, group][status] += count
            keys = [("cipher",cipher), ("curve",group), ("population","all_tls_records")]
            if cipher not in UNAVAILABLE:
                keys.append(("population","recorded_cipher"))
            if group not in UNAVAILABLE:
                keys.append(("population","recorded_group"))
            for key in keys:
                row = outcomes[key]
                row["records"] += count
                row["established_" + status] += count
                if group not in UNAVAILABLE:
                    row["with_recorded_group"] += count
                    if status == "true":
                        row["established_with_recorded_group"] += count
                if labels["curve"].get(group):
                    row["hybrid_group"] += count
                    if status == "true":
                        row["established_with_hybrid_group"] += count
    write_table(directory/"tls-cipher-group-pairs.csv",
                ("zeek_version","cipher_suite","key_exchange_group","records","established_false","established_true"),
                ((*key, c["false"]+c["true"], c["false"], c["true"]) for key,c in sorted(pairs.items())))
    order = sorted(outcomes, key=lambda key: (key[0], -outcomes[key]["records"], key[1]))
    write_table(directory/"tls-handshake-outcomes.csv", TLS_HEADER,
                ((*key, *(outcomes[key][k] for k in TLS_HEADER[2:])) for key in order))
