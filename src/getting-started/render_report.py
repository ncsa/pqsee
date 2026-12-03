"""Render the local PQSee report as Markdown."""
from local_stats import Adoption, connection_stats, network_order
from sample import SAMPLE_DIR


def rate(tally):
    if not tally.known:
        return "Unavailable (0 records with the field)"
    return f"{100 * tally.pq / tally.known:.2f}% ({tally.pq:,} of {tally.known:,})"


def write_report(archives, stream):
    stats = connection_stats(archives)
    dates = sorted({a.day for a in archives})
    period = f"{dates[0]} through {dates[-1]}" if len(dates) > 1 else dates[0]
    lines = ["# PQSee adoption report", "", f"The archives cover {period}."]
    if all(a.path.resolve().parent.parent == SAMPLE_DIR for a in archives):
        lines.append("This run uses the checkout's example directory (`data/sample`).")
    lines.extend(["", "Adoption uses records with a recorded key exchange. Network counts use each "
                  "record with observed PQC evidence once, even when several fields match."])
    for proto, title in (("ssl", "TLS"), ("ssh", "SSH")):
        counts = stats[proto]
        lines.extend(["", f"## {title}", ""])
        if proto == "ssl":
            lines.extend([f"Hybrid key exchange among selected groups is **{rate(counts.kex)}**.",
                          f"Among established sessions with a recorded group, the share is **{rate(counts.established_kex)}**.",
                          "", "### Most frequent negotiated cipher suites"])
        else:
            lines.extend([f"The hybrid key-exchange rate is **{rate(counts.kex)}**.",
                          f"The share of PQC server host keys is **{rate(counts.host_key)}**.",
                          "", "### Most frequent negotiated encryption algorithms"])
        lines.append("")
        if counts.ciphers:
            header = "| Cipher suite | Selected | Established |" if proto == "ssl" else "| Encryption | Records |"
            lines.extend([header, "|---|---:|---:|" if proto == "ssl" else "|---|---:|"])
            for cipher, n in sorted(counts.ciphers.items(), key=lambda item: (-item[1], item[0]))[:3]:
                row = f"| `{cipher}` | {n:,} |"
                if proto == "ssl":
                    row += f" {counts.established_ciphers[cipher]:,} |"
                lines.append(row)
        else:
            lines.append("No negotiated cipher was recorded.")
        lines.extend(["", "### PQC observations by client network", ""])
        if counts.networks:
            header = "| Client network | Records | PQC records |"
            lines.extend([header + (" Established PQC records |" if proto == "ssl" else ""),
                          "|---|---:|---:|" + ("---:|" if proto == "ssl" else "")])
            for net in sorted(counts.networks, key=network_order):
                group = counts.networks[net]
                row = f"| `{net}` | {group['records']:,} | {group['pqc']:,} |"
                if proto == "ssl":
                    row += f" {group['established_pqc']:,} |"
                lines.append(row)
        else:
            lines.append("No records had a usable client address.")
    lines.extend(["", "## DNS", "",
                  "| Measure | Result |", "|---|---|",
                  "| PQC adoption | Not measured |",
                  "| Cipher suites | Not applicable to DNSSEC, which uses signature algorithms |",
                  "| PQC records by client network | Not measured |"])

    ssh, tls = stats["ssh"], stats["ssl"]
    local_ssh = rate(Adoption(known=ssh.records, pq=ssh.kex.pq))
    lines.extend([
        "", "## Comparison with published baselines", "",
        "| Sector and protocol | Published baseline | This input |",
        "|---|---|---|",
        f"| Research and education · NCSA SSH | 0.029% (6,044 of 20,556,816 OpenSSH connections, "
        f"2023–24 study) | {local_ssh} of all local SSH records used a recognized hybrid exchange |",
        f"| Industry · Cloudflare TLS | About 70% of visitor-to-Cloudflare browser HTTPS requests "
        f"(September 2026) | {rate(tls.established_kex)} of established local TLS sessions with a "
        "recorded group used a hybrid exchange |",
        "", "NCSA observed sntrup761/X25519. The local SSH numerator also includes ML-KEM/X25519. "
        "Cloudflare weights HTTPS requests. PQSee counts TLS sessions, which can carry multiple requests. "
        "Compare like protocols and keep the dates, populations and units with each rate. "
        "[NCSA study, Fig. 2](https://arxiv.org/pdf/2408.00054) · "
        "[Cloudflare measurement](https://blog.cloudflare.com/post-quantum-visibility/) · "
        "[Cloudflare Radar](https://radar.cloudflare.com/post-quantum)"
    ])
    stream.write("\n".join(lines) + "\n")
