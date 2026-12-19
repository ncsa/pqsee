mod community;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};

use pqsee::analyze::{self, parse_boundary, Stamp};
use pqsee::capture::{self, Network, ZeekVersion};
use pqsee::identifiers::Catalog;
use pqsee::{catalog, enrich, report};

#[derive(Parser)]
#[command(
    name = "pqsee",
    version,
    about = "Measure post-quantum adoption in TLS, SSH and X.509 traffic, from Zeek logs or packet captures"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Open a prefilled GitHub PR for a report already committed to your fork. No files are uploaded.
    CommunityPr {
        /// GitHub owner and fork branch, for example octocat:community-report
        #[arg(value_name = "OWNER:BRANCH", value_parser = community::compare_url)]
        url: String,
        /// Print the link without launching a browser
        #[arg(long)]
        print_only: bool,
    },
    /// Measure PQC adoption in Zeek logs or packet captures and publish aggregate CSVs.
    #[command(after_help = "INPUT can be a capture file, a directory of rotated captures, `-` for a \
                      capture on standard input (for example `tcpdump -w - | pqsee analyze -`), a \
                      directory of YYYY-MM-DD Zeek archives, or a directory with Zeek's own \
                      ssl.log, ssh.log and x509.log in JSON. With --interface, pqsee captures on \
                      a live interface until --duration, --packets or Ctrl-C, then reports; this \
                      needs root or the right to capture packets. With --live, a capture file passes \
                      through the same live view at the pace of its time stamps (--speed). \
                      Captures need no Zeek installation. \
                      Dates use the archive clock (UTC for captures).")]
    Analyze {
        /// Capture file, directory of captures, `-`, directory of YYYY-MM-DD Zeek archives, or directory of Zeek JSON logs
        #[arg(required_unless_present = "interface")]
        input: Option<PathBuf>,
        /// New CSV directory (default: pqsee-results, numbered if it exists)
        output: Option<PathBuf>,
        /// First archive hour, inclusive (YYYY-MM-DD or YYYY-MM-DDTHH)
        #[arg(long, value_parser = parse_boundary)]
        start: Option<Stamp>,
        /// Last boundary, exclusive (YYYY-MM-DD or YYYY-MM-DDTHH)
        #[arg(long, value_parser = parse_boundary)]
        end: Option<Stamp>,
        /// Concurrent archive workers
        #[arg(long, default_value_t = 1, allow_negative_numbers = true)]
        jobs: i64,
        /// Also export k-anonymized /16 prefix, domain (eTLD+1), ASN, port, SSH version, and TLS readiness CSVs
        #[arg(long)]
        enrich: bool,
        /// Minimum count per /16 prefix, domain, or ASN when --enrich is set
        #[arg(long, default_value_t = 50, allow_negative_numbers = true)]
        min_count: i64,
        /// Optional offline ip2asn-v4.tsv(.gz) table for --enrich ASN lookup
        #[arg(long)]
        asn_tsv: Option<PathBuf>,
        /// Capture on a named interface or use "auto" for the default route (IPv4 first)
        #[arg(short = 'i', long, value_name = "INTERFACE")]
        interface: Option<String>,
        /// With --interface: stop after this many seconds
        #[arg(long, value_name = "SECONDS", requires = "interface", value_parser = parse_duration)]
        duration: Option<f64>,
        /// With --interface: stop after this many packets
        #[arg(long, value_name = "COUNT", requires = "interface")]
        packets: Option<u64>,
        /// With --interface: capture only the traffic of this host, not all frames the interface sees
        #[arg(long, requires = "interface")]
        no_promiscuous: bool,
        /// Show a live view: the PQC at each network layer, between clients and servers. With --interface, while capturing; with capture files, as a replay at the pace of their time stamps
        #[arg(long)]
        live: bool,
        /// Show the four TCP/IP layers with a PQC chart and event log. Press c to toggle the chart, h for hex, ? for help and q to finish. Requires --live and falls back to printed output without a terminal
        #[arg(long, requires = "live")]
        tui: bool,
        /// Show the analysis host OS, kernel, CPU and network counters below the live view and report
        #[arg(long, requires = "live")]
        system_info: bool,
        /// Save a local aggregate CSV with city, region, country and ASN from IPinfo (sees your public IP), and a metadata CSV about the machine and the traffic. Review both before sharing.
        #[arg(long, requires = "interface")]
        community_pqc_adoption: bool,
        /// With --community-pqc-adoption: a short note for the metadata, such as the kind of network
        #[arg(long, value_name = "TEXT", requires = "community_pqc_adoption")]
        community_note: Option<String>,
        /// With --community-pqc-adoption: open this Box upload link (for example a File Request) and the folder with both files, instead of the GitHub prompt
        #[arg(long, value_name = "URL", value_parser = community::box_url, requires = "community_pqc_adoption")]
        share_box: Option<String>,
        /// With --community-pqc-adoption: open an email draft to this address with both files, instead of the GitHub prompt
        #[arg(long, value_name = "ADDRESS", value_parser = community::email_address, requires = "community_pqc_adoption")]
        share_email: Option<String>,
        /// With --live: seconds between two updates of the statistics
        #[arg(long, value_name = "SECONDS", default_value = "1", requires = "live", value_parser = parse_refresh)]
        refresh: f64,
        /// With --live on capture files: capture seconds for each second of the replay (0: no pauses). A pause lasts at most 2 seconds
        #[arg(long, value_name = "FACTOR", default_value = "1", requires = "live", conflicts_with = "interface")]
        speed: f64,
        /// Zeek release whose logs a capture input reproduces (8 or 9);
        /// without this flag the capture parser emits PQSee's own logs
        #[arg(long, default_value = "native", value_parser = ZeekVersion::parse)]
        zeek: ZeekVersion,
        /// Print the PQC adoption summary for Zeek archives too (always printed for captures)
        #[arg(long)]
        summary: bool,
        /// Go beyond Zeek: client offers, STARTTLS, signatures in use, and the
        /// NIST, IETF, China, Japan, Korea and OQS identifier catalog
        #[arg(long)]
        extended: bool,
        /// Identifier catalog CSV for --extended, in place of the built-in one
        #[arg(long, requires = "extended")]
        catalog: Option<PathBuf>,
    },
    /// Parse pcap/pcapng captures into hourly Zeek-style ssl, ssh and x509 archives.
    #[command(after_help = "Reads Ethernet, VLAN, MPLS, PPPoE, SLL and raw-IP captures, and unwraps \
                      GRE, ERSPAN, VXLAN, Geneve, GTP-U, Teredo and IP-in-IP tunnels. Archive hours are UTC.")]
    Capture {
        /// Capture files (.pcap, .pcapng, optionally gzip-compressed, or `-` for standard input), read in order
        #[arg(required_unless_present = "interface", conflicts_with = "interface")]
        inputs: Vec<PathBuf>,
        /// Capture on a named interface or use "auto" for the default route (IPv4 first)
        #[arg(short = 'i', long, value_name = "INTERFACE")]
        interface: Option<String>,
        /// With --interface: stop after this many seconds
        #[arg(long, value_name = "SECONDS", requires = "interface", value_parser = parse_duration)]
        duration: Option<f64>,
        /// With --interface: stop after this many packets
        #[arg(long, value_name = "COUNT", requires = "interface")]
        packets: Option<u64>,
        /// With --interface: capture only the traffic of this host, not all frames the interface sees
        #[arg(long, requires = "interface")]
        no_promiscuous: bool,
        /// Show a live view: the PQC at each network layer, between clients and servers. With --interface, while capturing; with capture files, as a replay at the pace of their time stamps
        #[arg(long)]
        live: bool,
        /// Show the four TCP/IP layers with a PQC chart and event log. Press c to toggle the chart, h for hex, ? for help and q to finish. Requires --live and falls back to printed output without a terminal
        #[arg(long, requires = "live")]
        tui: bool,
        /// Show the analysis host OS, kernel, CPU and network counters below the live view and report
        #[arg(long, requires = "live")]
        system_info: bool,
        /// With --live: seconds between two updates of the statistics
        #[arg(long, value_name = "SECONDS", default_value = "1", requires = "live", value_parser = parse_refresh)]
        refresh: f64,
        /// With --live on capture files: capture seconds for each second of the replay (0: no pauses). A pause lasts at most 2 seconds
        #[arg(long, value_name = "FACTOR", default_value = "1", requires = "live", conflicts_with = "interface")]
        speed: f64,
        /// New directory for the YYYY-MM-DD archives
        #[arg(short, long)]
        output: PathBuf,
        /// Zeek release whose logs to reproduce (8 or 9); without this
        /// flag the parser emits PQSee's own logs. Use --zeek 9 for 1:1
        /// compatibility with Zeek 9's ssl, ssh and x509 logs
        #[arg(long, default_value = "native", value_parser = ZeekVersion::parse)]
        zeek: ZeekVersion,
        /// Local network for ssh.log's direction, in addition to private address space (repeatable)
        #[arg(long = "local-net", value_parser = Network::parse)]
        local_nets: Vec<Network>,
        /// Go beyond Zeek: add pqsee.* fields and parse STARTTLS and partial connections
        #[arg(long)]
        extended: bool,
        /// Add the fields of Zeek's policy/protocols/ssl/ssl-log-ext.zeek to ssl.log
        #[arg(long, hide = true)]
        ssl_log_ext: bool,
    },
    /// Write k-anonymized prefix, domain, ASN, port, SSH version and TLS readiness CSVs.
    Enrich {
        /// Directory containing rotated Zeek .log.gz archives
        input: PathBuf,
        /// New or empty directory for the enriched aggregate CSVs
        output: PathBuf,
        /// k-anonymity minimum count per /16, domain, or ASN
        #[arg(long, default_value_t = 50, allow_negative_numbers = true)]
        min_count: i64,
        /// Optional offline ip2asn-v4.tsv(.gz) file for full ASN mapping
        #[arg(long)]
        asn_tsv: Option<PathBuf>,
        /// Keep top N ASNs in asn-adoption.csv
        #[arg(long, default_value_t = 50, allow_negative_numbers = true)]
        top_asns: i64,
        /// Keep top N registered domains in domains.csv
        #[arg(long, default_value_t = 50, allow_negative_numbers = true)]
        top_domains: i64,
        /// Concurrent archive workers
        #[arg(long, default_value_t = 1, allow_negative_numbers = true)]
        jobs: i64,
        /// Keep only Education/R&E ASNs and .edu domains
        #[arg(long)]
        edu_only: bool,
        /// Restrict ASN lookup to U.S. (country code US) networks
        #[arg(long)]
        us_only: bool,
    },
    /// Print the algorithm label catalog as JSON.
    #[command(hide = true)]
    Catalog,
}

/// `--duration`: a positive number of seconds.
fn parse_duration(text: &str) -> Result<f64, String> {
    match text.parse::<f64>() {
        Ok(seconds) if seconds.is_finite() && seconds > 0.0 => Ok(seconds),
        _ => Err("expected a positive number of seconds".to_string()),
    }
}

/// `--refresh`: seconds between updates, kept between 0.1 and 3600.
fn parse_refresh(text: &str) -> Result<f64, String> {
    match text.parse::<f64>() {
        Ok(seconds) if seconds.is_finite() && seconds >= 0.0 => Ok(seconds.clamp(0.1, 3600.0)),
        _ => Err("expected 0 or a positive number of seconds".to_string()),
    }
}

fn usage_error(message: &str) -> ! {
    Cli::command().error(clap::error::ErrorKind::ValueValidation, message).exit()
}

/// The captures `input` names: a capture file, `-`, or a directory holding
/// captures and no YYYY-MM-DD Zeek archive days. `None` means Zeek archives.
fn capture_inputs(input: &Path) -> std::io::Result<Option<Vec<PathBuf>>> {
    if input.as_os_str() == "-" || input.is_file() {
        return Ok(Some(vec![input.to_path_buf()]));
    }
    if !input.is_dir() {
        return Ok(None);
    }
    let archive_day = |name: &str| {
        name.len() == 10 && name.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() })
    };
    for entry in std::fs::read_dir(input)? {
        let entry = entry?;
        if entry.path().is_dir() && archive_day(&entry.file_name().to_string_lossy()) {
            return Ok(None);
        }
    }
    let captures = capture::find_captures(input)?;
    Ok((!captures.is_empty()).then_some(captures))
}

fn plural(n: usize, noun: &str) -> String {
    if n == 1 { format!("1 {noun}") } else { format!("{n} {noun}s") }
}

fn warn_damaged(summary: &capture::Summary) {
    for damage in &summary.damaged {
        eprintln!("Warning: stopped reading at a damaged or cut-off packet ({damage}); kept the packets before it.");
    }
}

fn main() -> ExitCode {
    let mut command = Cli::parse().command;
    match &mut command {
        Command::Analyze { interface: Some(name), .. } | Command::Capture { interface: Some(name), .. } if name == "auto" => {
            let Some(selected) = capture::live::default_interface() else {
                eprintln!("Could not find a default network interface. Specify one with -i NAME.");
                return ExitCode::FAILURE;
            };
            *name = selected;
        }
        _ => {}
    }
    let info = match &command {
        Command::Analyze { system_info: true, interface, .. } | Command::Capture { system_info: true, interface, .. } => {
            Some(capture::SystemInfo::collect(interface.as_deref()))
        }
        _ => None,
    };
    let mut community_csv = None;
    let mut footer = None;
    match command {
        Command::CommunityPr { url, print_only } => {
            println!("{url}");
            if !print_only {
                community::open(&url);
            }
        }
        Command::Analyze {
            input,
            output,
            start,
            end,
            jobs,
            enrich,
            min_count,
            asn_tsv,
            interface,
            duration,
            packets,
            no_promiscuous,
            live: live_stats,
            tui,
            system_info: _,
            community_pqc_adoption,
            community_note,
            share_box,
            share_email,
            refresh,
            speed,
            zeek,
            summary,
            extended,
            catalog,
        } => {
            // The live view names algorithms with the same catalog as the report, so the
            // catalog lives until the process ends.
            let identifier_catalog: Option<&'static Catalog> = match (&catalog, extended) {
                (Some(path), _) => match Catalog::load(path) {
                    Ok(catalog) => Some(Box::leak(Box::new(catalog))),
                    Err(error) => {
                        eprintln!("Could not load the identifier catalog: {error}");
                        return ExitCode::FAILURE;
                    }
                },
                (None, true) => Some(Catalog::builtin()),
                (None, false) => None,
            };
            let view_catalog = identifier_catalog.unwrap_or_else(Catalog::builtin);
            // With --interface there is no input, so a single path is the output directory.
            let stats = live_stats.then_some(refresh);
            let mut live = interface.map(|interface| capture::live::Config {
                interface,
                seconds: duration,
                packets,
                promiscuous: !no_promiscuous,
                stats,
                output: String::new(),
                tui,
                catalog: view_catalog,
            });
            let (input, output) = match (&live, input, output) {
                (Some(_), Some(_), Some(_)) => usage_error("With --interface, give only the output directory."),
                (Some(_), only, None) => (PathBuf::new(), only),
                (Some(_), None, output) => (PathBuf::new(), output),
                (None, Some(input), output) => (input, output),
                (None, None, _) => usage_error("Supply an input, or --interface for a live capture."),
            };
            if let Some(config) = live.as_mut() {
                config.output = output.as_ref().map_or_else(|| analyze::default_output().display().to_string(), |path| path.display().to_string());
            }
            if jobs < 1 {
                usage_error("--jobs takes a positive number of workers.");
            }
            if asn_tsv.as_ref().is_some_and(|path| !path.is_file()) {
                usage_error("--asn-tsv names no file.");
            }
            if matches!((start, end), (Some(s), Some(e)) if s >= e) {
                usage_error("--start must be earlier than --end.");
            }
            if output.as_ref().is_some_and(|o| o.exists()) {
                usage_error("Output already exists. Choose a new directory.");
            }
            if !(speed.is_finite() && speed >= 0.0) {
                usage_error("--speed takes 0 or a positive number.");
            }
            let captures = match &live {
                Some(_) => None,
                None => match capture_inputs(&input) {
                    Ok(captures) => captures,
                    Err(error) => {
                        eprintln!("Could not read {}: {error}", input.display());
                        return ExitCode::FAILURE;
                    }
                },
            };
            if live_stats && live.is_none() && captures.is_none() {
                usage_error("--live needs a capture file, a directory of captures, or --interface.");
            }
            // Captures are parsed into temporary hourly archives first.
            let mut capture_seconds = 0;
            let mut traffic = None;
            let _scratch;
            let archive_dir = if let Some(config) = &live {
                let Ok(scratch) = tempfile::Builder::new().prefix("pqsee-capture").tempdir() else {
                    eprintln!("Could not create a temporary directory for the capture.");
                    return ExitCode::FAILURE;
                };
                let features = if extended { capture::Features::extended() } else { capture::Features::default() };
                let options = capture::Options { zeek, local_networks: Vec::new(), features };
                let started = std::time::Instant::now();
                match capture::run_live_with_info(config, scratch.path(), &options, info.as_ref()) {
                    Ok(parsed) => {
                        capture_seconds = started.elapsed().as_secs_f64().round() as u64;
                        traffic = Some(parsed.clone());
                        footer = info.as_ref().map(|host| host.report(&parsed));
                        if parsed.ssl + parsed.ssh + parsed.x509 + parsed.dnssec == 0 {
                            eprintln!("Found no SSH, TLS, X.509 or DNSSEC records on {} ({parsed}).", config.interface);
                            if let Some(text) = footer { eprintln!("{text}"); }
                            print_live_summary();
                            return ExitCode::FAILURE;
                        }
                        eprintln!("Parsed the live capture: {parsed}");
                    }
                    Err(error) => {
                        eprintln!("Live capture failed: {error}");
                        return ExitCode::FAILURE;
                    }
                }
                _scratch = scratch;
                _scratch.path().to_path_buf()
            } else if let Some(captures) = &captures {
                let Ok(scratch) = tempfile::Builder::new().prefix("pqsee-capture").tempdir() else {
                    eprintln!("Could not create a temporary directory for the capture.");
                    return ExitCode::FAILURE;
                };
                let features = if extended { capture::Features::extended() } else { capture::Features::default() };
                let options = capture::Options { zeek, local_networks: Vec::new(), features };
                let replay = live_stats.then(|| capture::Replay {
                    refresh,
                    speed,
                    tui,
                    output: output.as_ref().map_or_else(|| analyze::default_output().display().to_string(), |path| path.display().to_string()),
                    catalog: view_catalog,
                });
                let result = match &replay {
                    Some(replay) => capture::run_replay_with_info(captures, scratch.path(), &options, replay, info.as_ref()),
                    None => capture::run(captures, scratch.path(), &options),
                };
                match result {
                    Ok(parsed) => {
                        footer = info.as_ref().map(|host| host.report(&parsed));
                        warn_damaged(&parsed);
                        if parsed.ssl + parsed.ssh + parsed.x509 + parsed.dnssec == 0 {
                            eprintln!(
                                "Found no SSH, TLS, X.509 or DNSSEC records in {} ({parsed}).",
                                plural(captures.len(), "capture")
                            );
                            if let Some(text) = footer { eprintln!("{text}"); }
                            print_live_summary();
                            return ExitCode::FAILURE;
                        }
                        eprintln!("Parsed {}: {parsed}", plural(captures.len(), "capture"));
                    }
                    Err(error) => {
                        eprintln!("Could not read the capture: {error}");
                        return ExitCode::FAILURE;
                    }
                }
                _scratch = scratch;
                _scratch.path().to_path_buf()
            } else if input.is_dir() && capture::has_plain_logs(&input) {
                // Unrotated Zeek logs are regrouped into temporary hourly archives first.
                let Ok(scratch) = tempfile::Builder::new().prefix("pqsee-logs").tempdir() else {
                    eprintln!("Could not create a temporary directory for the logs.");
                    return ExitCode::FAILURE;
                };
                match capture::archive_plain_logs(&input, scratch.path()) {
                    Ok(0) => {
                        eprintln!("The Zeek logs hold no SSH, TLS or X.509 records.");
                        return ExitCode::FAILURE;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        eprintln!("Could not read the Zeek logs: {error}");
                        return ExitCode::FAILURE;
                    }
                }
                _scratch = scratch;
                _scratch.path().to_path_buf()
            } else if input.is_dir() {
                input
            } else {
                usage_error(
                    "Supply a .pcap/.pcapng capture, a directory of captures, `-`, a Zeek archive directory, or a directory of Zeek JSON logs.",
                );
            };
            let options = analyze::Options {
                input: archive_dir,
                output,
                start,
                end,
                jobs: jobs as usize,
                enrich,
                min_count,
                asn_tsv,
                extended: identifier_catalog,
            };
            let published = match analyze::run(&options) {
                Ok(published) => published,
                Err(failure) => {
                    eprintln!("{failure}");
                    return ExitCode::FAILURE;
                }
            };
            if community_pqc_adoption {
                let host = capture::SystemInfo::collect(None);
                let details = report::CommunityCapture {
                    os_version: capture::os_version(),
                    kernel: host.kernel().to_string(),
                    cpu: host.cpu().to_string(),
                    link_speed_mbps: live.as_ref().and_then(|config| capture::link_speed_mbps(&config.interface)),
                    seconds: capture_seconds,
                    traffic: traffic.take(),
                    note: community_note.unwrap_or_default(),
                };
                match report::write_community_pqc_adoption(&published.directory, &details) {
                    Ok(Some(exported)) => {
                        println!(
                            "Local community report saved to {} with metadata in {}. Review both before sharing. Nothing uploaded.",
                            exported.report.display(),
                            exported.metadata.display()
                        );
                        community_csv = Some((exported, share_box, share_email));
                    }
                    Ok(None) => eprintln!("No TLS, SSH or X.509 totals to include in the community report."),
                    Err(error) => {
                        eprintln!("Could not save the community report: {error}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            if summary || captures.is_some() || live.is_some() {
                match report::adoption_summary(&published.directory) {
                    Ok(text) => print!("{text}"),
                    Err(error) => eprintln!("Could not summarize {}: {error}", published.directory.display()),
                }
            }
            if let Some(text) = &published.extended_summary {
                print!("\n{text}");
            }
        }
        Command::Enrich { input, output, min_count, asn_tsv, top_asns, top_domains, jobs, edu_only, us_only } => {
            if jobs < 1 {
                usage_error("--jobs takes a positive number of workers.");
            }
            if !input.is_dir() {
                usage_error("The input must be a directory of Zeek archives.");
            }
            if asn_tsv.as_ref().is_some_and(|path| !path.is_file()) {
                usage_error("--asn-tsv names no file.");
            }
            // Like `capture`: never mix new tables with the files of another run.
            if output.exists() && output.read_dir().map_or(true, |mut d| d.next().is_some()) {
                usage_error("Output already exists. Choose a new directory.");
            }
            let options = enrich::Options {
                min_count,
                asn_tsv,
                top_asns,
                top_domains,
                jobs: jobs as usize,
                edu_only,
                us_only,
            };
            match enrich::enrich_archives(&input, &output, &options) {
                Ok(stats) => println!("Enriched PQSee CSVs written: {stats}"),
                Err(error) => {
                    eprintln!("Enrichment failed: {error}");
                    return ExitCode::FAILURE;
                }
            }
        }
        Command::Capture { inputs, interface, duration, packets, no_promiscuous, live, tui, system_info: _, refresh, speed, output, zeek, local_nets, extended, ssl_log_ext } => {
            if !(speed.is_finite() && speed >= 0.0) {
                usage_error("--speed takes 0 or a positive number.");
            }
            if output.exists() && output.read_dir().map_or(true, |mut d| d.next().is_some()) {
                usage_error("Output already exists. Choose a new directory.");
            }
            let features = capture::Features { ssl_log_ext: ssl_log_ext || extended, extended };
            let options = capture::Options { zeek, local_networks: local_nets, features };
            let result = match interface {
                Some(interface) => {
                    let config = capture::live::Config {
                        interface,
                        seconds: duration,
                        packets,
                        promiscuous: !no_promiscuous,
                        stats: live.then_some(refresh),
                        tui,
                        output: output.display().to_string(),
                        catalog: Catalog::builtin(),
                    };
                    capture::run_live_with_info(&config, &output, &options, info.as_ref())
                }
                None if live => {
                    let replay = capture::Replay { refresh, speed, tui, output: output.display().to_string(), catalog: Catalog::builtin() };
                    capture::run_replay_with_info(&inputs, &output, &options, &replay, info.as_ref())
                }
                None => capture::run(&inputs, &output, &options),
            };
            match result {
                Ok(summary) => {
                    footer = info.as_ref().map(|host| host.report(&summary));
                    warn_damaged(&summary);
                    if live {
                        println!("Capture logs: {summary}");
                    } else if zeek == ZeekVersion::Native {
                        println!("PQSee native logs: {summary}");
                    } else {
                        println!("Zeek {zeek} logs: {summary}");
                    }
                }
                Err(error) => {
                    eprintln!("Capture parsing failed: {error}");
                    return ExitCode::FAILURE;
                }
            }
        }
        Command::Catalog => println!("{}", serde_json::to_string_pretty(&catalog::to_json()).expect("JSON")),
    }
    if let Some(text) = footer {
        println!("\n{text}");
    }
    print_live_summary();
    if let Some((exported, share_box, share_email)) = community_csv {
        let files = [exported.report.as_path(), exported.metadata.as_path()];
        if share_box.is_none() && share_email.is_none() {
            community::offer_issue(&exported.csv, &exported.metadata_csv);
        } else {
            println!("\nReview the community report before sharing:\n{}\nand its metadata:\n{}", exported.csv, exported.metadata_csv);
        }
        if let Some(url) = share_box {
            community::share_box(&url, &files);
        }
        if let Some(address) = share_email {
            community::share_email(&address, &exported.csv, &exported.metadata_csv, &files);
        }
    }
    ExitCode::SUCCESS
}

/// The table of the live session, if one ran, after everything else it reports.
fn print_live_summary() {
    if let Some(table) = capture::livestats::summary() {
        println!("{table}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharing_options_need_the_community_report_and_valid_targets() {
        let base = ["pqsee", "analyze", "-i", "auto", "--community-pqc-adoption"];
        for extra in [&["--share-box", "https://app.box.com/f/0123abcd"][..], &["--share-email", "pqc@example.org"],
                      &["--community-note", "campus Wi-Fi"]] {
            assert!(Cli::try_parse_from(base.iter().chain(extra)).is_ok(), "{extra:?}");
            assert!(Cli::try_parse_from(["pqsee", "analyze", "-i", "auto"].iter().chain(extra)).is_err(), "{extra:?}");
        }
        assert!(Cli::try_parse_from(base.iter().chain(&["--share-box", "https://evil.org/f/1"])).is_err());
        assert!(Cli::try_parse_from(base.iter().chain(&["--share-email", "a@b?cc=c@d.org"])).is_err());
    }

    #[test]
    fn community_pqc_adoption_requires_a_live_interface_and_defaults_off() {
        assert!(Cli::try_parse_from(["pqsee", "analyze", "sample", "--community-pqc-adoption"]).is_err());
        for enabled in [false, true] {
            let mut args = vec!["pqsee", "analyze", "-i", "auto"];
            if enabled { args.push("--community-pqc-adoption"); }
            assert!(matches!(Cli::try_parse_from(args).unwrap().command, Command::Analyze { community_pqc_adoption, .. } if community_pqc_adoption == enabled));
        }
    }

    #[test]
    fn tui_requires_live_and_defaults_off() {
        for args in [vec!["pqsee", "analyze", "sample"], vec!["pqsee", "capture", "test.pcap", "-o", "out"]] {
            let parse = |extra: &[&str]| Cli::try_parse_from(args.iter().chain(extra));
            assert!(parse(&["--tui"]).is_err());
            for (extra, expected) in [(vec!["--live"], false), (vec!["--live", "--tui"], true)] {
                match parse(&extra).unwrap().command {
                    Command::Analyze { tui, .. } | Command::Capture { tui, .. } => assert_eq!(tui, expected),
                    _ => unreachable!(),
                }
            }
        }
    }

    #[test]
    fn system_info_requires_live_and_defaults_off() {
        for args in [vec!["pqsee", "analyze", "-i", "auto"], vec!["pqsee", "capture", "test.pcap", "-o", "out"]] {
            let parse = |extra: &[&str]| Cli::try_parse_from(args.iter().chain(extra));
            assert!(parse(&["--system-info"]).is_err());
            for (extra, expected) in [(vec!["--live"], false), (vec!["--live", "--system-info"], true)] {
                match parse(&extra).unwrap().command {
                    Command::Analyze { system_info, .. } | Command::Capture { system_info, .. } => assert_eq!(system_info, expected),
                    _ => unreachable!(),
                }
            }
        }
    }
}
