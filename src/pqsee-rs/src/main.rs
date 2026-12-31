#[macro_use]
mod output;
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
    about = "Measure post-quantum adoption in TLS, SSH and X.509 traffic, from Zeek logs or packet captures",
    args_conflicts_with_subcommands = true,
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Same as `pqsee live`: watch PQC on your network until you press q or Ctrl-C
    #[arg(short = 'l', long = "live", conflicts_with = "contribute")]
    live: bool,
    /// Same as `pqsee contribute`: measure for 300 seconds and send a community report
    #[arg(short = 'c', long = "contribute")]
    contribute: bool,
}

impl Cli {
    /// The command to run, with `-l`, `-c`, `live` and `contribute` expanded into `analyze`.
    fn into_command(self) -> Command {
        let command = match self.command {
            Some(command) => command,
            None if self.contribute => Command::Contribute(ContributeArgs::default()),
            None => Command::Live { contribute: None, view: LiveView::default(), duration: None },
        };
        command.expand_live()
    }
}

#[derive(Subcommand)]
enum Command {
    /// Watch PQC on your network until you press q or Ctrl-C (short: `pqsee -l`).
    #[command(
        args_conflicts_with_subcommands = true,
        after_help = "Needs root or the right to capture packets, for example `sudo pqsee live`. \
                      Short for `pqsee analyze -i auto --live --tui --extended --system-info`. \
                      The results go to a new pqsee-results directory. \
                      `pqsee live contribute` is the same as `pqsee contribute`. \
                      The results stay on this computer and nothing is uploaded; only `pqsee contribute` sends a report."
    )]
    Live {
        #[command(subcommand)]
        contribute: Option<LiveCommand>,
        #[command(flatten)]
        view: LiveView,
        /// Stop after this many seconds (default: when you press q or Ctrl-C)
        #[arg(long, value_name = "SECONDS", value_parser = parse_duration)]
        duration: Option<f64>,
    },
    /// Measure for 300 seconds or until q or Ctrl-C, then send a community report to the PQSee intake service (short: `pqsee -c`).
    #[command(after_help = "Needs root or the right to capture packets, for example `sudo pqsee contribute`. \
                      Stopping early with q or Ctrl-C still sends the report of the traffic so far. \
                      The report holds algorithm counts, your approximate location and network from IPinfo \
                      (which sees your public IP), and the machine's OS, kernel and CPU. It never holds addresses, \
                      names or packets. Both files stay in the results directory. If the upload fails, PQSee opens \
                      the intake page with the report filled in and exits with status 3. \
                      This is the only command that sends anything; `pqsee live` and `pqsee analyze` keep their results local.")]
    Contribute(ContributeArgs),
    /// Measure PQC adoption in Zeek logs or packet captures and publish aggregate CSVs.
    #[command(after_help = "INPUT can be a capture file, a directory of rotated captures, `-` for a \
                      capture on standard input (for example `tcpdump -w - | pqsee analyze -`), a \
                      directory of YYYY-MM-DD Zeek archives, or a directory with Zeek's own \
                      ssl.log, ssh.log and x509.log in JSON. With --interface, pqsee captures on \
                      a live interface until --duration, --packets or Ctrl-C, then reports; this \
                      needs root or the right to capture packets. With --live, a capture file passes \
                      through the same live view at the pace of its time stamps (--speed). \
                      Captures need no Zeek installation. \
                      An hourly Zeek archive needs the name \
                      YYYY-MM-DD/ssl.HH:00:00-HH:00:00.log.gz in small letters, likewise ssh and \
                      x509; other files in day folders are skipped. \
                      Input files must be the files themselves, in a folder or mounted directory of \
                      their own, with small letters in their names: links and capital letters are not \
                      supported. \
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
        #[arg(long, default_value_t = 50, allow_negative_numbers = true, value_parser = parse_min_count)]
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
        /// Parse only packets to or from these networks, such as 141.142.0.0/16,192.17.0.0/16 (comma separated or repeated); the others are counted and skipped before TCP reassembly
        #[arg(long, value_name = "CIDR", value_delimiter = ',', value_parser = Network::parse)]
        cidr: Vec<Network>,
        /// Use little memory, for a router such as OpenWrt: no packet ring, 5,000 connections and 8 MiB of held data
        #[arg(long)]
        lite: bool,
        /// Connections tracked at once, TCP and QUIC each; past this, the least recently active one ends early
        #[arg(long, value_name = "COUNT", default_value_t = capture::MAX_CONNECTIONS, default_value_if("lite", "true", LITE_CONNECTIONS), value_parser = parse_connections)]
        max_connections: usize,
        /// Show a live view: the PQC at each network layer, between clients and servers. With --interface, while capturing; with capture files, as a replay at the pace of their time stamps
        #[arg(long)]
        live: bool,
        /// Show the four TCP/IP layers with a PQC chart and event log. Press c to toggle the chart, h for hex, ? for help and q to finish. Requires --live and falls back to printed output without a terminal
        #[arg(long, requires = "live")]
        tui: bool,
        /// Show the analysis host OS, kernel, CPU and network counters below the live view and report
        #[arg(long, requires = "live")]
        system_info: bool,
        /// Set by `pqsee contribute`, not an option: save a community report and
        /// its metadata, and send both to the PQSee intake service.
        #[arg(skip)]
        contribute: bool,
        /// With `contribute`: the note for the metadata.
        #[arg(skip)]
        note: Option<String>,
        /// With --live: seconds between two updates of the statistics
        #[arg(long, value_name = "SECONDS", default_value = "1", requires = "live", value_parser = parse_refresh)]
        refresh: f64,
        /// With --live on capture files: capture seconds for each second of the replay (0: no pauses). A pause lasts at most 2 seconds
        #[arg(long, value_name = "FACTOR", default_value = "1", requires = "live", conflicts_with = "interface")]
        speed: f64,
        /// Read a capture as Zeek 9 does, with `--zeek 9`; without this flag the capture parser emits PQSee's own logs
        #[arg(long, default_value = "native", value_parser = ZeekVersion::parse)]
        zeek: ZeekVersion,
        /// Print the PQC adoption summary for Zeek archives too (always printed for captures)
        #[arg(long)]
        summary: bool,
        /// Go beyond Zeek: client offers, STARTTLS, DNSSEC, IKEv2, WireGuard, signatures in use, and the
        /// NIST, IETF, China, Japan, Korea and OQS identifier catalog
        #[arg(long)]
        extended: bool,
        /// Identifier catalog CSV for --extended, in place of the built-in one
        #[arg(long, requires = "extended")]
        catalog: Option<PathBuf>,
    },
    /// Parse pcap/pcapng captures into hourly Zeek-style ssl, ssh and x509 archives.
    #[command(after_help = "Reads Ethernet, VLAN, MPLS, PPPoE, SLL and raw-IP captures, and unwraps \
                      GRE, ERSPAN, VXLAN, Geneve, GTP-U, Teredo, TZSP and IP-in-IP tunnels. Archive hours are UTC. \
                      Links and capital letters in the names of input files are not supported.")]
    Capture {
        /// Capture files (.pcap, .pcapng, optionally gzip-compressed, or `-` for standard input), read together in the order of their packet times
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
        /// Parse only packets to or from these networks, such as 141.142.0.0/16,192.17.0.0/16 (comma separated or repeated); the others are counted and skipped before TCP reassembly
        #[arg(long, value_name = "CIDR", value_delimiter = ',', value_parser = Network::parse)]
        cidr: Vec<Network>,
        /// Use little memory, for a router such as OpenWrt: no packet ring, 5,000 connections and 8 MiB of held data
        #[arg(long)]
        lite: bool,
        /// Connections tracked at once, TCP and QUIC each; past this, the least recently active one ends early
        #[arg(long, value_name = "COUNT", default_value_t = capture::MAX_CONNECTIONS, default_value_if("lite", "true", LITE_CONNECTIONS), value_parser = parse_connections)]
        max_connections: usize,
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
        /// Reproduce the ssl, ssh and x509 logs of Zeek 9, with `--zeek 9`;
        /// without this flag the parser emits PQSee's own logs
        #[arg(long, default_value = "native", value_parser = ZeekVersion::parse)]
        zeek: ZeekVersion,
        /// Local network for ssh.log's direction, in addition to private address space (repeatable)
        #[arg(long = "local-net", value_parser = Network::parse)]
        local_nets: Vec<Network>,
        /// Go beyond Zeek: add pqsee.* fields, dnssec.log, ike.log and wireguard.log, and parse STARTTLS and partial connections
        #[arg(long)]
        extended: bool,
        /// Add the fields of Zeek's policy/protocols/ssl/ssl-log-ext.zeek to ssl.log
        #[arg(long, hide = true)]
        ssl_log_ext: bool,
    },
    /// Write k-anonymized prefix, domain, ASN, port, SSH version and TLS readiness CSVs.
    Enrich {
        /// Directory containing rotated Zeek archives, named ssl.*.log.gz, ssh.*.log.gz and x509.*.log.gz in small letters; links are not supported
        input: PathBuf,
        /// New or empty directory for the enriched aggregate CSVs
        output: PathBuf,
        /// k-anonymity minimum count per /16, domain, or ASN
        #[arg(long, default_value_t = 50, allow_negative_numbers = true, value_parser = parse_min_count)]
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
        /// Restrict ASN lookup to U.S. (country code US) networks; needs --asn-tsv
        #[arg(long)]
        us_only: bool,
    },
    /// Print the algorithm label catalog as JSON.
    #[command(hide = true)]
    Catalog,
}

#[derive(Subcommand)]
enum LiveCommand {
    /// Same as `pqsee contribute`
    Contribute(ContributeArgs),
}

/// Seconds that a contribution measures by default. Long enough for an idle
/// machine, which renews its background connections every few minutes, to
/// show a few dozen handshakes.
const CONTRIBUTE_SECONDS: f64 = 300.0;

/// `capture::LITE_CONNECTIONS` as the default that clap reads.
const LITE_CONNECTIONS: &str = "5000";

#[derive(clap::Args)]
struct ContributeArgs {
    #[command(flatten)]
    view: LiveView,
    /// Measure for this many seconds. 300 seconds also catches the background traffic of an idle machine, which renews its connections every few minutes
    #[arg(long, value_name = "SECONDS", default_value_t = CONTRIBUTE_SECONDS, value_parser = parse_duration)]
    duration: f64,
    /// A short note for the metadata, such as the kind of network
    #[arg(long, value_name = "TEXT")]
    note: Option<String>,
}

impl Default for ContributeArgs {
    fn default() -> Self {
        ContributeArgs { view: LiveView::default(), duration: CONTRIBUTE_SECONDS, note: None }
    }
}

#[derive(clap::Args)]
struct LiveView {
    /// Interface to capture on; auto picks the interface of the default route
    #[arg(short = 'i', long, value_name = "INTERFACE", default_value = "auto")]
    interface: String,
    /// Print updates instead of the full-screen view
    #[arg(long)]
    plain: bool,
    /// Parse only packets to or from these networks, such as 141.142.0.0/16,192.17.0.0/16 (comma separated or repeated); the others are counted and skipped before TCP reassembly
    #[arg(long, value_name = "CIDR", value_delimiter = ',', value_parser = Network::parse)]
    cidr: Vec<Network>,
    /// Use little memory, for a router such as OpenWrt: no packet ring, 5,000 connections and 8 MiB of held data
    #[arg(long)]
    lite: bool,
    /// Connections tracked at once, TCP and QUIC each; past this, the least recently active one ends early
    #[arg(long, value_name = "COUNT", default_value_t = capture::MAX_CONNECTIONS, default_value_if("lite", "true", LITE_CONNECTIONS), value_parser = parse_connections)]
    max_connections: usize,
    /// New CSV directory (default: pqsee-results, numbered if it exists)
    #[arg(short, long, value_name = "DIR")]
    output: Option<PathBuf>,
}

impl Default for LiveView {
    fn default() -> Self {
        LiveView { interface: "auto".to_string(), plain: false, cidr: Vec::new(), lite: false, max_connections: capture::MAX_CONNECTIONS, output: None }
    }
}

impl Command {
    /// `pqsee live` and `pqsee contribute` as the `pqsee analyze` command they stand for.
    fn expand_live(self) -> Command {
        let (view, duration, contribute, note) = match self {
            Command::Live { contribute: None, view, duration } => (view, duration, false, None),
            Command::Live { contribute: Some(LiveCommand::Contribute(args)), .. } | Command::Contribute(args) => {
                (args.view, Some(args.duration), true, args.note)
            }
            other => return other,
        };
        Command::Analyze {
            input: None,
            output: view.output,
            start: None,
            end: None,
            jobs: 1,
            enrich: false,
            min_count: 50,
            asn_tsv: None,
            interface: Some(view.interface),
            duration,
            packets: None,
            no_promiscuous: false,
            cidr: view.cidr,
            lite: view.lite,
            max_connections: view.max_connections,
            live: true,
            tui: !view.plain,
            system_info: true,
            contribute,
            note,
            refresh: 1.0,
            speed: 1.0,
            zeek: ZeekVersion::Native,
            summary: false,
            extended: true,
            catalog: None,
        }
    }
}

/// `--duration`: a positive number of seconds.
fn parse_duration(text: &str) -> Result<f64, String> {
    match text.parse::<f64>() {
        Ok(seconds) if seconds.is_finite() && seconds > 0.0 => Ok(seconds),
        _ => Err("expected a positive number of seconds".to_string()),
    }
}

/// `--max-connections`: a positive count.
fn parse_connections(text: &str) -> Result<usize, String> {
    match text.parse() {
        Ok(count) if count > 0 => Ok(count),
        _ => Err("expected a positive number of connections".to_string()),
    }
}

/// `--min-count`: 1 keeps every row; a lower number would only look like a limit.
fn parse_min_count(text: &str) -> Result<i64, String> {
    match text.parse() {
        Ok(count) if count > 0 => Ok(count),
        _ => Err("expected a positive number of records (1 keeps every row)".to_string()),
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
/// captures and no hourly Zeek archives. `None` means Zeek logs. The kinds of
/// input in one directory can hold the same traffic, so only one kind is read.
fn capture_inputs(input: &Path, extended: bool) -> std::io::Result<Option<Vec<PathBuf>>> {
    if input.as_os_str() == "-" || input.is_file() {
        return Ok(Some(vec![input.to_path_buf()]));
    }
    if !input.is_dir() {
        return Ok(None);
    }
    let archived = analyze::has_archives(input, extended);
    if !archived && analyze::has_archives(input, true) {
        eprintln!("Warning: {} holds hourly {} logs, which PQSee analyzes only with --extended.", input.display(), analyze::extended_archives(input));
    }
    let plain_logs = capture::has_plain_logs(input, extended);
    if !plain_logs && capture::has_plain_logs(input, true) {
        eprintln!("Warning: {} holds {} logs, which PQSee analyzes only with --extended.", input.display(), capture::extended_plain_logs(input));
    }
    let captures = match capture::find_captures(input) {
        // The archives are read in any case.
        Err(error) if archived => {
            eprintln!("Warning: could not look for packet captures next to the hourly Zeek archives, which are read ({error}).");
            Vec::new()
        }
        captures => captures?,
    };
    let kinds = [
        (archived, "hourly Zeek archives in day folders"),
        (!captures.is_empty(), "packet captures"),
        (plain_logs, "Zeek logs before rotation, such as ssl.log"),
    ];
    let mut found = kinds.iter().filter(|(present, _)| *present).map(|(_, kind)| *kind);
    if let Some(used) = found.next() {
        for ignored in found {
            eprintln!("Warning: {} holds {used} and also {ignored}. Only the first are read; to analyze the others, move them to their own folder.", input.display());
        }
    }
    Ok((!archived && !captures.is_empty()).then_some(captures))
}

fn plural(n: usize, noun: &str) -> String {
    if n == 1 { format!("1 {noun}") } else { format!("{n} {noun}s") }
}

fn warn_damaged(summary: &capture::Summary) {
    if let Some(error) = &summary.live_failure {
        eprintln!("Error: the live capture ended early ({error}). The results cover only the traffic before that.");
    }
    for damage in &summary.damaged {
        eprintln!("Warning: stopped reading at a damaged or cut-off packet ({damage}); kept the packets before it.");
    }
    let count = |n: u64, noun: &str| plural(usize::try_from(n).unwrap_or(usize::MAX), noun);
    if summary.undated > 0 {
        eprintln!("Warning: left out {} with a time after the year 9999 or before the year 1.", count(summary.undated, "packet"));
    }
    if summary.untimed > 0 {
        eprintln!("Warning: left out {} without a time in the capture (pcapng Simple Packet Blocks).", count(summary.untimed, "packet"));
    }
    if summary.records.undated() > 0 {
        eprintln!("Warning: left out {} with a time after the year 9999 or before the year 1.", count(summary.records.undated(), "record"));
    }
    if summary.closed_early > 0 {
        eprintln!(
            "Note: tracked so many connections at once that {} of the least recently active ones ended early; a handshake still going on in them was cut short.",
            summary.closed_early
        );
    }
    if summary.streams_cut > 0 {
        eprintln!(
            "Note: gave up {} TCP streams that waited for missing packets, to bound memory; dropped or one-sided capture usually causes this.",
            summary.streams_cut
        );
    }
}

/// The hourly archives a report is made from.
struct Archives {
    directory: PathBuf,
    /// Removes temporary archives when dropped.
    _scratch: Option<tempfile::TempDir>,
    /// What a live capture saw and how long it ran, for the community report.
    traffic: Option<capture::Summary>,
    seconds: u64,
    /// The host details and network counters to print last.
    footer: Option<String>,
    /// The live capture ended with an error, so the records are not complete.
    failed: bool,
}

fn scratch_directory(prefix: &str, what: &str) -> Result<tempfile::TempDir, ExitCode> {
    tempfile::Builder::new().prefix(prefix).tempdir().map_err(|_| {
        eprintln!("Could not create a temporary directory for the {what}.");
        ExitCode::FAILURE
    })
}

/// Captures on an interface into temporary hourly archives.
/// `contribute`: whether a report should follow, which a capture without records leaves unsent.
fn parse_interface(
    config: &capture::live::Config,
    options: &capture::Options,
    info: Option<&capture::SystemInfo>,
    contribute: bool,
) -> Result<Archives, ExitCode> {
    let scratch = scratch_directory("pqsee-capture", "capture")?;
    let started = std::time::Instant::now();
    let parsed = capture::run_live_with_info(config, scratch.path(), options, info).map_err(|error| {
        eprintln!("Live capture failed: {error}");
        ExitCode::FAILURE
    })?;
    let seconds = started.elapsed().as_secs_f64().round() as u64;
    let footer = info.map(|host| host.report(&parsed));
    warn_damaged(&parsed);
    let failed = parsed.live_failure.is_some();
    require_records(&parsed, &format!("on {}", config.interface), options.features.extended, footer.as_deref())
        .map_err(|_| no_records_status(contribute, failed))?;
    eprintln!("Parsed the live capture: {parsed}");
    Ok(Archives { directory: scratch.path().to_path_buf(), _scratch: Some(scratch), traffic: Some(parsed), seconds, footer, failed })
}

/// Parses capture files into temporary hourly archives, with a live view if `replay` asks for one.
fn parse_captures(
    captures: &[PathBuf],
    options: &capture::Options,
    replay: Option<&capture::Replay>,
    info: Option<&capture::SystemInfo>,
) -> Result<Archives, ExitCode> {
    let scratch = scratch_directory("pqsee-capture", "capture")?;
    let parsed = match replay {
        Some(replay) => capture::run_replay_with_info(captures, scratch.path(), options, replay, info),
        None => capture::run(captures, scratch.path(), options),
    }
    .map_err(|error| {
        eprintln!("Could not read the capture: {error}");
        ExitCode::FAILURE
    })?;
    let footer = info.map(|host| host.report(&parsed));
    warn_damaged(&parsed);
    let count = plural(captures.len(), "capture");
    require_records(&parsed, &format!("in {count}"), options.features.extended, footer.as_deref())?;
    eprintln!("Parsed {count}: {parsed}");
    Ok(Archives { directory: scratch.path().to_path_buf(), _scratch: Some(scratch), traffic: None, seconds: 0, footer, failed: false })
}

/// The exit status of a live capture without records. A capture that worked but saw nothing leaves
/// `contribute` without a report to send; a capture that broke is a failure for both commands.
fn no_records_status(contribute: bool, failed: bool) -> ExitCode {
    if contribute && !failed { ExitCode::from(NOT_SENT) } else { ExitCode::FAILURE }
}

/// Without a record there is nothing to report: says so and fails.
fn require_records(parsed: &capture::Summary, place: &str, extended: bool, footer: Option<&str>) -> Result<(), ExitCode> {
    if parsed.records.total() > 0 {
        return Ok(());
    }
    if extended {
        eprintln!("Found no SSH, TLS, X.509, DNSSEC, IKEv2 or WireGuard records {place} ({parsed}).");
    } else {
        eprintln!("Found no SSH, TLS or X.509 records {place} ({parsed}). Add --extended to look for DNSSEC, IKEv2 and WireGuard, too.");
    }
    if let Some(text) = footer {
        eprintln!("{text}");
    }
    print_live_summary(false);
    Err(ExitCode::FAILURE)
}

/// Regroups unrotated Zeek logs into temporary hourly archives.
fn regroup_plain_logs(input: &Path, extended: bool) -> Result<Archives, ExitCode> {
    let scratch = scratch_directory("pqsee-logs", "logs")?;
    match capture::archive_plain_logs(input, scratch.path(), extended) {
        Ok(0) => {
            let kinds = if extended { "SSH, TLS, X.509, DNSSEC, IKEv2 or WireGuard" } else { "SSH, TLS or X.509" };
            eprintln!("The Zeek logs hold no {kinds} records.");
            Err(ExitCode::FAILURE)
        }
        Ok(_) => Ok(Archives { directory: scratch.path().to_path_buf(), _scratch: Some(scratch), traffic: None, seconds: 0, footer: None, failed: false }),
        Err(error) => {
            eprintln!("Could not read the Zeek logs: {error}");
            Err(ExitCode::FAILURE)
        }
    }
}

/// The host details of a community report, with the location looked up before
/// the capture, so that the live view shows what the report says.
fn community_details(interface: &str) -> report::CommunityCapture {
    let host = capture::SystemInfo::collect(None);
    let location = report::CommunityLocation::lookup();
    if location.is_none() {
        eprintln!("IPinfo lookup unavailable. Leaving city, state, country and ASN blank.");
    }
    report::CommunityCapture {
        os_version: capture::os_version(),
        kernel: host.kernel().to_string(),
        cpu: host.cpu().to_string(),
        link_speed_mbps: capture::link_speed_mbps(interface),
        location: Some(location.unwrap_or_default()),
        ..Default::default()
    }
}

/// The exit status when the intake service got no report, because the upload
/// failed or the capture had nothing to report, so that a script can tell this from a failed capture.
const NOT_SENT: u8 = 3;

fn main() -> ExitCode {
    let mut command = Cli::parse().into_command();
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
    let mut info = match &command {
        Command::Analyze { system_info: true, interface, .. } | Command::Capture { system_info: true, interface, .. } => {
            Some(capture::SystemInfo::collect(interface.as_deref()))
        }
        _ => None,
    };
    let mut community_csv = None;
    // The contributor asked to send a report, and the service did not get one.
    let mut nothing_sent = false;
    let mut capture_failed = false;
    let mut footer = None;
    let mut filtered = false;
    match command {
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
            cidr,
            lite,
            max_connections,
            live: live_stats,
            tui,
            system_info: _,
            contribute,
            note,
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
                lite,
                stats,
                output: String::new(),
                tui,
                catalog: view_catalog,
                opened: Default::default(),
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
                None => match capture_inputs(&input, extended) {
                    Ok(captures) => captures,
                    Err(error) => {
                        eprintln!("Could not read {}: {error}", input.display());
                        return ExitCode::FAILURE;
                    }
                },
            };
            if !cidr.is_empty() && live.is_none() && captures.is_none() {
                usage_error("--cidr filters packets, so it needs a capture or --interface, not Zeek logs.");
            }
            if live_stats && live.is_none() && captures.is_none() {
                usage_error("--live needs a capture file, a directory of captures, or --interface.");
            }
            // Opened before the location lookup: without the right to capture
            // there is no report, and so nothing to look up.
            let mut community_host = None;
            let plain_logs = input.is_dir() && capture::has_plain_logs(&input, extended) && !analyze::has_archives(&input, extended);
            let native_dates = live.is_some() || captures.is_some() || plain_logs;
            if contribute && let Some(config) = &live {
                if let Err(error) = config.open() {
                    eprintln!("Live capture failed: {error}");
                    return ExitCode::FAILURE;
                }
                community_host = Some(community_details(&config.interface));
            }
            if let Some(details) = &community_host {
                info = info.map(|system| system.with_report(report::community_host_fields(details)));
            }
            let features = if extended { capture::Features::extended() } else { capture::Features::default() };
            let options = capture::Options { zeek, local_networks: Vec::new(), only: cidr, features, max_connections, lite };
            let source = if let Some(config) = &live {
                parse_interface(config, &options, info.as_ref(), contribute)
            } else if let Some(captures) = &captures {
                let replay = live_stats.then(|| capture::Replay {
                    refresh,
                    speed,
                    tui,
                    output: output.as_ref().map_or_else(|| analyze::default_output().display().to_string(), |path| path.display().to_string()),
                    catalog: view_catalog,
                });
                parse_captures(captures, &options, replay.as_ref(), info.as_ref())
            } else if plain_logs {
                regroup_plain_logs(&input, extended)
            } else if input.is_dir() {
                Ok(Archives { directory: input, _scratch: None, traffic: None, seconds: 0, footer: None, failed: false })
            } else {
                usage_error(
                    "Supply a .pcap/.pcapng capture, a directory of captures, `-`, a Zeek archive directory, or a directory of Zeek JSON logs.",
                );
            };
            // The temporary archives stay until the report is written.
            let archives = match source {
                Ok(archives) => archives,
                Err(code) => return code,
            };
            filtered = start.is_some() || end.is_some();
            footer = archives.footer;
            capture_failed = archives.failed;
            if capture_failed && community_host.take().is_some() {
                eprintln!("No community report was made, because the capture is not complete.");
            }
            let options = analyze::Options {
                input: archives.directory,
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
            if let Some(host) = community_host {
                let details = report::CommunityCapture {
                    seconds: archives.seconds,
                    traffic: archives.traffic,
                    note: note.unwrap_or_default(),
                    labels: Some(published.labels.clone()),
                    ..host
                };
                match report::write_community_pqc_adoption(&published.directory, &details) {
                    Ok(Some(exported)) => {
                        println!(
                            "Community report saved to {} with metadata in {}. Sending both below.",
                            exported.report.display(),
                            exported.metadata.display(),
                        );
                        community_csv = Some(exported);
                    }
                    Ok(None) => {
                        eprintln!("No TLS, SSH or X.509 totals to include in the community report, so nothing was sent.");
                        nothing_sent = true;
                    }
                    Err(error) => {
                        eprintln!("Could not save the community report: {error}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            if summary || captures.is_some() || live.is_some() {
                // The folders of a Zeek archive follow the clock of the sensor.
                let clock = if native_dates { " (UTC)" } else { "" };
                match report::adoption_summary(&published.directory, clock, captures.is_some() || live.is_some(), &published.other_pqc) {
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
                catalog: Catalog::builtin(),
            };
            match enrich::enrich_archives(&input, &output, &options) {
                Ok(stats) => println!("Enriched PQSee CSVs written: {stats}"),
                Err(error) => {
                    eprintln!("Enrichment failed: {error}");
                    return ExitCode::FAILURE;
                }
            }
        }
        Command::Capture { inputs, interface, duration, packets, no_promiscuous, cidr, lite, max_connections, live, tui, system_info: _, refresh, speed, output, zeek, local_nets, extended, ssl_log_ext } => {
            if !(speed.is_finite() && speed >= 0.0) {
                usage_error("--speed takes 0 or a positive number.");
            }
            if output.exists() && output.read_dir().map_or(true, |mut d| d.next().is_some()) {
                usage_error("Output already exists. Choose a new directory.");
            }
            let features = capture::Features { ssl_log_ext: ssl_log_ext || extended, extended };
            let options = capture::Options { zeek, local_networks: local_nets, only: cidr, features, max_connections, lite };
            let result = match interface {
                Some(interface) => {
                    let config = capture::live::Config {
                        interface,
                        seconds: duration,
                        packets,
                        promiscuous: !no_promiscuous,
                        lite,
                        stats: live.then_some(refresh),
                        tui,
                        output: output.display().to_string(),
                        catalog: Catalog::builtin(),
                        opened: Default::default(),
                    };
                    capture::run_live_with_info(&config, &output, &options, info.as_ref())
                }
                None if live => {
                    let replay = capture::Replay { refresh, speed, tui, output: output.display().to_string(), catalog: Catalog::builtin() };
                    capture::run_replay_with_info(&capture::without_copies(inputs), &output, &options, &replay, info.as_ref())
                }
                None => capture::run(&capture::without_copies(inputs), &output, &options),
            };
            match result {
                Ok(summary) => {
                    footer = info.as_ref().map(|host| host.report(&summary));
                    warn_damaged(&summary);
                    capture_failed = summary.live_failure.is_some();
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
        Command::Live { .. } | Command::Contribute(_) => unreachable!("expanded into Analyze"),
        Command::Catalog => println!("{}", serde_json::to_string_pretty(&catalog::to_json()).expect("JSON")),
    }
    if let Some(text) = footer {
        println!("\n{text}");
    }
    print_live_summary(filtered);
    if let Some(exported) = community_csv
        && !community::share_intake(&exported.csv, &exported.metadata_csv)
    {
        nothing_sent = true;
    }
    if capture_failed {
        return ExitCode::FAILURE;
    }
    if nothing_sent {
        return ExitCode::from(NOT_SENT);
    }
    ExitCode::SUCCESS
}

/// The table of the live session, if one ran, after everything else it reports.
/// `filtered`: the reports cover only the hours of `--start` and `--end`, and the live view shows all packets.
fn print_live_summary(filtered: bool) {
    if let Some(table) = capture::livestats::summary() {
        println!("{table}");
        if filtered {
            println!("This summary covers the whole capture. The report and the CSV tables cover only the hours that --start and --end select.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_capture_without_records_has_its_own_status_for_contribute() {
        let same = |a: ExitCode, b: ExitCode| format!("{a:?}") == format!("{b:?}");
        assert!(same(no_records_status(true, false), ExitCode::from(NOT_SENT)));
        assert!(same(no_records_status(true, true), ExitCode::FAILURE));
        assert!(same(no_records_status(false, false), ExitCode::FAILURE));
    }

    #[test]
    fn manual_sharing_options_are_gone() {
        for extra in [&["--community-pqc-adoption"][..], &["--share-intake"], &["--share-box", "https://app.box.com/f/0123abcd"],
                      &["--share-email", "pqc@example.org"], &["--community-note", "campus Wi-Fi"]] {
            assert!(Cli::try_parse_from(["pqsee", "analyze", "-i", "auto"].iter().chain(extra)).is_err(), "{extra:?}");
        }
        assert!(Cli::try_parse_from(["pqsee", "community-pr", "octocat:report"]).is_err());
        assert!(matches!(expanded(&["pqsee", "analyze", "-i", "auto"]), Command::Analyze { contribute: false, note: None, .. }));
    }

    #[test]
    fn the_connection_limit_reaches_every_capture_command() {
        for args in [&["pqsee", "live", "--max-connections", "500"][..], &["pqsee", "contribute", "--max-connections", "500"],
                     &["pqsee", "analyze", "a.pcap", "--max-connections", "500"]] {
            assert!(matches!(expanded(args), Command::Analyze { max_connections: 500, .. }), "{args:?}");
        }
        assert!(matches!(expanded(&["pqsee", "capture", "a.pcap", "-o", "out", "--max-connections", "500"]), Command::Capture { max_connections: 500, .. }));
        assert!(matches!(expanded(&["pqsee", "-l"]), Command::Analyze { max_connections: capture::MAX_CONNECTIONS, .. }));
        // --lite lowers the default, and a given limit still wins.
        for (args, limit) in [(&["pqsee", "live", "--lite"][..], capture::LITE_CONNECTIONS), (&["pqsee", "contribute", "--lite", "--max-connections", "500"], 500)] {
            assert!(matches!(expanded(args), Command::Analyze { lite: true, max_connections, .. } if max_connections == limit), "{args:?}");
        }
        assert!(matches!(expanded(&["pqsee", "capture", "a.pcap", "-o", "out", "--lite"]), Command::Capture { lite: true, max_connections: capture::LITE_CONNECTIONS, .. }));
        for bad in ["0", "-1", "many"] {
            assert!(Cli::try_parse_from(["pqsee", "live", &format!("--max-connections={bad}")]).is_err(), "{bad}");
        }
    }

    fn expanded(args: &[&str]) -> Command {
        Cli::try_parse_from(args).unwrap().into_command()
    }

    #[test]
    fn cidr_takes_a_comma_separated_or_repeated_list() {
        let networks = |command: Command| match command {
            Command::Analyze { cidr, .. } | Command::Capture { cidr, .. } => cidr.iter().map(ToString::to_string).collect::<Vec<_>>(),
            _ => unreachable!(),
        };
        let expected = ["141.142.0.0/16", "192.17.0.0/16", "10.0.0.0/8"];
        for args in [
            &["pqsee", "analyze", "in.pcap", "--cidr", "141.142.0.0/16,192.17.0.0/16", "--cidr", "10.0.0.0/8"][..],
            &["pqsee", "live", "--cidr", "141.142.0.0/16,192.17.0.0/16,10.0.0.0/8"],
            &["pqsee", "contribute", "--cidr", "141.142.0.0/16", "--cidr", "192.17.0.0/16,10.0.0.0/8"],
            &["pqsee", "capture", "in.pcap", "-o", "out", "--cidr", "141.142.0.0/16,192.17.0.0/16,10.0.0.0/8"],
        ] {
            assert_eq!(networks(expanded(args)), expected, "{args:?}");
        }
        assert!(networks(expanded(&["pqsee", "live"])).is_empty());
        assert!(Cli::try_parse_from(["pqsee", "live", "--cidr", "141.142.0.0/40"]).is_err());
    }

    #[test]
    fn live_watches_the_default_interface_until_stopped() {
        let Command::Analyze { interface, duration, live, tui, extended, system_info, contribute, output, .. } =
            expanded(&["pqsee", "live"])
        else { unreachable!() };
        assert_eq!(interface.as_deref(), Some("auto"));
        assert_eq!(duration, None);
        assert!(live && tui && extended && system_info);
        assert!(!contribute && output.is_none());
        let Command::Analyze { interface, duration, tui, output, .. } =
            expanded(&["pqsee", "live", "-i", "en0", "--duration", "60", "--plain", "-o", "out"])
        else { unreachable!() };
        assert_eq!((interface.as_deref(), duration, tui), (Some("en0"), Some(60.0), false));
        assert_eq!(output, Some(PathBuf::from("out")));
    }

    #[test]
    fn contribute_measures_300_seconds_and_opens_the_intake_page() {
        for args in [&["pqsee", "contribute"][..], &["pqsee", "-c"], &["pqsee", "--contribute"], &["pqsee", "live", "contribute"]] {
            let Command::Analyze { interface, duration, tui, extended, contribute, note, .. } = expanded(args) else { unreachable!() };
            assert_eq!((interface.as_deref(), duration), (Some("auto"), Some(300.0)), "{args:?}");
            assert!(tui && extended && contribute && note.is_none(), "{args:?}");
        }
        for args in [&["pqsee", "contribute", "--duration", "120", "--note", "campus Wi-Fi"][..],
                     &["pqsee", "live", "contribute", "--duration", "120", "--note", "campus Wi-Fi"]] {
            let Command::Analyze { duration, note, .. } = expanded(args) else { unreachable!() };
            assert_eq!((duration, note.as_deref()), (Some(120.0), Some("campus Wi-Fi")));
        }
        // Options go after the command, and a contribution has an end.
        for bad in [&["pqsee", "live", "-i", "en0", "contribute"][..], &["pqsee", "contribute", "--duration", "0"],
                    &["pqsee", "contribute", "extra"], &["pqsee", "-c", "--duration", "60"], &["pqsee", "-c", "live"],
                    &["pqsee", "-l", "-c"], &["pqsee"]] {
            assert!(Cli::try_parse_from(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn short_flags_match_their_commands() {
        let shown = |args: &[&str]| format!("{:?}", DebugAnalyze(expanded(args)));
        assert_eq!(shown(&["pqsee", "-l"]), shown(&["pqsee", "live"]));
        assert_eq!(shown(&["pqsee", "--live"]), shown(&["pqsee", "live"]));
        assert_eq!(shown(&["pqsee", "-c"]), shown(&["pqsee", "contribute"]));
    }

    /// The fields of an expanded command that `live` and `contribute` set.
    struct DebugAnalyze(Command);
    impl std::fmt::Debug for DebugAnalyze {
        fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            let Command::Analyze { interface, duration, live, tui, system_info, extended, contribute, note, output, .. } = &self.0
            else { unreachable!() };
            write!(f, "{interface:?} {duration:?} {live} {tui} {system_info} {extended} {contribute} {note:?} {output:?}")
        }
    }

    #[test]
    fn tui_requires_live_and_defaults_off() {
        for args in [vec!["pqsee", "analyze", "sample"], vec!["pqsee", "capture", "test.pcap", "-o", "out"]] {
            let parse = |extra: &[&str]| Cli::try_parse_from(args.iter().chain(extra));
            assert!(parse(&["--tui"]).is_err());
            for (extra, expected) in [(vec!["--live"], false), (vec!["--live", "--tui"], true)] {
                match parse(&extra).unwrap().into_command() {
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
                match parse(&extra).unwrap().into_command() {
                    Command::Analyze { system_info, .. } | Command::Capture { system_info, .. } => assert_eq!(system_info, expected),
                    _ => unreachable!(),
                }
            }
        }
    }
}
