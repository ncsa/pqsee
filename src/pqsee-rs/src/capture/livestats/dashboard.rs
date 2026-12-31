//! The interactive dashboard is one frame that reads from top to bottom.
//!
//! The top border carries the capture status, and the chart below it plots
//! the cumulative PQC share of records. The layer table reads left to right
//! like a handshake: what clients offer, what is in use, and the PQC
//! algorithm seen most often. Recent PQC events and catalog coverage close the
//! frame, and one line of keys sits below it. Refreshes sample the live
//! counters. Key presses and resizes only redraw them.
use super::*;
use crate::extended::{CatalogCounts, SovereignPqc};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::mpsc::Receiver;
use tui::Key;

const HISTORY: usize = 120;
/// The widest frame. Wider terminals center it.
const MAX_WIDTH: usize = 110;
/// The narrowest frame that sets the catalog beside the events.
const SPLIT_MIN: usize = 72;
/// Columns of the layer table, each with the space before it.
const LABEL: usize = 20;
/// A frame count that fits its column: exact up to 99,999,999, then with one
/// decimal, as a 10 or 100 Gbit/s link passes that in seconds: "123.5M", "4.2G".
fn frame_count(n: u64) -> String {
    if n <= 99_999_999 {
        return grouped(n);
    }
    super::scaled(n as f64, &["k", "M", "G", "T", "P", "E"]).replace(' ', "")
}

/// The lower two layers, which share one row.
const INTERNET: u8 = 2;
const LINK: u8 = 1;
/// The columns that INTERNET + LINK and HOST share after the label, so that
/// their separators line up: the kind of network, a count, bytes and a rate.
const KIND_COL: usize = 8;
const COUNT_COL: usize = 17;
const BYTES_COL: usize = 8;
const RATE_COL: usize = 12;
/// The kernel or OS of HOST spans the kind and count columns.
const SYSTEM_COL: usize = KIND_COL + 3 + COUNT_COL;
const OFFERED: usize = 10;
const BAR: usize = BAR_WIDTH + 1;
const PERCENT: usize = 7;
const USED: usize = 10;
const COUNT: usize = 5;
/// The narrowest algorithm name worth a column.
const NAME_MIN: usize = 12;
/// A catalog row: a type, then the identifiers seen of those listed.
const CATALOG: usize = 23;
/// The groups of traditional algorithms in the panel, most urgent first.
const GROUPS: [(Priority, &str); 4] = [
    (Priority::Immediate, "Mitigate now"),
    (Priority::Quick, "Quickly"),
    (Priority::After2028, "After 2028"),
    (Priority::Undetermined, "Size not known"),
];
/// Lines that list the algorithms of the selected row.
const DETAIL_ROWS: usize = 5;
const CHART_MAX: usize = 15;
/// Longer algorithm names are cut, so counts stay near their names.
const NAME_MAX: usize = 32;
/// Upgrade target rows that a tall terminal shows.
const TARGET_ROWS: usize = 12;
/// Columns of the upgrade targets after the destination, each with the space before it.
const PROTOCOL: usize = 6;
const CLIENT: usize = 17;
const CHOICE: usize = 19;
const ACTION: usize = 8;
/// The transition priority of the server's choice, on wide terminals.
const PRIORITY: usize = 11;

type Cells = Vec<(char, Style)>;

fn cells(runs: &Runs) -> Cells {
    runs.iter()
        .flat_map(|(style, text)| text.chars().map(move |c| (c, *style)))
        .collect()
}

fn joined(cells: Cells) -> Line {
    let mut line = Line::default();
    for (c, style) in cells {
        match line.0.last_mut() {
            Some((last, text)) if *last == style => text.push(c),
            _ => line.0.push((style, c.to_string())),
        }
    }
    line
}

/// `text` cut to `width` columns, with `~` marking a cut.
fn clip(text: &str, width: usize) -> String {
    if text.chars().count() <= width || width == 0 {
        return text.to_string();
    }
    let cut: String = text.chars().take(width - 1).collect();
    format!("{cut}~")
}

/// A server cut to `width` columns in its name, so the port stays visible.
fn clip_host(destination: &str, width: usize) -> String {
    match destination.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() && port.len() + 3 < width => {
            format!("{}:{port}", clip(host, width - port.len() - 1))
        }
        _ => clip(destination, width),
    }
}

/// `line` cut or padded to exactly `width` columns.
fn fitted(line: Line, width: usize) -> Line {
    let mut cells = cells(&line.0);
    cells.truncate(width);
    cells.resize(width, (' ', Style::Plain));
    joined(cells)
}

/// One row of the frame: parts of fixed widths between vertical borders.
fn boxed(g: &Glyphs, parts: Vec<(Line, usize)>) -> Line {
    let v = g.vertical;
    let mut line = Line::of(Style::Info, format!("{v} "));
    for (i, (part, width)) in parts.into_iter().enumerate() {
        if i > 0 {
            line = line.add(Style::Info, format!(" {v} "));
        }
        line.0.extend(fitted(part, width).0);
    }
    line.add(Style::Info, format!(" {v}"))
}

fn take(left: &mut usize, wanted: usize) -> usize {
    let n = wanted.min(*left);
    *left -= n;
    n
}

/// A horizontal border with titles set into it. Inner column `c` of the frame
/// is character `c + 2` of the border.
struct Rule {
    cells: Cells,
    taken: Vec<bool>,
}

impl Rule {
    fn new(g: &Glyphs, (open, close): (char, char), width: usize) -> Rule {
        let mut cells = vec![(g.horizontal, Style::Info); width];
        if let Some(first) = cells.first_mut() {
            *first = (open, Style::Info);
        }
        if let Some(last) = cells.last_mut() {
            *last = (close, Style::Info);
        }
        Rule { cells, taken: vec![false; width] }
    }

    /// Sets the title with a space on each side so that its text starts at
    /// inner column `column`. A title that would reach a corner or cover
    /// another title is left out.
    fn title(&mut self, column: usize, runs: Runs) -> bool {
        let text = cells(&runs);
        let (start, end) = (column + 2, column + 2 + text.len());
        if end + 2 > self.cells.len() || self.taken[start - 1..=end].iter().any(|&t| t) {
            return false;
        }
        self.cells[start - 1] = (' ', Style::Info);
        self.cells[end] = (' ', Style::Info);
        for (i, cell) in text.into_iter().enumerate() {
            self.cells[start + i] = cell;
            self.taken[start + i] = true;
        }
        true
    }

    /// Like `title`, with the text ending just before inner column `end`.
    fn title_before(&mut self, end: usize, runs: Runs) -> bool {
        let len = width_of(&runs);
        end >= len && self.title(end - len, runs)
    }

    fn mark(&mut self, index: usize, c: char) {
        if index > 0 && index + 1 < self.cells.len() {
            self.cells[index] = (c, Style::Info);
            self.taken[index] = true;
        }
    }

    fn line(self) -> Line {
        joined(self.cells)
    }
}

/// Which columns of the layer table fit, and the width of the algorithm name.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Columns {
    offered: bool,
    bar: bool,
    name: usize,
}

impl Columns {
    // The share and the count of the measure always stay. Then come the
    // algorithm, the client offers and the bar, in that order.
    fn new(inner: usize, extended: bool) -> Columns {
        let mut rest = inner.saturating_sub(LABEL + PERCENT + USED);
        let algorithm = rest >= NAME_MIN + 2 + COUNT;
        if algorithm {
            rest -= NAME_MIN + 2 + COUNT;
        }
        let offered = extended && rest >= OFFERED;
        if offered {
            rest -= OFFERED;
        }
        let bar = rest >= BAR;
        if bar {
            rest -= BAR;
        }
        let name = if algorithm { (NAME_MIN + rest).min(NAME_MAX) } else { 0 };
        Columns { offered, bar, name }
    }

    fn offered_end(self) -> usize {
        LABEL + if self.offered { OFFERED } else { 0 }
    }

    fn algorithm_start(self) -> usize {
        self.offered_end() + if self.bar { BAR } else { 0 } + PERCENT + USED + 1
    }

    fn algorithm_width(self) -> usize {
        self.name + 1 + COUNT
    }
}

/// The transition priority of an algorithm, for the details and the upgrade targets.
fn priority(catalog: &'static Catalog, name: &str) -> (Style, &'static str) {
    match transition::of_name(catalog, name) {
        None | Some(Priority::Undetermined | Priority::Pqc) => (Style::Dim, ""),
        Some(p @ (Priority::Immediate | Priority::Quick)) => (Style::Warn, p.short()),
        Some(p) => (Style::Dim, p.short()),
    }
}

/// The color of a priority group that has algorithms in use.
fn group_style(priority: Priority) -> Style {
    match priority {
        Priority::Immediate => Style::Urgent,
        Priority::Quick => Style::Warn,
        _ => Style::Plain,
    }
}

fn ratio((part, all): (u64, u64)) -> String {
    format!("{}/{}", compact(part), compact(all))
}

struct Sample {
    elapsed: u64,
    records: u64,
    pqc_records: u64,
    client_offers: (u64, u64),
    application_kex: (u64, u64),
    events: VecDeque<PqcEvent>,
    targets: Vec<Target>,
    traffic: Traffic,
    rate: String,
    measures: Vec<(u8, Observation)>,
    wire: VecDeque<Event>,
    catalog: BTreeMap<&'static str, CatalogCounts>,
    catalog_size: usize,
    unique: usize,
    /// Sovereign PQC entries in use of all, and those in use.
    sovereign: (CatalogCounts, Vec<SovereignPqc>),
    /// The traditional algorithms of each of `GROUPS`, most used first.
    groups: [Vec<(&'static str, u64)>; 4],
}

/// What the lines under the table list.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum List {
    /// The algorithms of the selected row.
    Row,
    /// The traditional algorithms by transition priority.
    Groups,
    Sovereign,
}

impl Sample {
    fn read(stats: &LiveStats) -> Self {
        let traffic = *lock(&stats.traffic);
        let mut counts = lock(&stats.counts);
        let now = stats.seconds();
        LiveStats::update_rates(&mut counts, &traffic, now);
        let unique = counts.tally.pqc_totals().0;
        let (pqc_records, records) = counts.record_totals();
        let mut measures = Vec::new();
        for (layer, _, rows) in LAYERS {
            for row in rows.iter().copied().filter(|&r| stats.has(r, &counts)) {
                // Do not repeat key exchanges in a separate session total.
                if !matches!(row, Row::Sessions)
                    && let Some(obs) = stats.observation(row, &counts)
                {
                    measures.push((layer, obs));
                }
            }
        }
        Self {
            elapsed: now as u64,
            records,
            pqc_records,
            client_offers: counts.tally.client_offers(),
            application_kex: stats
                .gauge(APPLICATION, &counts)
                .map_or((0, 0), |(_, part, total)| (part, total)),
            events: counts.pqc_events.clone(),
            targets: counts.targets(TARGET_ROWS),
            traffic,
            rate: rate_text(counts.bit_rate),
            measures,
            wire: counts.wire.clone(),
            catalog: counts.tally.pqc_distribution(),
            catalog_size: counts.tally.pqc_catalog_entries(),
            unique,
            sovereign: counts.tally.pqc_sovereign(),
            groups: GROUPS.map(|(priority, _)| {
                let mut group: Vec<(&'static str, u64)> =
                    counts.traditional.iter().filter(|((p, _), _)| *p == priority).map(|(&(_, name), &n)| (name, n)).collect();
                group.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
                group
            }),
        }
    }
}

struct Dashboard {
    sample: Sample,
    /// The identifier catalog of the run, and how the events show its names.
    listed: &'static Catalog,
    names: components::Names,
    source: String,
    replay: bool,
    extended: bool,
    chart: bool,
    history: VecDeque<f64>,
    paused: bool,
    help: bool,
    detail: bool,
    list: List,
    hex: bool,
    layer: Option<u8>,
    measure: usize,
    offset: usize,
    refresh: f64,
    notice: Option<String>,
    /// The upgrade targets replace the recent events.
    targets: bool,
    /// Server names and addresses are masked.
    redact: bool,
    /// The look of the dashboard; `v` cycles through the themes.
    theme: Theme,
    /// Frames drawn so far: the clock of the MATRIX rain.
    tick: u64,
    /// The machine below the layers: the host fields of the community report
    /// and true, or the OS, kernel and CPU and false. None without --system-info.
    host: Option<crate::capture::Host>,
    /// Wi-Fi or Ethernet and the negotiated speed, when the system reports them.
    link: crate::capture::Link,
    /// The `--cidr` networks, comma separated, or empty.
    only: String,
}

/// The themes of the dashboard. NEON keeps the classic colors; MATRIX is
/// green on black.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Theme {
    Classic,
    Neon,
    Matrix,
}

impl Theme {
    /// The theme that `PQSEE_THEME` names. Without one, NEON on a terminal
    /// that can draw it and classic elsewhere.
    fn from_env() -> Theme {
        Theme::pick(|name| std::env::var(name).ok().filter(|value| !value.is_empty()), utf8())
    }

    fn pick(var: impl Fn(&str) -> Option<String>, unicode: bool) -> Theme {
        match var("PQSEE_THEME").unwrap_or_default().to_ascii_lowercase().as_str() {
            "neon" => Theme::Neon,
            "matrix" => Theme::Matrix,
            "classic" | "default" => Theme::Classic,
            _ if unicode && neon_terminal(&var) => Theme::Neon,
            _ => Theme::Classic,
        }
    }

    fn next(self) -> Theme {
        match self {
            Theme::Classic => Theme::Neon,
            Theme::Neon => Theme::Matrix,
            Theme::Matrix => Theme::Classic,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Theme::Classic => "Classic theme",
            Theme::Neon => "NEON theme",
            Theme::Matrix => "MATRIX theme",
        }
    }
}

/// True when the terminal is a modern emulator whose fonts likely have the
/// rounded corners and segmented bars of NEON, and not the Linux console or
/// an old terminal type.
fn neon_terminal(var: &impl Fn(&str) -> Option<String>) -> bool {
    let term = var("TERM").unwrap_or_default().to_ascii_lowercase();
    if matches!(term.as_str(), "linux" | "dumb" | "ansi") || term.starts_with("vt") || term.starts_with("cons") {
        return false;
    }
    var("WT_SESSION").is_some()
        || var("TERM_PROGRAM").is_some()
        || var("COLORTERM").is_some_and(|value| matches!(value.to_ascii_lowercase().as_str(), "truecolor" | "24bit"))
        || ["256color", "direct", "kitty", "alacritty", "ghostty", "wezterm", "foot"].iter().any(|name| term.contains(name))
}

impl Dashboard {
    fn new(stats: &LiveStats) -> Self {
        Self {
            sample: Sample::read(stats),
            listed: stats.setup.catalog,
            names: components::Names::new(stats.setup.catalog),
            source: printable(&stats.setup.interface),
            replay: stats.setup.replay.is_some(),
            extended: stats.setup.extended,
            chart: true,
            history: VecDeque::with_capacity(HISTORY),
            paused: false,
            help: false,
            detail: false,
            list: List::Row,
            hex: false,
            layer: None,
            measure: 0,
            offset: 0,
            refresh: stats.setup.refresh.clamp(0.1, 3600.0),
            notice: None,
            targets: false,
            redact: false,
            theme: Theme::from_env(),
            tick: 0,
            host: stats.system.as_ref().map(|info| info.host()),
            link: stats.link,
            only: stats.setup.only.clone(),
        }
    }

    fn select(&mut self, layer: u8) {
        self.layer = Some(layer);
        self.measure = 0;
        self.offset = 0;
    }

    fn measures(&self, n: u8) -> impl Iterator<Item = &Observation> {
        self.sample
            .measures
            .iter()
            .filter_map(move |(layer, m)| (*layer == n).then_some(m))
    }

    /// The measure under the cursor: an Application row or the QUIC row.
    fn selected(&self) -> Option<&Observation> {
        match self.layer? {
            APPLICATION => self.measures(APPLICATION).nth(self.measure),
            TRANSPORT => self.measures(TRANSPORT).next(),
            _ => None,
        }
    }

    fn key(&mut self, key: Key) {
        self.notice = None;
        let current = self.layer.unwrap_or(APPLICATION);
        match key {
            Key::Pause => self.paused = !self.paused,
            Key::Help => self.help = !self.help,
            Key::ToggleChart => self.chart = !self.chart,
            Key::ToggleWire => self.hex = !self.hex,
            Key::Targets => self.targets = !self.targets,
            Key::Theme => {
                self.theme = self.theme.next();
                self.notice = Some(self.theme.name().into());
            }
            Key::Redact => {
                self.redact = !self.redact;
                self.notice = Some(if self.redact { "Servers masked" } else { "Servers shown" }.into());
            }
            Key::Faster | Key::Slower => {
                let factor = if key == Key::Faster { 0.5 } else { 2.0 };
                self.refresh = (self.refresh * factor).clamp(0.1, 3600.);
                self.notice = Some(format!("Refresh {}s", self.refresh));
            }
            // INTERNET shares the row of LINK, so the cursor passes over it.
            Key::Layer(n) => self.select(if n == INTERNET { LINK } else { n }),
            // The table lists Application first, so "next" moves down.
            Key::PreviousLayer => self.select(match current % APPLICATION + 1 {
                INTERNET => TRANSPORT,
                layer => layer,
            }),
            Key::NextLayer => self.select(match current {
                LINK => APPLICATION,
                TRANSPORT => LINK,
                layer => layer - 1 }),
            // Esc backs out one step: the help, then the details, then the selected layer.
            Key::Back => {
                if self.help {
                    self.help = false;
                } else if self.detail {
                    self.detail = false;
                    self.list = List::Row;
                    self.offset = 0;
                } else {
                    self.layer = None;
                    self.measure = 0;
                    self.offset = 0;
                }
            }
            Key::Layers => {
                self.layer = None;
                self.detail = false;
                self.list = List::Row;
                self.hex = false;
                self.help = false;
                self.measure = 0;
                self.offset = 0;
            }
            // The cursor walks every row of the table and wraps at the ends.
            Key::ScrollUp | Key::ScrollDown => {
                let Some(layer) = self.layer else {
                    self.select(APPLICATION);
                    return;
                };
                self.list = List::Row;
                let count = self.measures(APPLICATION).count().max(1);
                let inside = layer == APPLICATION;
                if key == Key::ScrollDown {
                    if inside && self.measure + 1 < count {
                        self.measure += 1;
                    } else {
                        self.select(match layer {
                            LINK => APPLICATION,
                            TRANSPORT => LINK,
                            layer => layer - 1 });
                    }
                } else if inside && self.measure > 0 {
                    self.measure -= 1;
                } else if inside {
                    self.select(LINK);
                } else {
                    self.select(if layer == LINK { TRANSPORT } else { layer + 1 });
                    if layer + 1 == APPLICATION {
                        self.measure = count - 1;
                    }
                }
                self.offset = 0;
            }
            // d opens the row's algorithms, then the priority groups, then the sovereign PQC in use, if any, then closes.
            Key::ToggleDetail => {
                self.layer = Some(current);
                let sovereign = self.sample.sovereign.0.used > 0;
                (self.detail, self.list) = match self.list {
                    _ if !self.detail => (true, List::Row),
                    List::Row => (true, List::Groups),
                    List::Groups if sovereign => (true, List::Sovereign),
                    _ => (false, List::Row),
                };
                self.offset = 0;
            }
            Key::PageUp | Key::PageDown => {
                self.layer = Some(current);
                self.detail = true;
                let count = match self.list {
                    List::Row => self.selected().map_or(0, |m| m.names.len()),
                    List::Groups => 0,
                    List::Sovereign => self.sample.sovereign.1.len(),
                };
                self.offset = if key == Key::PageUp {
                    self.offset.saturating_sub(1)
                } else {
                    (self.offset + 1).min(count.saturating_sub(1))
                };
            }
            Key::Snapshot | Key::Quit => {} // handled by the input loop
        }
    }

    fn refresh_sample(&mut self, stats: &LiveStats) {
        self.sample = Sample::read(stats);
        if self.sample.records != 0 {
            if self.history.len() == HISTORY {
                self.history.pop_front();
            }
            self.history
                .push_back(self.sample.pqc_records as f64 / self.sample.records as f64);
        }
    }

    /// The top border: what is captured, for how long, and the PQC share of
    /// records that the chart below it plots.
    fn status_rule(&self, fw: usize, g: &Glyphs) -> Line {
        let s = &self.sample;
        let (mode, style) = if self.paused {
            ("FROZEN", Style::Warn)
        } else if self.replay {
            ("REPLAY", Style::Info)
        } else {
            ("LIVE", Style::Good)
        };
        let percent = share(s.pqc_records, s.records);
        // Sovereign PQC in use: a bold orange marker that every layout keeps.
        let sovereign = s.sovereign.0.used;
        let marker = |level: usize| -> Option<(Style, String)> {
            (sovereign > 0).then(|| {
                let label = if level >= 2 { "SOVEREIGN PQC" } else { "SOV" };
                (Style::Alert, format!("{label} {sovereign}"))
            })
        };
        for level in (0..=3).rev() {
            let number = if level == 3 { grouped } else { compact };
            let mut left: Runs = Vec::new();
            if level >= 2 {
                left.push((Style::Title, "PQSee".into()));
                if level == 3 {
                    left.push((Style::Dim, format!(" {}", env!("CARGO_PKG_VERSION"))));
                }
                left.push((Style::Dim, g.dot.into()));
            }
            left.push((style, mode.into()));
            if level >= 2 {
                left.push((Style::Plain, format!(" {}", self.source)));
            }
            if level >= 1 {
                left.push((Style::Dim, g.dot.into()));
                left.push((Style::Bold, clock(s.elapsed)));
            }
            // Packets the kernel dropped: dim while few, a warning from 1%.
            if let Some((share, warn)) = drop_share(s.traffic.dropped, s.traffic.counters.packets) {
                left.push((Style::Dim, g.dot.into()));
                let text = match level {
                    3 => format!("DROPPED {} ({share})", number(s.traffic.dropped)),
                    2 => format!("DROPPED {share}"),
                    _ => format!("DROP {share}"),
                };
                left.push((if warn { Style::Warn } else { Style::Dim }, text));
            }
            if let Some(marker) = marker(level) {
                left.push((Style::Dim, g.dot.into()));
                left.push(marker);
            }
            let mut right: Runs = vec![(
                Style::Plain,
                if level >= 2 { "PQC records " } else { "PQC " }.into(),
            )];
            if level >= 1 {
                right.push((Style::Plain, format!("{}/{}", number(s.pqc_records), number(s.records))));
                right.push((Style::Dim, g.dot.into()));
            }
            right.push((Style::Pqc, percent.clone()));
            let mut rule = Rule::new(g, g.top, fw);
            if rule.title(1, left) && rule.title_before(fw.saturating_sub(5), right) {
                return rule.line();
            }
        }
        if let Some(marker) = marker(0) {
            let mut rule = Rule::new(g, g.top, fw);
            if rule.title(1, vec![(style, mode.into()), (Style::Dim, g.dot.into()), marker]) {
                return rule.line();
            }
        }
        let mut rule = Rule::new(g, g.top, fw);
        rule.title(1, vec![(style, mode.into())]);
        rule.line()
    }

    // Plot one cumulative share per refresh. Blank columns precede the first
    // observation, so the plot never invents a zero before the capture starts.
    fn chart_lines(&self, width: usize, height: usize, g: &Glyphs) -> Vec<Line> {
        let cols = width.saturating_sub(7).clamp(1, HISTORY);
        let mut grid = vec![vec![' '; cols]; height];
        let mut previous: Option<usize> = None;
        let len = cols.min(self.history.len());
        let visible = self.history.iter().skip(self.history.len() - len);
        for (i, &fraction) in visible.enumerate() {
            let x = cols - len + i;
            let distance = 1.0 - fraction;
            let y = (distance * (height - 1) as f64).round() as usize;
            if let Some(prev) = previous {
                if prev.abs_diff(y) > 1 {
                    for row in &mut grid[prev.min(y) + 1..prev.max(y)] {
                        row[x] = g.plot[4];
                    }
                }
                grid[y][x] = if prev > y {
                    g.plot[1]
                } else if prev < y {
                    g.plot[2]
                } else {
                    g.plot[3]
                };
                // A step trace turns at the old level and again at the new one.
                if let Some([rise_from, rise_to, fall_from, fall_to]) = g.corners
                    && prev != y
                {
                    let (from, to) = if prev > y { (rise_from, rise_to) } else { (fall_from, fall_to) };
                    grid[prev][x] = from;
                    grid[y][x] = to;
                }
            } else {
                grid[y][x] = g.plot[0];
            }
            if x == cols - 1 {
                grid[y][x] = g.plot[0];
            }
            previous = Some(y);
        }
        // Name the plot in its top row, where the trace leaves room.
        let caption: Vec<char> = "PQC share of records over time".chars().collect();
        let caption = if cols > caption.len() + 8 { caption } else { Vec::new() };
        grid.into_iter()
            .enumerate()
            .map(|(y, row)| {
                let tick = if y == 0 || y == height - 1 || y == height / 2 {
                    format!("{}%", 100 - 100 * y / (height - 1))
                } else {
                    String::new()
                };
                let mut line = Line::of(Style::Dim, format!("{tick:>4} {} ", g.edge));
                if self.history.is_empty() && y == height / 2 {
                    return line.add(Style::Dim, fit("Waiting for protocol records", cols));
                }
                let cells = (0..cols).map(|x| {
                    if row[x] != ' ' {
                        (row[x], Style::Pqc)
                    } else if y == 0 && x < caption.len() {
                        (caption[x], Style::Dim)
                    } else if let Some(rain) = g.rain {
                        rain_cell(rain, x, y, height, self.tick)
                    } else {
                        (if x % 8 == 0 { g.plot[5] } else { ' ' }, Style::Dim)
                    }
                });
                line.0.extend(joined(cells.collect()).0);
                line
            })
            .collect()
    }

    /// The border above the table names its columns.
    fn columns_rule(&self, cols: Columns, fw: usize, g: &Glyphs) -> Line {
        let mut rule = Rule::new(g, g.middle, fw);
        let title = |text: &str| vec![(Style::Title, text.to_string())];
        rule.title(1, title("LAYER"));
        if cols.offered {
            rule.title_before(cols.offered_end(), title("OFFERED"));
        }
        // Center the title over the bar, the share and the count.
        let span = if cols.bar { BAR } else { 0 } + PERCENT + USED;
        rule.title(cols.offered_end() + (span - 10).div_ceil(2), title("PQC IN USE"));
        if cols.name > 0 {
            let room = cols.algorithm_width();
            let name = ["TOP ALGORITHM", "ALGORITHM"]
                .into_iter()
                .find(|name| name.len() <= room)
                .unwrap_or("");
            rule.title(cols.algorithm_start(), title(name));
        }
        rule.line()
    }

    fn label(text: &str, heading: bool, highlight: bool, cursor: bool, g: &Glyphs) -> Line {
        let pointer = if cursor { g.pointer } else { ' ' };
        let indent = if heading { "" } else { "  " };
        let style = match (highlight, heading) {
            (true, _) => Style::Title,
            (false, true) => Style::Bold,
            (false, false) => Style::Plain,
        };
        Line::of(Style::Title, format!("{pointer}{indent}")).add(style, text)
    }

    /// One row of measures: offers, the share in use and the leading PQC algorithm.
    fn measure_row(
        cols: Columns,
        label: Line,
        offered: Option<(u64, u64)>,
        used: (u64, u64),
        algorithm: Line,
        g: &Glyphs,
    ) -> Line {
        let mut line = fitted(label, LABEL);
        if cols.offered {
            let (style, text) = match offered {
                Some((_, 0)) => (Style::Dim, "-".to_string()),
                Some((part, all)) => (if part > 0 { Style::Good } else { Style::Plain }, ratio((part, all))),
                None => (Style::Plain, String::new()),
            };
            line = line.add(style, format!("{text:>w$}", w = OFFERED));
        }
        let (part, all) = used;
        if cols.bar {
            let filled = if all == 0 {
                0
            } else {
                ((part as f64 / all as f64) * BAR_WIDTH as f64).round() as usize
            };
            line = line
                .add(Style::Plain, " ")
                .add(Style::Good, g.full.to_string().repeat(filled))
                .add(Style::Dim, g.empty.to_string().repeat(BAR_WIDTH - filled));
        }
        line = line
            .add(
                if part > 0 { Style::Good } else { Style::Plain },
                format!("{:>w$}", share(part, all), w = PERCENT),
            )
            .add(Style::Plain, format!("{:>w$}", ratio(used), w = USED));
        if cols.name > 0 {
            line = line.add(Style::Plain, " ");
            line.0.extend(fitted(algorithm, cols.algorithm_width()).0);
        }
        line
    }

    /// A layer without PQC measures: the label, then a sentence.
    fn text_row(label: Line, text: Line) -> Line {
        let mut line = fitted(label, LABEL);
        line.0.extend(text.0);
        line
    }

    // Names are sorted by frequency. The count belongs to the one name shown.
    // The detail rows (d) list every observed algorithm.
    fn top_algorithm(m: &Observation, cols: Columns, g: &Glyphs) -> Line {
        if m.used.1 == 0 || cols.name < 2 {
            return Line::default();
        }
        // A mark, the name and its count, right-aligned at the edge of the
        // count column. A long name may use the padding of a short count.
        let area = cols.algorithm_width();
        let named = |mark: char, style: Style, name: &str, n: Option<u64>| {
            let count = n.map(|n| {
                let text = n.to_string();
                if text.len() <= COUNT { text } else { compact(n) }
            });
            let room = area - 1 - count.as_ref().map_or(0, |count| count.len() + 1);
            let name = clip(name, room);
            let gap = area - 1 - name.chars().count() - count.as_ref().map_or(0, String::len);
            let line = Line::of(style, format!("{mark}{name}")).add(Style::Plain, " ".repeat(gap));
            match count {
                Some(count) => line.add(if style == Style::Dim { Style::Dim } else { Style::Plain }, count),
                None => line,
            }
        };
        if let Some((name, n, _)) = m.names.iter().find(|(_, _, tag)| *tag == Tag::Pqc) {
            named(g.marks.0, Style::Pqc, name, Some(*n))
        } else if m.names.iter().any(|(_, _, tag)| *tag == Tag::Unlisted) || m.used.0 > 0 {
            named(g.marks.2, Style::Warn, "Unlisted", None)
        } else if let Some((name, n, _)) = m.names.iter().find(|(_, _, tag)| *tag == Tag::Classical) {
            // The classical algorithm that PQC should replace.
            named(g.marks.1, Style::Warn, name, Some(*n))
        } else {
            named(g.marks.1, Style::Dim, "No PQC", Some(0))
        }
    }

    /// The algorithms of the selected row, each with its share and count in
    /// the columns of the row above.
    fn detail_lines(&self, inner: usize, cols: Columns) -> Vec<Line> {
        if !self.detail {
            return Vec::new();
        }
        match self.list {
            List::Row => {}
            List::Groups => return self.group_lines(inner),
            List::Sovereign => return self.sovereign_lines(inner),
        }
        let Some(m) = self.selected() else {
            return Vec::new();
        };
        if m.names.is_empty() {
            return vec![Line::of(Style::Dim, "     No algorithms observed yet")];
        }
        let rest = &m.names[self.offset.min(m.names.len() - 1)..];
        let more = rest.len() > DETAIL_ROWS;
        let shown = if more { DETAIL_ROWS - 1 } else { rest.len() };
        let name_width = cols.offered_end() + if cols.bar { BAR } else { 0 };
        let mut lines: Vec<Line> = rest[..shown]
            .iter()
            .map(|(name, count, tag)| {
                let (style, label) = tag.text();
                let left = Line::of(Style::Plain, "     ")
                    .add(style, label)
                    .add(Style::Plain, format!(" {name}"));
                let right = format!(
                    "{:>PERCENT$}{:>USED$}",
                    share(*count, m.used.1),
                    ratio((*count, m.used.1))
                );
                let (style, priority) = priority(self.listed, name);
                let line = fitted(left, name_width).add(Style::Plain, right).add(style, format!("  {priority}"));
                fitted(line, inner)
            })
            .collect();
        if more {
            lines.push(Line::of(
                Style::Dim,
                format!("     +{} more, press . to scroll", rest.len() - shown),
            ));
        }
        lines
    }

    /// The traditional algorithms in use, one line for each priority, and what PQSee does not check.
    fn group_lines(&self, inner: usize) -> Vec<Line> {
        let title = Line::of(Style::Title, "     ALGORITHMS SEEN IN ALL ROWS");
        let groups = GROUPS
            .iter()
            .zip(&self.sample.groups)
            .filter(|(_, group)| !group.is_empty())
            .map(|(&(priority, label), group)| {
                let names: Vec<String> = group
                    .iter()
                    .map(|&(name, n)| if n == 0 { name.to_string() } else { format!("{name} {}", compact(n)) })
                    .collect();
                let line = Line::of(group_style(priority), format!("     {label:<16}")).add(Style::Plain, names.join(" · "));
                fitted(line, inner)
            });
        let mut lines: Vec<Line> = std::iter::once(fitted(title, inner)).chain(groups).collect();
        if lines.len() == 1 {
            lines.push(Line::of(Style::Dim, "     No classical algorithms observed yet"));
        }
        // --extended reads the key exchanges of IKEv2 and WireGuard.
        let vpn = if self.extended { "VPNs other than IKEv2 and WireGuard" } else { "VPN key exchanges" };
        lines.push(fitted(Line::of(Style::Dim, format!("     Not checked: {vpn}, pairing-based cryptography")), inner));
        lines
    }

    /// The sovereign PQC in use: a title, then one line for each algorithm.
    fn sovereign_lines(&self, inner: usize) -> Vec<Line> {
        let (counts, seen) = &self.sample.sovereign;
        let title = format!("     SOVEREIGN PQC {} of {} in the catalog", counts.used, counts.total);
        let mut lines = vec![fitted(Line::of(Style::Alert, title), inner)];
        if seen.is_empty() {
            lines.push(Line::of(Style::Dim, "     None seen yet"));
            return lines;
        }
        let rest = &seen[self.offset.min(seen.len() - 1)..];
        let room = DETAIL_ROWS - 1;
        let more = rest.len() > room;
        let shown = if more { room - 1 } else { rest.len() };
        for found in &rest[..shown] {
            let kind = components::TYPES.iter().find(|(kind, _)| *kind == found.kind).map_or(found.kind, |(_, label)| label);
            let records = match found.records {
                0 => "key share".to_string(),
                1 => "1 record".to_string(),
                n => format!("{n} records"),
            };
            let line = Line::of(Style::Plain, "     ")
                .add(Style::Alert, found.name)
                .add(Style::Dim, format!("  {} · {kind} · {records}", found.origin));
            lines.push(fitted(line, inner));
        }
        if more {
            lines.push(Line::of(Style::Dim, format!("     +{} more, press . to scroll", rest.len() - shown)));
        }
        lines
    }

    fn wire_line(&self, event: &Event, inner: usize) -> Line {
        let field = match event.source {
            Source::TlsKeyShare { quic: true } => "QUIC",
            Source::TlsKeyShare { quic: false } => "TLS",
            Source::SshKexInit => "SSH",
            Source::CertSignature => "X.509",
            Source::DnsSignature => "RRSIG",
        };
        let side = if event.client { "client" } else { "server" };
        let name = event
            .name
            .split_once(" (")
            .map_or(event.name.as_str(), |(short, _)| short);
        let hex = event
            .bytes
            .iter()
            .take(4)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut left = Line::of(Style::Dim, format!("   {field:<5} {side} ")).add(event.tag.text().0, name);
        if let Some(destination) = &event.destination {
            left = left.add(Style::Info, format!("  {}", self.masked(destination)));
        }
        fitted(left, inner.saturating_sub(12)).add(Style::Plain, format!(" {hex:<11}"))
    }

    /// The four layers with their measures, then any detail and header rows.
    fn table(&self, inner: usize, cols: Columns, mut room: usize, mut extra: usize, g: &Glyphs) -> Vec<Line> {
        let mut lines = Vec::new();
        let mut detail = self.detail_lines(inner, cols).into_iter();
        let traffic = &self.sample.traffic;
        let c = &traffic.counters;
        for (n, name, _) in LAYERS {
            // INTERNET shares the row of LINK: its IP packets and rate repeat the frames and bit rate.
            if n == INTERNET {
                continue;
            }
            let highlight = self.layer == Some(n);
            let cursor = highlight && n != APPLICATION;
            let label = Self::label(if n == LINK { "INTERNET + LINK" } else { name }, true, highlight, cursor, g);
            let row = match n {
                APPLICATION => {
                    let caption = ["TLS + SSH key exchanges", "key exchanges"]
                        .into_iter()
                        .find(|text| text.len() <= cols.algorithm_width())
                        .unwrap_or("");
                    Self::measure_row(
                        cols,
                        label,
                        Some(self.sample.client_offers),
                        self.sample.application_kex,
                        Line::of(Style::Dim, caption),
                        g,
                    )
                }
                TRANSPORT => match self.measures(TRANSPORT).next() {
                    Some(quic) => {
                        let label = Self::label("TRANSPORT (QUIC)", true, highlight, cursor, g);
                        Self::measure_row(cols, label, quic.offer, quic.used, Self::top_algorithm(quic, cols, g), g)
                    }
                    None => Self::text_row(label, Line::of(Style::Dim, "QUIC needs --extended")),
                },
                _ => {
                    let d = g.dot;
                    // Wi-Fi or Ethernet as the system reports it, else the frame format.
                    let medium = self.link.medium.map_or_else(|| link_name(traffic.linktype), |medium| medium.name());
                    let max = self.link.bits.map(|bits| format!(" of {} link", rate_text(bits as f64))).unwrap_or_default();
                    let rate = &self.sample.rate;
                    let idle = c.packets == 0;
                    let frames = if idle { "Idle".to_string() } else { format!("{} frames", frame_count(c.packets)) };
                    let short = if idle { "Idle".to_string() } else { format!("{} frames", compact(c.packets)) };
                    // Fixed columns, so that the numbers stay in place as they grow:
                    // up to 99,999,999 frames, 999.9 GB and 999.9 Mbit/s.
                    let text = [
                        format!(
                            "{medium:<KIND_COL$}{d}{frames:>COUNT_COL$}{d}{:>BYTES_COL$}{d}{rate:>RATE_COL$}{max}", bytes_text(c.bytes)),
                            format!("{medium}{d}{short}{d}{rate}"),
                            format!("{medium} {rate}"),
                        ]
                        .into_iter()
                        .find(|text| LABEL + text.chars().count() <= inner)
                        .unwrap_or_else(|| medium.to_string());
                    Self::text_row(label, Line::of(Style::Plain, text))
                }
            };
            lines.push(boxed(g, vec![(row, inner)]));
            let mut details = |lines: &mut Vec<Line>, extra: &mut usize| {
                for line in detail.by_ref().take(*extra) {
                    lines.push(boxed(g, vec![(line, inner)]));
                    *extra -= 1;
                }
            };
            if n == APPLICATION {
                for (i, m) in self.measures(APPLICATION).enumerate() {
                    if room == 0 {
                        break;
                    }
                    room -= 1;
                    let cursor = highlight && self.measure == i;
                    let label = Self::label(m.title, false, cursor, cursor, g);
                    let algorithm = Self::top_algorithm(m, cols, g);
                    lines.push(boxed(g, vec![(Self::measure_row(cols, label, m.offer, m.used, algorithm, g), inner)]));
                    if cursor {
                        details(&mut lines, &mut extra);
                    }
                }
            } else if cursor {
                details(&mut lines, &mut extra);
            }
            if self.hex {
                let shown = |layer: u8| layer == n || (n == LINK && layer == INTERNET);
                for event in self.sample.wire.iter().filter(|e| shown(e.source.layer())).take(extra) {
                    lines.push(boxed(g, vec![(self.wire_line(event, inner), inner)]));
                    extra -= 1;
                }
            }
        }
        for row in self.host_rows(g) {
            lines.push(boxed(g, vec![(row, inner)]));
        }
        lines
    }

    /// The rows below the layers: the --cidr filter, then the machine.
    fn host_rows(&self, g: &Glyphs) -> Vec<Line> {
        let mut rows = self.filter_row(g).into_iter().collect::<Vec<_>>();
        rows.extend(self.machine_rows(g));
        rows
    }

    /// With --cidr: the networks whose packets are parsed, and the packets
    /// skipped. Many networks give way to their number.
    fn filter_row(&self, g: &Glyphs) -> Option<Line> {
        if self.only.is_empty() {
            return None;
        }
        let d = g.dot;
        let skipped = format!("{d}{} packets outside skipped", frame_count(self.sample.traffic.counters.outside));
        let count = self.only.split(", ").count();
        let networks = if LABEL + self.only.chars().count() + skipped.chars().count() <= MAX_WIDTH - 4 {
            self.only.clone()
        } else {
            format!("{count} networks")
        };
        let label = Self::label("CIDR FILTER", true, false, false, g);
        Some(Self::text_row(label, Line::of(Style::Plain, networks).add(Style::Dim, skipped)))
    }

    /// The machine below the layers, in fixed columns: the kernel and CPU
    /// model first. Without a community report, a faded hint follows that the
    /// ASN and city come only with -c. A contribution adds the ASN and city its
    /// report sends; the OS is in the kernel, and the link speed in the row
    /// above. A field the report leaves blank shows as "-".
    fn machine_rows(&self, g: &Glyphs) -> Vec<Line> {
        use crate::capture::Host;
        // The kernel ends where the frame count ends, and the ASN where the bytes end.
        const KERNEL: usize = SYSTEM_COL;
        const ASN: usize = BYTES_COL;
        // "Apple M4 Pro"; a longer model moves the hint, which is cut first.
        const MODEL: usize = 12;
        let col = |text: &str, width: usize| format!("{:<width$}", if text.is_empty() { "-" } else { text });
        let d = g.dot;
        match &self.host {
            None => Vec::new(),
            Some(Host::Local { kernel, model }) => {
                let label = Self::label("HOST", true, false, false, g);
                let machine = format!("{}{d}{}", col(kernel, KERNEL), col(model, MODEL));
                // A long CPU model leaves room for the short hint only.
                let room = (MAX_WIDTH - 4 - LABEL).saturating_sub(machine.chars().count());
                let hint = ["ASN and city level location only with -c", "ASN and city only with -c"]
                    .into_iter()
                    .find(|hint| d.chars().count() + hint.len() <= room)
                    .unwrap_or("ASN and city only with -c");
                vec![Self::text_row(label, Line::of(Style::Plain, machine).add(Style::Dim, format!("{d}{hint}")))]
            }
            Some(Host::Reported { report, model }) => {
                let text = format!("{}{d}{}{d}{}{d}{}", col(&report.kernel, KERNEL), col(model, MODEL), col(&report.asn, ASN), col(&report.location, 0));
                vec![Self::text_row(Self::label("REPORT SENDS", true, false, false, g), Line::of(Style::Plain, text))]
            }
        }
    }

    /// The most recent events, newest first: time, server, type and algorithm.
    fn event_lines(&self, rows: usize, width: usize) -> Vec<Line> {
        let count = rows.min(MAX_EVENTS);
        // The newest event comes first.
        let mut events = self.sample.events.iter().take(count);
        // Keep room for X25519+ML-KEM-768 on compact screens whenever the types allow it.
        let type_width = events
            .clone()
            .map(|event| self.names.lookup(event.name).0.len())
            .max()
            .unwrap_or(0)
            .max(width.saturating_sub(30).clamp(10, 12));
        // The server follows the time, in a column as wide as the longest
        // server shown, while the algorithms shown keep their full names.
        let longest = events
            .clone()
            .filter_map(|event| event.destination.as_ref().map(|d| self.masked(d).chars().count()))
            .max()
            .unwrap_or(0);
        let algorithm = events
            .clone()
            .map(|event| match self.names.lookup(event.name).1 {
                ("-", pqc) => pqc.len(),
                (classical, pqc) => classical.len() + 3 + pqc.len(),
            })
            .max()
            .unwrap_or(0)
            .min(19);
        let site_width = longest.min(width.saturating_sub(10 + type_width + algorithm + 2));
        let site_width = if site_width >= 10 { site_width } else { 0 };
        let site_room = if site_width > 0 { site_width + 2 } else { 0 };
        let name_width = width.saturating_sub(10 + type_width + site_room);
        let zone = jiff::tz::TimeZone::system();
        let mut lines = Vec::with_capacity(rows);
        for i in 0..rows {
            let Some(event) = events.next() else {
                let placeholder = if i == 0 && self.sample.events.is_empty() { "Waiting for PQC use" } else { "" };
                lines.push(Line::of(Style::Dim, placeholder));
                continue;
            };
            let time = event
                .time
                .map(|ts| ts.to_zoned(zone.clone()).strftime("%H:%M:%S").to_string())
                .unwrap_or_else(|| "--:--:--".into());
            let (kind, (classical, pqc)) = self.names.lookup(event.name);
            let prefix = if classical == "-" {
                String::new()
            } else if classical.len() + pqc.len() + 3 <= name_width {
                format!("{classical} + ")
            } else {
                format!("{classical}+")
            };
            let room = name_width.saturating_sub(prefix.len());
            let name = if pqc.len() > room {
                format!("{}~", fit(pqc, room.saturating_sub(1)))
            } else {
                pqc.to_string()
            };
            let mut line = Line::of(Style::Dim, format!("{time} "));
            if site_width > 0 {
                let site = event.destination.as_ref().map(|d| clip_host(&self.masked(d), site_width)).unwrap_or_default();
                line = line.add(Style::Info, format!("{site:<site_width$}  "));
            }
            let line = line
                .add(Style::Bold, format!("{kind:<type_width$} "))
                .add(Style::Plain, prefix)
                .add(if i == 0 { Style::Pqc } else { Style::Good }, name);
            lines.push(line);
        }
        lines
    }

    /// The traditional algorithms in use by transition priority and the sovereign PQC. Below a rule, when
    /// there is room: the PQC identifiers seen, as KEMs and signatures or in all six kinds, with a total.
    fn catalog_lines(&self, rows: usize, g: &Glyphs) -> Vec<Line> {
        // The counts end at the panel's edge, so a total of four digits moves them left.
        let row = |label: &str, counts: CatalogCounts| {
            let total = format!(" of {:>3}", counts.total);
            let used = CATALOG.saturating_sub(label.len() + total.len());
            Line::of(Style::Plain, label)
                .add(if counts.used == 0 { Style::Dim } else { Style::Good }, format!("{:>used$}", counts.used))
                .add(Style::Dim, total)
        };
        let mut lines: Vec<Line> = GROUPS
            .iter()
            .zip(&self.sample.groups)
            .map(|(&(priority, label), group)| {
                let style = if group.is_empty() { Style::Dim } else { group_style(priority) };
                Line::of(style, format!("{label}{:>1$}", group.len(), CATALOG - label.len()))
            })
            .collect();
        // The sovereign row stays when the panel is short.
        lines.truncate(rows.saturating_sub(1));
        // A sovereign PQC algorithm in use turns its row bold orange.
        let sovereign = self.sample.sovereign.0;
        lines.push(if sovereign.used == 0 {
            row("Sovereign PQC", sovereign)
        } else {
            Line::of(Style::Alert, format!("{:<13}{:>3} of {:>3}", "Sovereign PQC", sovereign.used, sovereign.total))
        });
        let sum = |suffix: &str| {
            let mut sum = CatalogCounts::default();
            for (_, part) in self.sample.catalog.iter().filter(|(kind, _)| kind.ends_with(suffix)) {
                sum.total += part.total;
                sum.used += part.used;
            }
            sum
        };
        let room = rows.saturating_sub(lines.len());
        if room >= 3 {
            lines.push(Line::of(Style::Dim, g.rule.repeat(CATALOG)));
            if room > self.sample.catalog.len() {
                for (kind, label) in components::TYPES {
                    if let Some(&counts) = self.sample.catalog.get(kind) {
                        lines.push(row(label, counts));
                    }
                }
            } else {
                lines.push(row("All KEMs", sum("kem")));
                lines.push(row("All sigs.", sum("signature")));
            }
            // Total is also in the key line.
            if lines.len() < rows {
                lines.push(row("Total PQC", sum("")));
            }
        }
        lines.resize_with(rows, Line::default);
        lines
    }

    fn help_entries(g: &Glyphs) -> [(&str, &'static str); 15] {
        [
            (g.arrows.0, "move the cursor"),
            ("1-4", "jump to a layer"),
            (g.arrows.1, "previous/next layer"),
            ("d", "row, priority, sovereign"),
            (", .", "scroll that list"),
            ("h", "wire header bytes"),
            ("t", "upgrade targets"),
            ("r", "mask server names"),
            ("v", "classic/NEON/MATRIX"),
            ("c", "show/hide chart"),
            ("p", "freeze/resume view"),
            ("+ -", "refresh rate"),
            ("s", "save a snapshot"),
            ("Esc", "back; Tab resets"),
            ("q", "finish and save"),
        ]
    }

    fn help_columns(inner: usize) -> usize {
        ((inner + 2) / 26).max(1)
    }

    fn help_rows(inner: usize) -> usize {
        Self::help_entries(&UTF8).len().div_ceil(Self::help_columns(inner))
    }

    // Column by column, so related keys stay together.
    fn help_lines(&self, inner: usize, g: &Glyphs) -> Vec<Line> {
        let columns = Self::help_columns(inner);
        let rows = Self::help_rows(inner);
        let width = (inner + 2) / columns;
        let entries = Self::help_entries(g);
        (0..rows)
            .map(|r| {
                let mut line = Line::default();
                for c in 0..columns {
                    if let Some((key, action)) = entries.get(c * rows + r) {
                        let cell = Line::of(Style::Title, format!("{key:<5} ")).add(Style::Plain, *action);
                        line.0.extend(fitted(cell, width).0);
                    }
                }
                line
            })
            .collect()
    }

    /// One line of keys below the frame, with the catalog total or a notice.
    /// The glyphs of the current theme. A terminal without Unicode gets ASCII.
    fn glyphs(&self, unicode: bool) -> &'static Glyphs {
        match (unicode, self.theme) {
            (false, _) => &ASCII,
            (true, Theme::Neon) => &NEON,
            (true, Theme::Matrix) => &MATRIX,
            (true, Theme::Classic) => &UTF8,
        }
    }

    /// The colors of the current theme.
    fn palette(&self) -> Palette {
        if self.theme == Theme::Matrix { Palette::Matrix } else { Palette::Classic }
    }

    /// A server name or address, or a stable stand-in when servers are masked.
    fn masked(&self, destination: &str) -> String {
        if !self.redact {
            return destination.to_string();
        }
        super::stand_in(destination)
    }

    /// The key exchanges by server, with who should upgrade: the server when
    /// the client offered PQC, the client when it offered none.
    fn target_lines(&self, rows: usize, width: usize) -> Vec<Line> {
        let client = if width >= 64 { CLIENT } else { 0 };
        let wide = if width >= 90 { PRIORITY } else { 0 };
        let destination = width.saturating_sub(PROTOCOL + client + CHOICE + wide + ACTION + COUNT + 1).max(1);
        let mut lines = Vec::with_capacity(rows);
        let mut header = Line::of(Style::Dim, fit("SERVER", destination)).add(Style::Dim, fit(" PROTO", PROTOCOL));
        if client > 0 {
            header = header.add(Style::Dim, fit(" CLIENT OFFERED", client));
        }
        header = header.add(Style::Dim, fit(" SERVER CHOSE", CHOICE));
        if wide > 0 {
            header = header.add(Style::Dim, fit(" PRIORITY", wide));
        }
        header = header
            .add(Style::Dim, fit(" UPGRADE", ACTION))
            .add(Style::Dim, format!(" {:>COUNT$}", "COUNT"));
        lines.push(header);
        if self.sample.targets.is_empty() {
            lines.push(Line::of(Style::Dim, "Waiting for TLS, QUIC or SSH key exchanges"));
        }
        for target in &self.sample.targets {
            if lines.len() >= rows {
                break;
            }
            let key = &target.key;
            let mut line = Line::of(Style::Plain, fit(&clip_host(&self.masked(&key.destination), destination), destination))
                .add(Style::Plain, format!(" {:<w$}", key.protocol, w = PROTOCOL - 1));
            if client > 0 {
                let (style, text) = match key.offered {
                    Some(Some(name)) => (Style::Pqc, name),
                    Some(None) => (Style::Warn, "no PQC"),
                    None => (Style::Dim, "-"),
                };
                line = line.add(style, format!(" {}", fit(&clip(text, client - 1), client - 1)));
            }
            let chose = if key.pqc { Style::Pqc } else { Style::Warn };
            let (style, action) = match key.action() {
                Action::Server => (Style::Warn, "server"),
                Action::Client => (Style::Warn, "client"),
                Action::Unknown => (Style::Dim, "?"),
                Action::Ok => (Style::Good, "none"),
            };
            line = line
                .add(chose, format!(" {}", fit(&clip(&key.chosen, CHOICE - 1), CHOICE - 1)));
            if wide > 0 {
                let (style, text) = priority(self.listed, &key.chosen);
                line = line.add(style, format!(" {}", fit(text, wide - 1)));
            }
            line = line
                .add(style, format!(" {}", fit(action, ACTION - 1)))
                .add(Style::Plain, format!(" {:>COUNT$}", compact(target.records)));
            lines.push(line);
        }
        lines.resize_with(rows, Line::default);
        lines
    }

    fn controls(&self, width: usize, g: &Glyphs) -> Line {
        let total = format!("{}/{} Unique PQC Seen", self.sample.unique, self.sample.catalog_size);
        let mut status = self.notice.clone().unwrap_or(total);
        // The order on screen, with the rank in which keys give way to a narrow line.
        let keys = [
            (g.arrows.0, "select", 4),
            ("d", "details", 3),
            ("h", "hex", 6),
            ("c", "chart", 5),
            ("t", if self.targets { "events" } else { "targets" }, 2),
            ("p", if self.paused { "resume" } else { "pause" }, 1),
            ("s", "save", 7),
            ("?", if self.help { "close help" } else { "help" }, 0),
            ("q", "quit", 0),
        ];
        let size = |(key, action, _): &(&str, &str, u8)| key.chars().count() + 1 + action.len() + 2;
        if keys.iter().filter(|k| k.2 <= 1).map(size).sum::<usize>() + status.len() > width {
            status.clear();
        }
        // Each key counts two spaces after it; one is enough before the status.
        let mut room = (width + 1).saturating_sub(status.len());
        let mut shown = [false; 9];
        let mut ranked: Vec<usize> = (0..keys.len()).collect();
        ranked.sort_by_key(|&i| keys[i].2);
        for i in ranked {
            if size(&keys[i]) <= room {
                room -= size(&keys[i]);
                shown[i] = true;
            }
        }
        let mut line = Line::default();
        for (i, (key, action, _)) in keys.iter().enumerate().filter(|(i, _)| shown[*i]) {
            if i > 0 && line.len() > 0 {
                line = line.add(Style::Plain, "  ");
            }
            line = line.add(Style::Title, *key).add(Style::Plain, format!(" {action}"));
        }
        let gap = width.saturating_sub(line.len() + status.len());
        let style = if self.notice.is_some() { Style::Warn } else { Style::Title };
        line.add(Style::Plain, " ".repeat(gap)).add(style, status)
    }

    fn frame(&self, width: usize, rows: usize, g: &Glyphs) -> Vec<Line> {
        let fw = width.min(MAX_WIDTH);
        let inner = fw.saturating_sub(4);
        let cols = Columns::new(inner, self.extended);
        // Layer headings first, then their measures, the frame, the keys and
        // the column titles. Requested details come before the panels and the chart.
        let mut left = rows;
        // INTERNET and LINK share one row.
        take(&mut left, LAYERS.len() - 1 + self.host_rows(&ASCII).len());
        let shown = take(&mut left, self.measures(APPLICATION).count());
        let framed = take(&mut left, 2) == 2;
        let controls = framed && take(&mut left, 1) == 1;
        let columns = framed && take(&mut left, 1) == 1;
        let requested = self.detail_lines(inner, cols).len() + if self.hex { self.sample.wire.len() } else { 0 };
        let extra = take(&mut left, requested);
        let split = !self.help && fw >= SPLIT_MIN;
        let most = if self.help {
            Self::help_rows(inner)
        } else if self.targets {
            1 + self.sample.targets.len().clamp(1, TARGET_ROWS)
        } else if split {
            GROUPS.len() + 1 + 1 + self.sample.catalog.len() + 1
        } else {
            NARROW_EVENTS
        };
        let mut panel = 0;
        if framed && left >= 3 {
            left -= 1;
            panel = take(&mut left, if self.help { most } else { 2 });
        }
        let mut chart = 0;
        if framed && self.chart && left >= 3 {
            chart = take(&mut left, 3);
        }
        if panel > 0 {
            panel += take(&mut left, most.saturating_sub(panel));
        }
        while chart > 0 && chart + 2 <= CHART_MAX && left >= 2 {
            chart += 2;
            left -= 2;
        }

        let mut frame = Vec::with_capacity(rows);
        if framed {
            frame.push(self.status_rule(fw, g));
        }
        if chart > 0 {
            for line in self.chart_lines(inner, chart, g) {
                frame.push(boxed(g, vec![(line, inner)]));
            }
        }
        if columns {
            frame.push(self.columns_rule(cols, fw, g));
        }
        frame.extend(self.table(inner, cols, shown, extra, g));
        let events = inner.saturating_sub(CATALOG + 3);
        let divider = events + 3;
        if panel > 0 {
            let mut rule = Rule::new(g, g.middle, fw);
            let title = |text: &str| vec![(Style::Title, text.to_string())];
            if self.help {
                rule.title(1, title("KEYS"));
                rule.title_before(fw.saturating_sub(5), vec![(Style::Dim, "? closes".into())]);
                frame.push(rule.line());
                for line in self.help_lines(inner, g).into_iter().take(panel) {
                    frame.push(boxed(g, vec![(line, inner)]));
                }
            } else if self.targets {
                rule.title(1, title("UPGRADE TARGETS"));
                rule.title_before(fw.saturating_sub(5), vec![(Style::Dim, "t closes".into())]);
                frame.push(rule.line());
                for line in self.target_lines(panel, inner) {
                    frame.push(boxed(g, vec![(line, inner)]));
                }
            } else if split {
                rule.mark(divider, g.tee.0);
                rule.title(1, title("RECENT PQC EVENTS"));
                rule.title(divider + 1, title("Algorithms Seen"));
                frame.push(rule.line());
                let catalog = self.catalog_lines(panel, g);
                for (event, catalog) in self.event_lines(panel, events).into_iter().zip(catalog) {
                    frame.push(boxed(g, vec![(event, events), (catalog, CATALOG)]));
                }
            } else {
                rule.title(1, title("RECENT PQC EVENTS"));
                frame.push(rule.line());
                for line in self.event_lines(panel, inner) {
                    frame.push(boxed(g, vec![(line, inner)]));
                }
            }
        }
        if framed {
            let mut rule = Rule::new(g, g.bottom, fw);
            if split && panel > 0 && !self.help && !self.targets {
                rule.mark(divider, g.tee.1);
            }
            frame.push(rule.line());
        }
        if controls {
            frame.push(self.controls(fw, g));
        }
        let pad = (width - fw) / 2;
        let mut frame: Vec<Line> = frame
            .into_iter()
            .map(|line| {
                let mut centered = Line::of(Style::Plain, " ".repeat(pad));
                centered.0.extend(line.0);
                centered
            })
            .collect();
        frame.resize_with(rows, Line::default);
        frame
    }
}

/// A mixed 64-bit hash (SplitMix64) for the rain.
fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// One cell of the MATRIX rain at frame `tick`: one column in five carries a falling
/// stream with a bright head and a dim tail; the rest stay dark.
fn rain_cell(rain: &[char], x: usize, y: usize, height: usize, tick: u64) -> (char, Style) {
    let seed = mix(x as u64);
    if !seed.is_multiple_of(5) {
        return (' ', Style::Dim);
    }
    let length = 3 + (seed >> 8) % 6;
    let speed = 1 + (seed >> 16) % 2;
    let cycle = height as u64 + length + 4 + (seed >> 24) % 9;
    let head = (tick * speed + (seed >> 32)) % cycle;
    let behind = head.wrapping_sub(y as u64);
    if behind >= length {
        return (' ', Style::Dim);
    }
    // The glyphs change as the stream passes, as in the film.
    let glyph = rain[(mix(seed ^ ((y as u64) << 20) ^ (head / 2)) % rain.len() as u64) as usize];
    (glyph, if behind == 0 { Style::Good } else { Style::Dim })
}

fn draw(frame: &[Line], width: usize, palette: Option<Palette>) {
    // A final newline would scroll the stack one row above the center.
    let mut out = String::from("\x1b[H");
    // MATRIX paints every row black, also where no text falls.
    let clear = if palette == Some(Palette::Matrix) { "\x1b[40m\x1b[2K\x1b[0m" } else { "\x1b[2K" };
    for (i, line) in frame.iter().enumerate() {
        if i != 0 {
            out.push_str("\r\n");
        }
        out.push_str(clear);
        out.push_str(&line.paint(width, palette));
    }
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(out.as_bytes());
    let _ = stderr.flush();
}

/// Replaces the snapshot. Often run as root, so it never writes through a link
/// that someone else left in the folder.
fn save_snapshot(path: &Path, text: &str) -> std::io::Result<()> {
    if path.symlink_metadata().is_ok() {
        std::fs::remove_file(path)?;
    }
    std::fs::File::create_new(path)?.write_all(text.as_bytes())
}

pub(super) fn run(stats: &LiveStats, stopped: &AtomicBool, keys: Receiver<Key>) {
    let mut view = Dashboard::new(stats);
    let unicode = utf8();
    let mut size = None;
    let mut deadline = Instant::now();
    // The MATRIX rain falls between refreshes, at about eight frames a second.
    let mut rain = Instant::now();
    while !stopped.load(Ordering::Relaxed) {
        let mut dirty = false;
        let mut snapshot = false;
        while let Ok(key) = keys.try_recv() {
            if key == Key::Quit {
                super::super::live::request_stop();
                return;
            }
            if key == Key::Snapshot {
                snapshot = true;
            }
            view.key(key);
            stats.redact.store(view.redact, Ordering::Relaxed);
            if matches!(key, Key::Pause | Key::Faster | Key::Slower) {
                deadline = Instant::now();
            }
            dirty = true;
        }
        let current = terminal_size().unwrap_or((DEFAULT_WIDTH + 1, 32));
        let falling = view.theme == Theme::Matrix && Instant::now() >= rain;
        if dirty || falling || size != Some(current) || (!view.paused && Instant::now() >= deadline) {
            if view.theme == Theme::Matrix {
                view.tick = view.tick.wrapping_add(1);
                rain = Instant::now() + Duration::from_millis(125);
            }
            if !view.paused && Instant::now() >= deadline {
                view.refresh_sample(stats);
                if !dirty {
                    view.notice = None;
                }
                deadline = Instant::now() + Duration::from_secs_f64(view.refresh);
            }
            let (width, rows) = (current.0.saturating_sub(1), current.1);
            let g = view.glyphs(unicode);
            let mut frame = view.frame(width, rows, g);
            if snapshot {
                let mut text = String::new();
                for line in &frame {
                    text.push_str(line.render(width, false).trim_end());
                    text.push('\n');
                }
                view.notice = Some(
                    match save_snapshot(Path::new("pqsee-live-snapshot.txt"), &text) {
                        Ok(()) => "Saved pqsee-live-snapshot.txt",
                        Err(_) => "Could not save snapshot",
                    }
                    .into(),
                );
                frame = view.frame(width, rows, g);
            }
            let screen = lock(&SCREEN);
            if !screen.alt {
                return;
            }
            draw(&frame, width, screen.color.then(|| view.palette()));
            size = Some(current);
        }
        thread::sleep(Duration::from_millis(40));
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{counters, fill, stats};
    use super::*;

    fn screen(view: &Dashboard, columns: usize, rows: usize) -> Vec<String> {
        let width = columns - 1;
        let frame = view.frame(width, rows, &UTF8);
        assert_eq!(frame.len(), rows);
        frame
            .into_iter()
            .map(|line| {
                assert!(line.len() <= width, "{}", line.render(200, false));
                line.render(width, false)
            })
            .collect()
    }

    fn row<'a>(lines: &'a [String], text: &str) -> &'a str {
        lines
            .iter()
            .find(|line| line.contains(text))
            .unwrap_or_else(|| panic!("{text} in\n{}", lines.join("\n")))
    }

    fn filled(extended: bool) -> Dashboard {
        let mut stats = stats(extended);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        fill(&stats);
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        view
    }

    #[test]
    fn dashboard_fits_one_80_by_24_terminal_in_reading_order() {
        let mut view = filled(true);
        let lines = screen(&view, 80, 24);
        assert!(lines[0].starts_with(concat!("┏━ PQSee ", env!("CARGO_PKG_VERSION"))) && lines[0].ends_with("━┓"), "{}", lines[0]);
        assert!(lines[0].contains("LIVE test0") && lines[0].contains("PQC records 6/11 · 54.5%"));
        assert!(lines[1].contains("100% │ PQC share of records over time"));
        assert!(lines[2].ends_with("* ┃") && lines[3].contains("  0% │"));
        assert!(lines[4].starts_with("┣━ LAYER ━"), "{}", lines[4]);
        for title in ["OFFERED", "PQC IN USE", "TOP ALGORITHM"] {
            assert!(lines[4].contains(title), "{}", lines[4]);
        }
        for (line, start) in lines[5..16].iter().zip([
            "┃  APPLICATION",
            "┃    TLS key exchange",
            "┃    TLS 1.2 signature",
            "┃    X.509 signature",
            "┃    X.509 public key",
            "┃    SSH key exchange",
            "┃    SSH host key",
            "┃    DNSSEC RRSIG",
            "┃    DNSSEC DNSKEY",
            "┃  TRANSPORT (QUIC)",
            "┃  INTERNET + LINK",
        ]) {
            assert!(line.starts_with(start), "{line}");
            assert_eq!(line.chars().count(), 79);
            assert!(line.ends_with(" ┃"), "{line}");
        }
        assert!(lines[6].contains("1/2 ███░░░  50.0%       1/2 ✓X25519MLKEM768    1"), "{}", lines[6]);
        assert!(lines[5].contains("key exchanges"));
        assert!(lines[15].contains("INTERNET + LINK    Ethernet ·      4,200 frames ·   4.2 MB ·   0.0 kbit/s"), "{}", lines[15]);
        assert!(lines[16].starts_with("┣━ RECENT PQC EVENTS ━") && lines[16].contains("┳━ Algorithms Seen ━"), "{}", lines[16]);
        // The row that INTERNET gave up shows one more event.
        for (line, (event, catalog)) in lines[17..22].iter().zip([
            // The newest event comes first.
            ("Signature    MLDSA44", "Mitigate now          0"),
            ("Signature    ML-DSA-65", "Quickly               3"),
            ("Signature    MLDSA44", "After 2028            0"),
            ("Signature    ML-DSA-65", "Size not known        1"),
            ("Hybrid KEM   X25519 + ML-KEM-768", "Sovereign PQC  0 of 167"),
        ]) {
            assert!(line.contains(event) && line.contains(catalog), "{line}");
        }
        assert!(lines[22].starts_with("┗━") && lines[22].contains('┻') && lines[22].ends_with("━┛"));
        assert!(lines[23].starts_with("↑↓ select  d details") && lines[23].contains("q quit"), "{}", lines[23]);
        assert!(lines[23].ends_with("4/1299 Unique PQC Seen"), "{}", lines[23]);
        let divider = lines[16].chars().position(|c| c == '┳');
        for line in &lines[17..22] {
            assert_eq!(line.chars().skip(1).position(|c| c == '┃').map(|i| i + 1), divider, "{line}");
        }
        assert!(
            view.frame(79, 24, &ASCII)
                .iter()
                .all(|l| l.render(79, false).is_ascii())
        );
        view.key(Key::ToggleChart);
        let expanded = screen(&view, 80, 24);
        assert!(expanded[1].starts_with("┣━ LAYER") && expanded[2].contains("APPLICATION"));
        assert!(expanded[16..].iter().any(|line| line.contains("All KEMs       2 of 408")));
        assert!(row(&expanded, "Sovereign PQC").contains("0 of 167"));
        view.key(Key::ToggleChart);
        assert_eq!(screen(&view, 80, 24), lines);
        assert_eq!(view.history.len(), 1);
    }

    #[test]
    fn counts_align_in_their_columns_at_every_width() {
        let mut view = filled(true);
        view.sample.client_offers = (129, 139);
        for (i, n) in [114, 22, 5].into_iter().enumerate() {
            let m = &mut view.sample.measures[i].1;
            m.used = (n + 1, 139);
            m.names = vec![("X25519MLKEM768".into(), n, Tag::Pqc), ("Another".into(), 1, Tag::Pqc)];
        }
        for cols in [80, 100, 121, 180] {
            let lines = screen(&view, cols, 24);
            let app = row(&lines, "APPLICATION");
            assert!(app.contains("129/139"), "{app}");
            let used = app.find("129/139").unwrap();
            let rows: Vec<&String> = lines.iter().filter(|l| l.contains("X25519MLKEM768")).collect();
            assert_eq!(rows.len(), 3);
            let width = Columns::new((cols - 1).min(MAX_WIDTH) - 4, true).name;
            for (line, count) in rows.iter().zip(["114", "22", "5"]) {
                // The mark and the name, then the count at the right edge of its column.
                let gap = " ".repeat(width + 1 + COUNT - 1 - "X25519MLKEM768".len() - count.len());
                assert!(line.contains(&format!("✓X25519MLKEM768{gap}{count}")), "{line}");
                assert_eq!(line.chars().count(), app.chars().count());
            }
            assert!(row(&lines, "TLS key exchange").contains("115/139"));
            assert_eq!(row(&lines, "TLS key exchange").find("1/2"), Some(used + 4));
        }
    }

    #[test]
    fn quic_key_exchanges_show_their_server_at_once() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        let header = [0x11, 0xec, 0x04, 0x60];
        let share = |uid: &'static str, name: Option<&'static [u8]>, client: bool| {
            let server = Server { uid, name, address: "2001:db8::1".parse().unwrap(), port: 443, time: 1_700_000_010.5 };
            let wire = Wire { source: Source::TlsKeyShare { quic: true }, client, algorithm: Named::TlsGroup(0x11ec), name: "test", bytes: &header };
            stats.wire_to(wire, Some(server));
        };
        // The client key share names the server; only the server's choice is an event.
        share("C1", Some(b"www.example.org"), true);
        assert!(lock(&stats.counts).pqc_events.is_empty());
        share("C1", Some(b"www.example.org"), false);
        share("C2", None, false);
        let events = |stats: &LiveStats| -> Vec<(i64, String)> {
            lock(&stats.counts).pqc_events.iter().map(|e| (e.time.unwrap().as_second() - 1_700_000_000, e.destination.clone().unwrap())).collect()
        };
        assert_eq!(events(&stats), [(10, "[2001:db8::1]:443".to_string()), (10, "www.example.org:443".to_string())]);
        assert_eq!(lock(&stats.counts).wire[0].destination.as_deref(), Some("[2001:db8::1]:443"));
        // The record at the end of the connection adds no second event, and a
        // QUIC record without a key share event still adds its own.
        let record = |uid: &str, ts: i64| {
            stats.show(Kind::Ssl, &format!(r#"{{"ts":{},"uid":"{uid}","curve":"X25519MLKEM768","pqsee.transport":"quic","server_name":"www.example.org","id.resp_p":443}}"#, 1_700_000_000 + ts));
        };
        record("C1", 12);
        record("C2", 13);
        assert_eq!(events(&stats).len(), 2);
        record("C3", 14);
        record("C1", 15);
        assert_eq!(events(&stats).iter().map(|(t, _)| *t).collect::<Vec<_>>(), [15, 14, 10, 10]);
        // The panels show the server after the time, and the hexdump row names it.
        let mut view = Dashboard::new(&stats);
        view.hex = true;
        let lines = screen(&view, 100, 40).join("\n");
        assert!(lines.contains("[2001:db8::1]:443") && lines.contains("www.example.org:443"), "{lines}");
        assert!(lines.contains("QUIC  server X25519MLKEM768  [2001:db8::1]:443"), "{lines}");
    }

    #[test]
    fn events_fill_the_rows_beside_the_algorithms_seen() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        assert_eq!(GROUPS.len() + 1 + 1 + view.sample.catalog.len() + 1, MAX_EVENTS);
        for _ in 0..MAX_EVENTS + 5 {
            stats.show(Kind::Ssl, r#"{"curve":"X25519MLKEM768"}"#);
        }
        view.refresh_sample(&stats);
        let rows = |columns: usize| screen(&view, columns, 60).iter().filter(|l| l.contains("X25519 + ML-KEM-768") && l.contains("Hybrid KEM  ")).count();
        assert_eq!((rows(121), rows(SPLIT_MIN + 1), rows(SPLIT_MIN)), (MAX_EVENTS, MAX_EVENTS, NARROW_EVENTS));
        let lines = screen(&view, 121, 60);
        assert!(lines.iter().any(|l| l.contains("ML-KEM-768") && l.contains("Total PQC")), "{}", lines.join("\n"));
    }

    #[test]
    fn events_stay_newest_first_by_record_time() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        let at = |seconds: i64| stats.show(Kind::Ssl, &format!(r#"{{"ts":{},"curve":"X25519MLKEM768"}}"#, 1_700_000_000 + seconds));
        // Records arrive when connections end, not in the order they started.
        for seconds in [30, 10, 50, 20, 40, 60, 80, 70, 130, 90, 120, 100, 110] {
            at(seconds);
        }
        let times = |stats: &LiveStats| -> Vec<i64> {
            lock(&stats.counts).pqc_events.iter().map(|e| e.time.unwrap().as_second() - 1_700_000_000).collect()
        };
        assert_eq!(times(&stats), [130, 120, 110, 100, 90, 80, 70, 60, 50, 40, 30, 20, 10]);
        // An older record that arrives late does not displace newer events.
        at(5);
        assert_eq!(times(&stats), [130, 120, 110, 100, 90, 80, 70, 60, 50, 40, 30, 20, 10]);
        // One in between takes its place, and the oldest gives way.
        at(35);
        assert_eq!(times(&stats), [130, 120, 110, 100, 90, 80, 70, 60, 50, 40, 35, 30, 20]);
        let view = Dashboard::new(&stats);
        let lines = screen(&view, 80, 24);
        let first = lines.iter().position(|l| l.contains("RECENT PQC EVENTS")).unwrap() + 1;
        let shown: Vec<&str> = lines[first..first + 4].iter().map(|l| &l[4..12]).collect();
        let mut sorted = shown.clone();
        sorted.sort_by(|a, b| b.cmp(a));
        assert_eq!(shown, sorted, "{}", lines.join("\n"));
    }

    #[test]
    fn event_time_uses_record_timestamp_and_local_24_hour_clock() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        let zone = jiff::tz::TimeZone::system();
        let time = jiff::civil::date(2026, 12, 13).at(23, 7, 4, 0).to_zoned(zone).unwrap();
        stats.show(
            Kind::Ssl,
            &format!(
                r#"{{"ts":{}.25,"curve":"SecP384r1MLKEM1024"}}"#,
                time.timestamp().as_second()
            ),
        );
        stats.show(
            Kind::X509,
            &format!(
                r#"{{"ts":{},"certificate.sig_alg":"ML-DSA-65"}}"#,
                time.timestamp().as_second() + 1
            ),
        );
        let lines = screen(&Dashboard::new(&stats), 80, 24);
        // The newest event comes first.
        let first = lines.iter().position(|l| l.contains("23:07:05")).unwrap();
        assert!(lines[first].starts_with("┃ 23:07:05 Signature    ML-DSA-65"), "{}", lines[first]);
        assert!(lines[first + 1].starts_with("┃ 23:07:04 Hybrid KEM   P-384 + ML-KEM-1024"), "{}", lines[first + 1]);
        assert!(lines[first].ends_with("┃ Mitigate now          0 ┃"), "{}", lines[first]);
    }

    #[test]
    fn combined_offers_count_each_client_record_once_and_ignore_servers() {
        let stats = stats(true);
        stats.show(
            Kind::Ssl,
            r#"{"client_curves":[4588,29],"client_key_share_groups":[4588],"sigalgs":[5],"hashalgs":[9]}"#,
        );
        stats.show(
            Kind::Ssl,
            r#"{"client_curves":[29],"sigalgs":[5],"hashalgs":[9],"pqsee.transport":"quic"}"#);
        stats.show(
            Kind::Ssh,
            r#"{"pqsee.client_kex_algorithms":["curve25519-sha256"],"pqsee.server_kex_algorithms":["mlkem768x25519-sha256"]}"#,
        );
        stats.show(Kind::Ssh,
            r#"{"pqsee.server_kex_algorithms":["mlkem768x25519-sha256"]}"#,
        );
        stats.show(
            Kind::Ssh,
            r#"{"pqsee.client_kex_algorithms":["mlkem768x25519-sha256"]}"#,
        );
        stats.show(Kind::Ssl, r#"{"curve":"X25519MLKEM768"}"#);
        let mut view = Dashboard::new(&stats);
        assert_eq!(view.sample.client_offers, (3, 4));
        assert_eq!(view.sample.pqc_records, 1);
        view.history = [0.74, 0.75, 0.76].into();
        let lines = screen(&view, 80, 24);
        assert!(lines[1].starts_with("┃ 100%") && lines[2].starts_with("┃  50%") && lines[3].starts_with("┃   0%"));
        assert!(row(&lines, "APPLICATION").contains("  3/4 "));
    }

    #[test]
    fn records_and_chart_count_the_application_and_transport_layers() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        let mut view = Dashboard::new(&stats);
        let server_share = |code| {
            stats.wire(Wire { source: Source::TlsKeyShare { quic: true }, client: false, algorithm: Named::TlsGroup(code), name: "test", bytes: &[] });
        };
        // A QUIC server key share counts on the Transport layer as it passes.
        server_share(0x11ec);
        view.refresh_sample(&stats);
        assert_eq!((view.sample.pqc_records, view.sample.records), (1, 1));
        assert_eq!(view.history[0], 1.);
        // A classical TLS record on the Application layer joins the same total.
        stats.show(Kind::Ssl, r#"{"curve":"x25519"}"#);
        server_share(29);
        view.refresh_sample(&stats);
        assert_eq!((view.sample.pqc_records, view.sample.records), (1, 3));
        assert!(screen(&view, 80, 24)[0].contains("PQC records 1/3 · 33.3%"));
        // Client key shares are offers and do not count.
        stats.wire(Wire { source: Source::TlsKeyShare { quic: true }, client: true, algorithm: Named::TlsGroup(0x11ec), name: "test", bytes: &[] });
        view.refresh_sample(&stats);
        assert_eq!((view.sample.pqc_records, view.sample.records), (1, 3));
        // The record of a QUIC connection replaces its server key share in the totals.
        let server = Server { uid: "CQuic1", name: None, address: "192.0.2.1".parse().unwrap(), port: 443, time: 0.0 };
        stats.wire_to(Wire { source: Source::TlsKeyShare { quic: true }, client: false, algorithm: Named::TlsGroup(0x11ec), name: "test", bytes: &[] }, Some(server));
        view.refresh_sample(&stats);
        assert_eq!((view.sample.pqc_records, view.sample.records), (2, 4));
        stats.show(Kind::Ssl, r#"{"uid":"CQuic1","curve":"X25519MLKEM768"}"#);
        view.refresh_sample(&stats);
        assert_eq!((view.sample.pqc_records, view.sample.records), (2, 4));
    }

    #[test]
    fn a_key_share_shows_the_server_name_that_follows_it() {
        use crate::capture::{ConnInfo, Ctx, Features, Sink, ZeekVersion, tcp::Analyzer, tls::Tls, writer::HourlyWriter};
        let stats = stats(true);
        let dir = tempfile::tempdir().unwrap();
        let mut sink = Sink { local: Vec::new(), writer: HourlyWriter::new(dir.path()), known_certs: Default::default(), summary: Default::default(), live: Some(Arc::clone(&stats)) };
        let conn = ConnInfo { uid: "C1".into(), orig_h: [10, 0, 0, 1].into(), orig_p: 5000, resp_h: [10, 0, 0, 2].into(), resp_p: 443 };
        let mut ctx = Ctx { now: 1.0, conn: &conn, sink: &mut sink, size: 0 };
        let mut tls = Tls::new(ZeekVersion::Native, Features::default());
        tls.deliver(&mut ctx, true, &crate::capture::tcp::tests::long_client_hello()).unwrap();
        let shown = lock(&stats.counts).wire.front().and_then(|event| event.destination.clone());
        assert_eq!(shown.as_deref(), Some("a.example:443"));
        // A ServerHello whose ClientHello was not captured has the address.
        let mut tls = Tls::new(ZeekVersion::Native, Features::default());
        let share = [&b"\x00\x2c\x00\x33\x00\x24\x00\x1d\x00\x20"[..], &[7; 32], b"\x00\x17\x00\x00"].concat();
        let body = [&b"\x03\x03"[..], &[1; 32], b"\0\x13\x01\0", &share].concat();
        let hello = [&b"\x16\x03\x03\0"[..], &[body.len() as u8 + 4, 2, 0, 0, body.len() as u8], &body].concat();
        tls.deliver(&mut ctx, false, &hello).unwrap();
        let shown = lock(&stats.counts).wire.front().map(|event| (event.client, event.destination.clone()));
        assert_eq!(shown, Some((false, Some("10.0.0.2:443".into()))));
    }

    #[test]
    fn chart_and_log_count_usage_and_ignore_offers() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        assert!(view.history.is_empty());
        assert!(screen(&view, 80, 24)[2].contains("Waiting for protocol records"));
        assert!(row(&screen(&view, 80, 24), "RECENT PQC EVENTS").contains("Algorithms Seen"));
        assert!(screen(&view, 80, 24)[17].contains("Waiting for PQC use"));
        stats.show(Kind::Ssl, r#"{"client_curves":[4588],"curve":"x25519"}"#);
        view.refresh_sample(&stats);
        assert_eq!(view.history[0], 0.);
        assert!(view.sample.events.is_empty());
        stats.show(
            Kind::X509,
            r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#,
        );
        view.refresh_sample(&stats);
        assert_eq!(view.history[1], 0.5);
        assert_eq!(view.sample.events.len(), 1);
        assert!(screen(&view, 80, 24)[0].contains("1/2 · 50.0%"));
        for _ in 0..HISTORY {
            stats.show(Kind::Ssl, r#"{"curve":"X25519MLKEM768","pqsee.transport":"quic"}"#);
            view.refresh_sample(&stats);
        }
        assert_eq!(view.history.len(), HISTORY);
        assert!(view.history[0] > 0.5);
        assert_eq!(view.sample.events.len(), MAX_EVENTS);
        assert!(screen(&view, 80, 24)[21].contains("Hybrid KEM   X25519 + ML-KEM-768"));
        view.history = [0., 1., 0., 0., 0.5].into();
        let lines = screen(&view, 80, 24);
        assert!(lines[1].contains('/'));
        assert!(lines[2].ends_with("* ┃") && lines[2].contains("||"));
        assert!(lines[3].contains("\\-"));
    }

    #[test]
    fn dropped_packets_show_on_the_top_border_and_the_interface_row() {
        assert_eq!(drop_share(0, 4200), None);
        assert_eq!(drop_share(1, 4200), Some(("<0.1%".to_string(), false)));
        assert_eq!(drop_share(10, 4200), Some(("0.2%".to_string(), false)));
        assert_eq!(drop_share(100, 4200), Some(("2.3%".to_string(), true)));
        let stats = stats(true);
        fill(&stats);
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        assert!(!screen(&view, 121, 34)[0].contains("DROP"));
        stats.progress(&counters(4200, 4000, 150, 3000, 1180), 1, 12, 2, 100);
        view.refresh_sample(&stats);
        let top = &screen(&view, 121, 34)[0];
        // The clock between the two shows how long the test has run.
        assert!(top.contains("LIVE test0 · 00:0") && top.contains(" · DROPPED 100 (2.3%) ━"), "{top}");
        // A narrow frame keeps the share.
        assert!(screen(&view, 60, 24)[0].contains("DROP 2.3%"), "{}", screen(&view, 60, 24)[0]);
        let text = stats.text(110);
        let interface = text.iter().find(|line| line.contains("┃ test0 ")).unwrap();
        assert!(interface.contains("┃   0.0 kbit/s · dropped 100 (2.3%) · "), "{interface}");
    }

    #[test]
    fn data_center_counts_and_speeds_keep_their_columns() {
        for n in [99_999_999, 100_000_000, 999_949_999, 999_950_000, 12_345_678_901, 999_949_999_999_999, u64::MAX] {
            assert!(format!("{} frames", frame_count(n)).chars().count() <= COUNT_COL, "{n}: {}", frame_count(n));
        }
        assert_eq!(frame_count(123_456_789), "123.5M");
        assert_eq!(frame_count(999_950_000), "1.0G");
        assert_eq!(frame_count(4_200_000_000), "4.2G");
        for bytes in [999_999_999_999, 1_000_000_000_000, 12_345_678_901_234, u64::MAX] {
            assert!(bytes_text(bytes).chars().count() <= BYTES_COL, "{}", bytes_text(bytes));
        }
        assert_eq!(bytes_text(12_345_678_901_234), "12.3 TB");
        // A value just under a unit rounds up into the next one.
        assert_eq!(bytes_text(999_950), "1.0 MB");
        assert_eq!(bytes_text(999_960_000_000), "1.0 TB");
        assert_eq!(bytes_text(u64::MAX), "18.4 EB");
        assert_eq!(rate_text(999_960_000.0), "1.0 Gbit/s");
        assert_eq!(frame_count(u64::MAX), "18.4E");
        // 10, 100 and 400 Gbit/s links and rates.
        for (bits, text) in [(1e10, "10.0 Gbit/s"), (1e11, "100.0 Gbit/s"), (4e11, "400.0 Gbit/s"), (1.6e12, "1.6 Tbit/s")] {
            assert_eq!(rate_text(bits), text);
            assert!(text.chars().count() <= RATE_COL);
        }
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().link =
            crate::capture::Link { medium: Some(crate::capture::Medium::Ethernet), bits: Some(100_000_000_000) };
        stats.progress(&counters(12_345_678_901, 12_000_000_000, 345_678_901, 12_345_678_901, 0), 1, 2, 1, 0);
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        let lines = screen(&view, 121, 34);
        let link = row(&lines, "INTERNET + LINK");
        assert!(link.contains("Ethernet ·      12.3G frames ·  12.3 TB ·"), "{link}");
        assert!(link.contains(" of 100.0 Gbit/s link"), "{link}");
    }

    #[test]
    fn link_row_names_wifi_or_ethernet_and_the_link_speed() {
        for (medium, name) in
            [(Some(crate::capture::Medium::WiFi), "Wi-Fi"), (Some(crate::capture::Medium::Ethernet), "Ethernet"), (None, "Ethernet")]
        {
            let mut stats = stats(true);
            Arc::get_mut(&mut stats).unwrap().link = crate::capture::Link { medium, bits: Some(239_040_000) };
            fill(&stats);
            let mut view = Dashboard::new(&stats);
            view.refresh_sample(&stats);
            let lines = screen(&view, 121, 34);
            let link = row(&lines, "LINK");
            assert!(link.contains(&format!("INTERNET + LINK    {name:<8} · ")), "{link}");
            assert!(link.contains(" of 239.0 Mbit/s link"), "{link}");
        }
        // The columns stay in place as the counts grow.
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().link =
            crate::capture::Link { medium: Some(crate::capture::Medium::WiFi), bits: Some(239_040_000) };
        let mut view = Dashboard::new(&stats);
        let column = |view: &Dashboard, text: &str| {
            let lines = screen(view, 121, 34);
            let link = row(&lines, "LINK").to_string();
            link.find(text).map(|byte| link[..byte].chars().count()).unwrap_or_else(|| panic!("{text} in {link}"))
        };
        let (idle_frames, idle_rate) = (column(&view, "Idle"), column(&view, " of 239.0"));
        fill(&stats);
        view.refresh_sample(&stats);
        assert_eq!(column(&view, " frames") + " frames".len(), idle_frames + "Idle".len());
        assert_eq!(column(&view, " of 239.0"), idle_rate);
        // Without a reported speed, the rate stands alone.
        let lines = screen(&filled(true), 121, 34);
        assert!(!row(&lines, "LINK").contains(" link"));
    }

    #[test]
    fn the_cidr_filter_shows_its_networks_and_the_packets_it_skipped() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.only = "141.142.0.0/16, 192.17.0.0/16".into();
        fill(&stats);
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        view.sample.traffic.counters.outside = 1_234_567;
        let lines = screen(&view, 120, 34);
        assert!(row(&lines, "CIDR FILTER").contains("CIDR FILTER        141.142.0.0/16, 192.17.0.0/16 · 1,234,567 packets outside skipped"));
        // A long list gives way to its number, and no filter means no row.
        view.only = (0..12).map(|i| format!("10.{i}.0.0/16")).collect::<Vec<_>>().join(", ");
        assert!(row(&screen(&view, 120, 34), "CIDR FILTER").contains("CIDR FILTER        12 networks · 1,234,567 packets outside skipped"));
        view.only.clear();
        assert!(!screen(&view, 120, 34).iter().any(|line| line.contains("CIDR FILTER")));
    }

    #[test]
    fn link_and_host_share_their_columns() {
        use crate::capture::{Link, Medium, ReportedHost, SystemInfo};
        let mut stats = stats(true);
        let report = ReportedHost { os: "macOS 26.7.3".into(), kernel: "Darwin 25.6.0".into(), asn: "AS38".into(), ..Default::default() };
        Arc::get_mut(&mut stats).unwrap().system = Some(SystemInfo::fixed("Darwin 25.6.0", "Apple M4 Pro").with_report(report));
        Arc::get_mut(&mut stats).unwrap().link = Link { medium: Some(Medium::WiFi), bits: Some(239_040_000) };
        fill(&stats);
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        let lines = screen(&view, 121, 34);
        // The columns of each row's separators and the end of each rate.
        let marks = |name: &str| {
            let line = row(&lines, name);
            let chars: Vec<char> = line.chars().collect();
            let separators: Vec<usize> = (0..chars.len().saturating_sub(2)).filter(|&i| chars[i..i + 3] == [' ', '·', ' ']).collect();
            let rate_end = line.find("/s").map(|byte| line[..byte].chars().count() + 2);
            (separators, rate_end)
        };
        // One row for INTERNET and LINK, without the IP packets and packet rate that repeat it.
        assert!(!lines.iter().any(|line| line.contains("pkt/s") || line.contains("IP packets")));
        assert_eq!(lines.iter().filter(|line| line.contains("INTERNET")).count(), 1);
        let (link, rate_end) = marks("INTERNET + LINK");
        let (host, _) = marks("REPORT SENDS");
        assert_eq!(host[0], link[1], "the kernel ends where the frame count ends");
        assert_eq!(Some(host[2]), rate_end, "the ASN ends where the rate ends");
    }

    #[test]
    fn host_rows_show_what_a_contribution_sends_in_fixed_columns() {
        use crate::capture::{ReportedHost, SystemInfo};
        let view = |model: &str, report: Option<ReportedHost>| {
            let mut stats = stats(true);
            let info = SystemInfo::fixed("Darwin 25.6.0", model);
            Arc::get_mut(&mut stats).unwrap().system = Some(match report {
                Some(report) => info.with_report(report),
                None => info,
            });
            fill(&stats);
            Dashboard::new(&stats)
        };
        let sent = ReportedHost {
            os: "macOS 26.7.3".into(),
            kernel: "Darwin 25.6.0".into(),
            asn: "AS38".into(),
            location: "Montréal, Quebec, CA".into(),
            cpu: "aarch64; 12 logical CPUs; Apple M4 Pro".into(),
            link: "1000 Mbit/s".into(),
        };
        let local = screen(&view("Apple M4 Pro", None), 121, 34);
        let report = screen(&view("Apple M4 Pro", Some(sent.clone())), 121, 34);
        let host = row(&local, "HOST");
        let sends = row(&report, "REPORT SENDS");
        // Below the four layers, inside the frame, one row each.
        for (lines, text) in [(&local, "HOST"), (&report, "REPORT SENDS")] {
            assert!(lines.iter().position(|line| line.contains("LINK")) < lines.iter().position(|line| line.contains(text)));
            assert_eq!(lines.iter().filter(|line| line.contains("Darwin")).count(), 1);
        }
        for line in [host, sends] {
            assert_eq!(line.chars().count(), row(&local, "LINK").chars().count(), "{line}");
        }
        // The kernel and CPU model, then the hint or what the report adds:
        // no OS version, architecture, core count or link speed.
        assert!(host.contains("HOST               Darwin 25.6.0                · Apple M4 Pro · ASN and city level location only with -c ┃"), "{host}");
        assert!(sends.contains("REPORT SENDS       Darwin 25.6.0                · Apple M4 Pro · AS38     · Montréal, Quebec, CA"), "{sends}");
        assert!(!sends.contains("macOS") && !sends.contains("Mbit/s") && !sends.contains("logical CPU"), "{sends}");
        // A long model keeps the short hint whole.
        let intel = screen(&view("Intel Core i7-12700KF", None), 121, 34);
        assert!(row(&intel, "HOST").contains("· Intel Core i7-12700KF · ASN and city only with -c"), "{}", row(&intel, "HOST"));
        // A blank field shows as "-".
        let blank = screen(&view("", Some(ReportedHost { asn: String::new(), location: String::new(), ..sent })), 121, 34);
        assert!(row(&blank, "REPORT SENDS").contains("Darwin 25.6.0                · -            · -        · -"), "{}", row(&blank, "REPORT SENDS"));
        // Without --system-info, no machine rows.
        let lines = screen(&filled(true), 121, 34);
        assert!(!lines.iter().any(|line| line.contains("HOST") || line.contains("REPORT SENDS")));
    }

    #[test]
    fn cpu_models_lose_trademarks_clock_and_generic_words() {
        use crate::capture::system_info_short_model as short;
        assert_eq!(short("Intel(R) Core(TM) i5-3470 CPU @ 3.20GHz"), "Intel Core i5-3470");
        assert_eq!(short("Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz"), "Intel Xeon E5-2680 v4");
        assert_eq!(short("AMD EPYC 7763 64-Core Processor"), "AMD EPYC 7763");
        assert_eq!(short("Apple M4 Pro"), "Apple M4 Pro");
        assert_eq!(short(""), "");
    }

    #[test]
    fn layers_follow_the_chart_or_status_without_blank_rows() {
        for extended in [false, true] {
            let mut view = filled(extended);
            for (cols, rows) in [(80, 24), (121, 34), (160, 60)] {
                let lines = screen(&view, cols, rows);
                let bottom = lines.iter().position(|line| line.contains("  0% │")).unwrap();
                assert!(lines[bottom + 1].contains("━ LAYER ━"));
                assert!(lines[bottom + 2].contains("APPLICATION"));
                view.key(Key::ToggleChart);
                assert!(screen(&view, cols, rows)[2].contains("APPLICATION"));
                view.key(Key::ToggleChart);
            }
        }
    }

    #[test]
    fn resizing_keeps_one_aligned_frame() {
        let stats = stats(true);
        fill(&stats);
        let mut view = Dashboard::new(&stats);
        view.sample.measures[0].1.used = (u64::MAX - 1, u64::MAX);
        view.sample.client_offers = (u64::MAX - 1, u64::MAX);
        view.sample.measures[0].1.names = vec![("very-long-algorithm-name-to-truncate".to_owned(), 10000, Tag::Pqc)];
        for cols in [40, 57, 60, 63, 64, 72, 76, 78, 79, 80, 81, 82, 121, 180] {
            for rows in [4, 15, 20, 23, 24, 25, 26, 27, 28, 30, 32, 34, 40, 60] {
                let lines = screen(&view, cols, rows);
                let text = lines.join("\n");
                assert!(text.matches(" Algorithms Seen ━").count() <= 1 && text.matches("RECENT PQC EVENTS").count() <= 1);
                let fw = (cols - 1).min(MAX_WIDTH);
                let left = (cols - 1 - fw) / 2;
                for (_, name, _) in LAYERS {
                    let line = row(&lines, name);
                    assert_eq!(line.chars().nth(left), Some('┃'), "{line}");
                    assert_eq!(line.chars().count(), left + fw, "{line}");
                }
                if cols >= 80 && rows >= 24 {
                    assert!(text.contains("Algorithms Seen") && text.contains("RECENT PQC EVENTS"));
                    assert!(text.contains("very-long-al"), "{text}");
                }
            }
        }
    }

    #[test]
    fn catalog_counts_identifiers_seen_of_each_type() {
        let mut view = Dashboard::new(&stats(true));
        assert_eq!(view.sample.catalog.len(), 6);
        assert_eq!(view.sample.catalog_size, 1299);
        view.key(Key::ToggleChart);
        let lines = screen(&view, 80, 30);
        for (name, total) in [
            ("KEM", 169),
            ("Hybrid KEM", 239),
            ("Signature", 479),
            ("Hybrid sig.", 308),
            ("Composite", 95),
            ("Stateful sig", 9),
            ("Sovereign PQC", 167),
        ] {
            let catalog = format!("┃ {name:<13}  0 of {total:>3} ┃");
            assert!(lines.iter().any(|line| line.ends_with(&catalog)), "{catalog}\n{}", lines.join("\n"));
        }
    }

    #[test]
    fn the_panel_groups_traditional_algorithms_by_priority() {
        let stats = stats(true);
        let mut view = Dashboard::new(&stats);
        view.chart = false;
        view.key(Key::ToggleDetail);
        view.key(Key::ToggleDetail);
        assert!(row(&screen(&view, 80, 24), "No classical algorithms").contains("observed yet"));
        for curve in ["x25519", "x25519", "secp256r1", "secp384r1", "X25519MLKEM768", "curveSM2MLKEM768"] {
            stats.show(Kind::Ssl, &format!(r#"{{"curve":"{curve}"}}"#));
        }
        // The same algorithm in SSH, and DSA.
        stats.show(Kind::Ssh, r#"{"kex_alg":"curve25519-sha256","host_key_alg":"ssh-dss"}"#);
        // The key size of a certificate decides.
        for bits in [1024, 2048, 4096] {
            stats.show(Kind::X509, &format!(r#"{{"certificate.key_alg":"rsaEncryption","certificate.key_type":"rsa","certificate.key_length":{bits}}}"#));
        }
        stats.show(Kind::X509, r#"{"certificate.key_alg":"rsaEncryption","certificate.sig_alg":"sha256WithRSAEncryption"}"#);
        view.refresh_sample(&stats);
        let lines = screen(&view, 110, 40);
        for (label, n) in [("Mitigate now", 2), ("Quickly", 2), ("After 2028", 2), ("Size not known", 1)] {
            assert!(lines.iter().any(|line| line.ends_with(&format!("┃ {label}{n:>0$} ┃", 23 - label.len()))), "{label}\n{}", lines.join("\n"));
        }
        assert!(row(&lines, "RSA under 2048").contains("Mitigate now    DSA 1 · RSA under 2048 1"));
        assert!(row(&lines, "P-256").contains("Quickly         X25519 3 · P-256 1"));
        assert!(row(&lines, "P-384").contains("After 2028      RSA 2048+ 2 · P-384 1"));
        assert!(row(&lines, "RSA 2 ").contains("Size not known  RSA 2"));
        assert!(lines.iter().any(|line| line.contains("ALGORITHMS SEEN IN ALL ROWS")));
        assert!(row(&lines, "Not checked").contains("Not checked: VPNs other than IKEv2 and WireGuard, pairing-based cryptography"));
        view.extended = false;
        assert!(row(&screen(&view, 110, 40), "Not checked").contains("Not checked: VPN key exchanges, pairing-based cryptography"));
        view.extended = true;
        // Red, yellow and dim: a group without algorithms stays quiet.
        let color = |view: &Dashboard, code: &str| view.frame(109, 40, &UTF8).iter().any(|line| line.render(109, true).contains(code));
        assert!(color(&view, "\x1b[1;38;5;196mMitigate now"));
        assert!(!color(&Dashboard::new(&super::super::tests::stats(true)), "\x1b[1;38;5;196m"));

        // A QUIC key share shows its algorithm before the record of the connection.
        let quic = super::super::tests::stats(true);
        quic.wire(Wire { source: Source::TlsKeyShare { quic: true }, client: false, algorithm: Named::TlsGroup(29), name: "x25519", bytes: &[] });
        view.refresh_sample(&quic);
        assert_eq!(view.sample.groups[1], [("X25519", 0)]);
        quic.show(Kind::Ssl, r#"{"curve":"x25519","pqsee.transport":"quic"}"#);
        view.refresh_sample(&quic);
        assert_eq!(view.sample.groups[1], [("X25519", 1)]);
    }

    #[test]
    fn sovereign_pqc_turns_its_row_orange_and_d_lists_it() {
        let stats = stats(true);
        let mut view = Dashboard::new(&stats);
        view.chart = false;
        let orange = |view: &Dashboard| {
            view.frame(79, 24, &UTF8)
                .iter()
                .map(|line| line.render(79, true))
                .find(|line| line.contains("Sovereign PQC"))
                .map(|line| line.contains("\x1b[1;38;5;208mSovereign PQC"))
        };
        assert_eq!(orange(&view), Some(false));
        // d opens the row's algorithms, then the groups, and closes without sovereign PQC.
        view.key(Key::ToggleDetail);
        view.key(Key::ToggleDetail);
        assert_eq!((view.detail, view.list), (true, List::Groups));
        view.key(Key::ToggleDetail);
        assert_eq!((view.detail, view.list), (false, List::Row));

        stats.show(Kind::Ssl, r#"{"curve":"curveSM2MLKEM768"}"#);
        view.refresh_sample(&stats);
        let (counts, seen) = &view.sample.sovereign;
        assert_eq!((counts.used, counts.total), (1, 167));
        assert_eq!((seen[0].name, seen[0].origin, seen[0].records), ("curveSM2MLKEM768", "China", 1));
        assert_eq!(orange(&view), Some(true));
        let lines = screen(&view, 80, 24);
        assert!(row(&lines, "Sovereign PQC").ends_with("Sovereign PQC  1 of 167 ┃"));
        // The status line carries the marker at every width, in bold orange.
        assert!(lines[0].contains(" · SOVEREIGN PQC 1 "), "{}", lines[0]);
        assert!(view.status_rule(79, &UTF8).render(79, true).contains("\x1b[1;38;5;208mSOVEREIGN PQC 1"));
        for width in [60, 40, 30] {
            let line = view.status_rule(width, &UTF8).render(width, false);
            assert!(line.contains("SOVEREIGN PQC 1") || line.contains("SOV 1"), "{line}");
        }

        // d: the row's algorithms, then the groups, then the sovereign PQC, then closed.
        view.key(Key::ToggleDetail);
        assert_eq!((view.detail, view.list), (true, List::Row));
        view.key(Key::ToggleDetail);
        view.key(Key::ToggleDetail);
        assert_eq!((view.detail, view.list), (true, List::Sovereign));
        let lines = screen(&view, 80, 24);
        let title = row(&lines, "SOVEREIGN PQC 1 of 167");
        assert!(title.starts_with("┃      SOVEREIGN"), "{title}");
        assert!(row(&lines, "curveSM2MLKEM768  China").contains("China · Hybrid KEM · 1 record"));
        view.key(Key::ToggleDetail);
        assert_eq!((view.detail, view.list), (false, List::Row));
        // Moving the cursor returns the detail to the rows.
        view.key(Key::ToggleDetail);
        view.key(Key::ToggleDetail);
        view.key(Key::ScrollDown);
        assert_eq!((view.detail, view.list), (true, List::Row));
    }

    #[test]
    fn catalog_deduplicates_the_same_identifier_across_layers() {
        let stats = stats(true);
        let group = |client, quic, code| {
            stats.wire(Wire {
                source: Source::TlsKeyShare { quic },
                client,
                algorithm: Named::TlsGroup(code),
                name: "group",
                bytes: &[],
            })
        };
        group(true, false, 0x11ec);
        group(false, true, 29);
        stats.show(Kind::Ssl, r#"{"client_curves":[4588],"curve":"unknown-65535"}"#);
        assert_eq!(Sample::read(&stats).unique, 0);

        group(false, true, 0x11ec);
        group(false, true, 0x11ec);
        stats.show(Kind::Ssl, r#"{"curve":"X25519MLKEM768","pqsee.transport":"quic"}"#);
        let sample = Sample::read(&stats);
        assert_eq!(sample.unique, 1);
        assert_eq!(sample.catalog["hybrid-kem"].used, 1);

        group(false, false, 0x11ec);
        stats.show(Kind::Ssl, r#"{"curve":"X25519MLKEM768","pqsee.transport":"tcp"}"#);
        stats.show(
            Kind::X509,
            r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#,
        );
        let mut view = Dashboard::new(&stats);
        view.chart = false;
        let lines = screen(&view, 80, 30);
        assert!(row(&lines, "┃ Hybrid KEM ").ends_with("1 of 239 ┃"));
        assert!(row(&lines, "┃ Signature ").ends_with("1 of 479 ┃"));
        assert!(row(&lines, "q quit").ends_with("2/1299 Unique PQC Seen"));
        view.key(Key::Pause);
        group(false, false, 0x0201);
        let frozen = screen(&view, 80, 24);
        assert!(frozen[0].contains("FROZEN") && frozen[23].contains("p resume"));
        assert!(frozen[23].ends_with("2/1299 Unique PQC Seen"));
        assert_eq!(Sample::read(&stats).unique, 3);
    }

    #[test]
    fn bars_show_use_and_keep_empty_tracks_for_missing_data() {
        let stats = stats(true);
        let empty = screen(&Dashboard::new(&stats), 80, 24);
        assert!(row(&empty, "APPLICATION").contains("░░░░░░      -       0/0"));
        assert!(row(&empty, "TRANSPORT (QUIC)").contains("░░░░░░      -       0/0"));
        assert!(row(&empty, "LINK").contains("Idle"));
        assert!(!empty.join("\n").contains("0.0%"));
        for (client, code) in [(true, 29), (false, 0x11ec), (false, 29)] {
            stats.wire(Wire {
                source: Source::TlsKeyShare { quic: true },
                client,
                algorithm: Named::TlsGroup(code),
                name: "group",
                bytes: &[],
            });
        }
        let view = Dashboard::new(&stats);
        let filled = screen(&view, 80, 24);
        assert!(row(&filled, "TRANSPORT").contains("0/1 ███░░░  50.0%       1/2 ✓X25519MLKEM768"));
        assert!(
            view.frame(79, 24, &ASCII)
                .iter()
                .any(|line| line.render(79, false).contains("###...  50.0%"))
        );
        let plain = screen(&Dashboard::new(&super::super::tests::stats(false)), 80, 24);
        assert!(row(&plain, "TRANSPORT").contains("QUIC needs --extended"));
        assert!(!plain.join("\n").contains("OFFERED"));
    }

    #[test]
    fn all_layers_survive_short_windows_and_optional_details() {
        for extended in [false, true] {
            let mut view = filled(extended);
            for key in [
                Key::ToggleWire,
                Key::ToggleDetail,
                Key::Layer(1),
                Key::Help,
                Key::Pause,
                Key::Layers,
            ] {
                view.key(key);
                for rows in 4..=40 {
                    let screen = screen(&view, 80, rows).join("\n");
                    for (n, name, _) in LAYERS {
                        assert!(screen.contains(name), "{screen}");
                        assert!(!screen.contains(&format!("{n} {name}")), "{screen}");
                    }
                    // No rows for these; INTERNET may name the IP version in its text.
                    for hidden in ["TCP", "UDP", "IPv4", "IPv6", "App Trans"] {
                        let labels = screen.lines().map(|line| line.chars().take(LABEL + 2).collect::<String>());
                        assert!(!labels.clone().any(|label| label.contains(hidden)), "{screen}");
                        assert!(!screen.contains(&format!("{hidden} packets")), "{screen}");
                    }
                    if rows >= 17 {
                        assert!(screen.contains("SSH host key") && screen.contains("Ethernet"));
                        assert_eq!(screen.contains("DNSSEC DNSKEY"), extended);
                        assert!(screen.contains("q quit"));
                    }
                }
            }
        }
    }

    #[test]
    fn wire_hex_stays_inside_the_matching_layer() {
        let mut view = filled(true);
        let original = screen(&view, 80, 40);
        view.key(Key::ToggleWire);
        let lines = screen(&view, 80, 40).join("\n");
        let (app, rest) = lines.split_once("TRANSPORT").unwrap();
        assert!(app.contains("11 ec 04 60") && app.contains("30 0a 06 08"));
        assert!(app.contains("TLS   server X25519MLKEM768"));
        assert!(rest.split_once("INTERNET").unwrap().0.contains("00 1d 00 20"));
        assert!(!lines.contains("01 02 03 04"));
        view.key(Key::ToggleWire);
        assert_eq!(screen(&view, 80, 40), original);
    }

    #[test]
    fn empty_capture_and_ascii_output() {
        let view = Dashboard::new(&stats(true));
        let text = screen(&view, 80, 24).join("\n");
        assert!(text.contains("0/0") && text.contains("Idle") && text.contains("Waiting for PQC use"));
        for cols in [40, 80, 121] {
            assert!(
                view.frame(cols - 1, 24, &ASCII)
                    .iter()
                    .all(|l| l.render(cols - 1, false).is_ascii())
            );
        }
    }

    #[test]
    fn the_cursor_walks_every_row_and_resets() {
        let mut view = filled(true);
        let original = screen(&view, 80, 34);
        view.key(Key::Layer(4));
        for _ in 0..4 {
            view.key(Key::ScrollDown);
        }
        assert!(row(&screen(&view, 80, 34), "SSH key exchange").contains("┃ ▸  SSH key exchange"));
        for _ in 0..3 {
            view.key(Key::ScrollDown);
        }
        assert_eq!((view.layer, view.measure), (Some(APPLICATION), 7));
        view.key(Key::ScrollDown);
        assert_eq!(view.layer, Some(TRANSPORT));
        assert!(row(&screen(&view, 80, 34), "TRANSPORT").contains("┃ ▸TRANSPORT"));
        // INTERNET shares the row of LINK, so one step reaches it.
        view.key(Key::ScrollDown);
        assert_eq!(view.layer, Some(LINK));
        assert!(row(&screen(&view, 80, 34), "INTERNET + LINK").contains("┃ ▸INTERNET + LINK"));
        view.key(Key::ScrollDown);
        assert_eq!((view.layer, view.measure), (Some(APPLICATION), 0));
        view.key(Key::ScrollUp);
        assert_eq!(view.layer, Some(LINK));
        view.key(Key::ScrollUp);
        assert_eq!(view.layer, Some(TRANSPORT));
        view.key(Key::Layer(2));
        assert_eq!(view.layer, Some(LINK));
        view.key(Key::NextLayer);
        assert_eq!(view.layer, Some(APPLICATION));
        view.key(Key::Layer(3));
        view.key(Key::NextLayer);
        assert_eq!(view.layer, Some(LINK));
        view.key(Key::PreviousLayer);
        assert_eq!(view.layer, Some(TRANSPORT));
        view.key(Key::Layer(3));
        view.key(Key::ScrollUp);
        assert_eq!((view.layer, view.measure), (Some(APPLICATION), 7));
        view.key(Key::PreviousLayer);
        assert_eq!(view.layer, Some(1));
        view.key(Key::NextLayer);
        assert_eq!(view.layer, Some(4));
        view.key(Key::Layers);
        assert_eq!(screen(&view, 80, 34), original);
    }

    #[test]
    fn details_list_the_selected_row_and_scroll() {
        let stats = stats(false);
        for n in 0..24 {
            stats.show(Kind::Ssl, &format!(r#"{{"curve":"group-{n:02}"}}"#));
        }
        let mut view = Dashboard::new(&stats);
        view.key(Key::ToggleDetail);
        let lines = screen(&view, 80, 30);
        let at = lines.iter().position(|l| l.contains("TLS key exchange")).unwrap();
        assert!(lines[at + 1].contains("] group-00") && lines[at + 1].contains("   4.2%      1/24 "), "{}", lines[at + 1]);
        assert!(lines[at + 5].contains("+20 more, press . to scroll"));
        assert!(lines[at + 6].contains("X.509 signature"));
        for _ in 0..50 {
            view.key(Key::PageDown);
        }
        let text = screen(&view, 80, 30).join("\n");
        assert!(text.contains("group-23") && !text.contains("group-22") && !text.contains("more,"));
        view.key(Key::PageUp);
        assert!(screen(&view, 80, 30).join("\n").contains("group-22"));
    }

    #[test]
    fn frozen_view_can_be_inspected() {
        let stats = stats(true);
        fill(&stats);
        let mut view = Dashboard::new(&stats);
        view.key(Key::Pause);
        stats.show(Kind::Ssl, r#"{"curve":"x25519"}"#);
        view.key(Key::ToggleDetail);
        let frozen = screen(&view, 80, 24);
        assert!(frozen[0].contains("FROZEN") && row(&frozen, "TLS key exchange").contains("50.0%       1/2"));
        assert!(row(&frozen, "[pqc] X25519MLKEM768").contains("50.0%"));
        view.key(Key::Pause);
        view.sample = Sample::read(&stats);
        assert!(row(&screen(&view, 80, 24), "TLS key exchange").contains("33.3%       1/3"));
    }

    #[test]
    fn unlisted_groups_are_not_classical() {
        let stats = stats(true);
        stats.show(Kind::Ssl, r#"{"curve":"unknown-65535"}"#);
        let mut view = Dashboard::new(&stats);
        view.key(Key::ToggleDetail);
        let text = screen(&view, 80, 24).join("\n");
        assert!(text.contains("[unlisted]") && !text.contains("[classical]"));
        assert!(row(&screen(&view, 80, 24), "TLS key exchange").contains("Unlisted"));
    }

    #[test]
    fn upgrade_targets_name_each_server_and_who_should_upgrade() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        // The client offered ML-KEM; the server chose X25519: upgrade the server.
        for _ in 0..3 {
            stats.show(Kind::Ssl, r#"{"curve":"x25519","server_name":"api.example.com","id.resp_h":"192.0.2.10","id.resp_p":443,"client_curves":[4588,29],"client_key_share_groups":[4588,29]}"#);
        }
        // The client offered no PQC: upgrade the client.
        stats.show(Kind::Ssl, r#"{"curve":"secp256r1","server_name":"legacy.example.org","id.resp_p":443,"client_curves":[23,29]}"#);
        // PQC in use.
        stats.show(Kind::Ssl, r#"{"curve":"X25519MLKEM768","server_name":"pq.example.net","id.resp_p":443,"client_curves":[4588,29],"pqsee.transport":"quic"}"#);
        // SSH without a client list: either side.
        stats.show(Kind::Ssh, r#"{"kex_alg":"curve25519-sha256","id.resp_h":"2001:db8::5","id.resp_p":22}"#);
        // No server to name: not a target.
        stats.show(Kind::Ssl, r#"{"curve":"x25519"}"#);
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        let actions: Vec<(String, Action, u64)> =
            view.sample.targets.iter().map(|t| (t.key.destination.clone(), t.key.action(), t.records)).collect();
        assert_eq!(actions, [
            ("api.example.com:443".into(), Action::Server, 3),
            ("legacy.example.org:443".into(), Action::Client, 1),
            ("[2001:db8::5]:22".into(), Action::Unknown, 1),
            ("pq.example.net:443".into(), Action::Ok, 1),
        ]);
        assert_eq!(view.sample.targets[0].key.offered, Some(Some("X25519MLKEM768")));
        assert!(row(&screen(&view, 80, 24), "SSH key exchange").contains("✗curve25519-sha256 1"), "classical name instead of No PQC");
        assert!(screen(&view, 80, 24).join("\n").contains("t targets"));

        view.key(Key::Targets);
        let lines = screen(&view, 80, 24);
        let text = lines.join("\n");
        assert!(text.contains("UPGRADE TARGETS") && text.contains("t closes") && !text.contains("RECENT PQC EVENTS"), "{text}");
        assert!(row(&lines, "SERVER ").contains("CLIENT OFFERED") && row(&lines, "SERVER ").contains("UPGRADE"));
        let api = row(&lines, "api.example.com:443");
        assert!(api.contains("TLS") && api.contains("X25519MLKEM768") && api.contains("x25519") && api.contains("server") && api.trim_end_matches(['┃', ' ']).ends_with('3'), "{api}");
        let legacy = row(&lines, "legacy.example~:443");
        assert!(legacy.contains("no PQC") && legacy.contains("client"), "{legacy}");
        assert!(lines.iter().all(|line| line.chars().count() == 79), "{text}");
        for (cols, rows) in [(110, 40), (60, 24), (40, 30)] {
            let wide = screen(&view, cols, rows);
            assert!(wide.iter().all(|line| line.chars().count() < cols), "{}", wide.join("\n"));
        }

        view.key(Key::Redact);
        let masked = screen(&view, 80, 24).join("\n");
        assert!(!masked.contains("example") && !masked.contains("2001:db8") && masked.contains("server-") && masked.contains(":443"), "{masked}");
        view.key(Key::Targets);
        view.key(Key::Redact);
        let events = screen(&view, 110, 30).join("\n");
        // The server follows the time, before the type and the algorithm.
        let line = events.lines().find(|line| line.contains("pq.example.net")).expect(&events);
        let at = |text: &str| line.find(text).expect(line);
        assert!(at("--:--:--") < at("pq.example.net:443") && at("pq.example.net:443") < at("Hybrid KEM"), "{line}");
    }

    /// The events, the details and the targets name and rank algorithms by `--catalog`.
    #[test]
    fn the_dashboard_uses_the_catalog_of_the_run() {
        let catalog: &'static Catalog = Box::leak(Box::new(Catalog::parse("protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n\
            ssh-kex,example-kem@example.org,ExampleSSH,,Example,kem,Example,experimental,,local\n\
            tls-group,0xfeff,X25519Example,,Example,hybrid-kem,Example,experimental,,local\n\
            tls-sigscheme,0xfefe,ExampleSign,,,composite-signature,Example,experimental,,local\n").unwrap()));
        let mut stats = stats(true);
        let setup = &mut Arc::get_mut(&mut stats).unwrap().setup;
        (setup.catalog, setup.tui) = (catalog, true);
        lock(&stats.counts).tally = LiveTally::new(catalog, false);
        stats.show(Kind::Ssh, r#"{"ts":1,"kex_alg":"example-kem@example.org","id.resp_h":"192.0.2.1","id.resp_p":22}"#);
        stats.show(Kind::Ssh, r#"{"ts":2,"kex_alg":"sntrup761x25519-sha512@openssh.com","id.resp_h":"192.0.2.2","id.resp_p":22}"#);
        stats.show(Kind::Ssl, r#"{"ts":3,"pqsee.group":65279,"curve":"unknown-65279","pqsee.server_signature":65278,"id.resp_h":"192.0.2.3","id.resp_p":443}"#);
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        let events: Vec<String> = view.event_lines(4, 60).iter().map(|line| line.render(60, false)).collect();
        for (name, kind) in [("ExampleSSH", " KEM "), ("X25519 + Example", "Hybrid KEM"), ("ExampleSign", "Composite")] {
            assert!(events.iter().any(|line| line.trim_end().ends_with(name) && line.contains(kind) && !line.contains('?')), "{name}: {events:#?}");
        }
        for (name, label) in [("ExampleSSH", "not NIST"), ("X25519Example", "not NIST"), ("ExampleSign", "not NIST"), ("x25519", "quickly"),
            ("sntrup761x25519-sha512@openssh.com", ""), ("mldsa65", "")] {
            assert_eq!(priority(view.listed, name).1, label, "{name}");
        }
        view.key(Key::Targets);
        let lines = screen(&view, 111, 40);
        assert!(row(&lines, "192.0.2.1").contains("not NIST") && !row(&lines, "192.0.2.2").contains("not NIST"), "{}", lines.join("\n"));
    }

    #[test]
    fn details_and_targets_show_the_transition_priority() {
        let mut stats = stats(false);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        for (curve, server) in [("x25519", "a.example"), ("secp384r1", "b.example"), ("X25519MLKEM768", "c.example")] {
            stats.show(Kind::Ssl, &format!(r#"{{"curve":"{curve}","server_name":"{server}","id.resp_p":443}}"#));
        }
        for curve in ["prime256v1", "secp384r1"] {
            stats.show(Kind::X509, &format!(r#"{{"certificate.key_alg":"id-ecPublicKey","certificate.curve":"{curve}","certificate.sig_alg":"ecdsa-with-SHA256"}}"#));
        }
        assert_eq!(priority(Catalog::builtin(), "sntrup761x25519-sha512@openssh.com").1, "not NIST");
        assert_eq!(priority(Catalog::builtin(), "id-ecPublicKey prime256v1").1, "quickly");
        assert_eq!(priority(Catalog::builtin(), "id-ecPublicKey secp384r1").1, "after 2028");
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        // The recorded name of a key keeps the space before its curve, which its priority depends on.
        let keys: Vec<_> = lock(&stats.counts).names.iter().filter(|((slot, _), _)| *slot == Slot::Measure(Measure::CertKey)).map(|((_, name), _)| priority(Catalog::builtin(), name).1).collect();
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&"quickly") && keys.contains(&"after 2028"), "{keys:?}");
        view.key(Key::ToggleDetail);
        for width in [80, 110] {
            let lines = screen(&view, width, 34);
            assert!(row(&lines, "] x25519").contains("quickly"), "{}", lines.join("\n"));
            assert!(row(&lines, "] secp384r1").contains("after 2028"));
        }
        view.key(Key::ToggleDetail);
        view.key(Key::Targets);
        let lines = screen(&view, 111, 40);
        assert!(row(&lines, "SERVER ").contains("PRIORITY"), "{}", lines.join("\n"));
        assert!(row(&lines, "a.example").contains("quickly") && row(&lines, "b.example").contains("after 2028"));
        assert!(lines.iter().all(|line| line.chars().count() <= 110));
    }

    #[test]
    fn modern_terminals_start_in_neon_and_others_in_classic() {
        let pick = |vars: &[(&str, &str)], unicode: bool| {
            let vars: std::collections::HashMap<String, String> = vars.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            Theme::pick(|name| vars.get(name).cloned(), unicode)
        };
        assert_eq!(pick(&[("TERM", "xterm-256color")], true), Theme::Neon);
        assert_eq!(pick(&[("TERM", "xterm"), ("COLORTERM", "truecolor")], true), Theme::Neon);
        assert_eq!(pick(&[("TERM", "xterm"), ("TERM_PROGRAM", "Apple_Terminal")], true), Theme::Neon);
        assert_eq!(pick(&[("WT_SESSION", "1")], true), Theme::Neon);
        // The Linux console, old terminal types and terminals without UTF-8 stay classic.
        assert_eq!(pick(&[("TERM", "linux"), ("COLORTERM", "truecolor")], true), Theme::Classic);
        assert_eq!(pick(&[("TERM", "vt100")], true), Theme::Classic);
        assert_eq!(pick(&[("TERM", "xterm")], true), Theme::Classic);
        assert_eq!(pick(&[("TERM", "xterm-256color")], false), Theme::Classic);
        // PQSEE_THEME wins.
        assert_eq!(pick(&[("TERM", "xterm-256color"), ("PQSEE_THEME", "classic")], true), Theme::Classic);
        assert_eq!(pick(&[("TERM", "linux"), ("PQSEE_THEME", "NEON")], true), Theme::Neon);
        assert_eq!(pick(&[("TERM", "linux"), ("PQSEE_THEME", "matrix")], false), Theme::Matrix);
    }

    #[test]
    fn neon_theme_keeps_the_layout_and_colors_in_new_glyphs() {
        let mut view = filled(true);
        view.theme = Theme::Classic;
        view.key(Key::Theme);
        assert_eq!(view.theme, Theme::Neon);
        assert!(view.glyphs(true).vertical == NEON.vertical && view.glyphs(false).vertical == ASCII.vertical);
        assert_eq!(view.palette(), Palette::Classic);
        let classic: Vec<String> = view.frame(79, 24, &UTF8).iter().map(|l| l.render(79, false)).collect();
        let neon: Vec<String> = view.frame(79, 24, &NEON).iter().map(|l| l.render(79, false)).collect();
        // The same rows and widths, drawn with other characters.
        for (a, b) in classic.iter().zip(&neon) {
            assert_eq!(a.chars().count(), b.chars().count(), "{a}\n{b}");
        }
        let text = neon.join("\n");
        assert!(neon[0].starts_with("╭─ PQSee") && neon[0].ends_with("─╮"), "{}", neon[0]);
        assert!(neon[22].starts_with("╰") && neon[22].contains('┴') && neon[22].ends_with("╯"), "{}", neon[22]);
        assert!(text.contains("▰") && text.contains("▱") && text.contains('•') && !text.contains('┃'), "{text}");
        // The same colors as the classic theme.
        let colored = |g: &Glyphs| view.frame(79, 24, g)[6].render(79, true);
        assert_eq!(colored(&NEON).matches("\x1b[").count(), colored(&UTF8).matches("\x1b[").count());
        view.key(Key::Theme);
        assert_eq!(view.theme, Theme::Matrix);
        view.key(Key::Theme);
        assert_eq!(view.theme, Theme::Classic);
    }

    #[test]
    fn matrix_theme_rains_green_on_black_and_keeps_the_layout() {
        let mut view = filled(true);
        view.theme = Theme::Classic;
        view.key(Key::Theme);
        view.key(Key::Theme);
        assert_eq!((view.theme, view.palette()), (Theme::Matrix, Palette::Matrix));
        assert_eq!(view.notice.as_deref(), Some("MATRIX theme"));
        assert!(view.glyphs(true).top == MATRIX.top && view.glyphs(false).top == ASCII.top);
        let classic: Vec<String> = view.frame(79, 24, &UTF8).iter().map(|l| l.render(79, false)).collect();
        let matrix: Vec<String> = view.frame(79, 24, &MATRIX).iter().map(|l| l.render(79, false)).collect();
        for (a, b) in classic.iter().zip(&matrix) {
            assert_eq!(a.chars().count(), b.chars().count(), "{a}\n{b}");
        }
        let text = matrix.join("\n");
        assert!(matrix[0].starts_with("┌─ PQSee") && matrix[0].ends_with("─┐"), "{}", matrix[0]);
        assert!(text.contains('▓') && text.contains('░') && text.contains('■') && !text.contains('┃'), "{text}");
        // Rain falls behind the chart and moves from frame to frame.
        let chart = |view: &Dashboard| -> String {
            view.frame(79, 24, &MATRIX)[1..6].iter().map(|l| l.render(79, false)).collect::<Vec<_>>().join("\n")
        };
        let first = chart(&view);
        assert!(first.chars().any(|c| RAIN.contains(&c)), "{first}");
        view.tick += 3;
        assert_ne!(chart(&view), first);
        // Every colored run is on black, PQC is bright green and classical red.
        let colored: String = view.frame(79, 24, &MATRIX).iter().map(|l| l.paint(79, Some(view.palette()))).collect();
        assert!(colored.split("\x1b[").skip(1).all(|code| code.starts_with('0') || code.contains(";40m")), "{colored}");
        assert!(colored.contains("\x1b[1;92;40m") && colored.contains("\x1b[91;40m"));
        // Without colors, the theme is only its characters.
        assert!(!view.frame(79, 24, &MATRIX).iter().any(|l| l.render(79, false).contains('\x1b')));
    }

    #[test]
    fn escape_backs_out_one_step_at_a_time() {
        let mut view = filled(true);
        view.key(Key::Layer(3));
        view.key(Key::ToggleDetail);
        view.key(Key::Help);
        view.key(Key::Back);
        assert!(!view.help && view.detail && view.layer == Some(3));
        view.key(Key::Back);
        assert!(!view.detail && view.layer == Some(3));
        view.key(Key::Back);
        assert_eq!(view.layer, None);
        view.key(Key::Back);
        assert_eq!((view.layer, view.help, view.detail), (None, false, false));
    }

    #[test]
    fn help_replaces_the_panels_with_every_key() {
        let mut view = filled(true);
        view.key(Key::Help);
        for (cols, ascii) in [(80, false), (80, true), (50, false)] {
            let g = if ascii { &ASCII } else { &UTF8 };
            let lines: Vec<String> = view.frame(cols - 1, 32, g).iter().map(|l| l.render(cols - 1, false)).collect();
            let text = lines.join("\n");
            assert!(text.contains("KEYS") && text.contains("? closes") && !text.contains("RECENT PQC EVENTS"));
            for (_, action) in Dashboard::help_entries(g) {
                assert!(text.contains(action), "{action}\n{text}");
            }
            assert!(text.contains("? close help"));
        }
    }

    #[test]
    fn large_counts_fit_the_table() {
        let stats = stats(true);
        stats.progress(&counters(2_000_000, 1_400_000, 600_000, 2_000_000, 0), 1, 2, 1, 0);
        let mut view = Dashboard::new(&stats);
        view.sample.measures[0].1.used = (u64::MAX - 1, u64::MAX);
        let lines = screen(&view, 80, 24);
        assert!(row(&lines, "TLS key exchange").contains("18E/18E"));
        assert!(row(&lines, "INTERNET + LINK").contains("2,000,000 frames ·   2.0 GB"), "{}", row(&lines, "INTERNET + LINK"));
    }
}
