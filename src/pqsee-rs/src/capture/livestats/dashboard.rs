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
use std::sync::mpsc::Receiver;
use tui::Key;

const HISTORY: usize = 120;
/// The widest frame. Wider terminals center it.
const MAX_WIDTH: usize = 110;
/// The narrowest frame that sets the catalog beside the events.
const SPLIT_MIN: usize = 72;
/// Columns of the layer table, each with the space before it.
const LABEL: usize = 20;
const OFFERED: usize = 10;
const BAR: usize = BAR_WIDTH + 1;
const PERCENT: usize = 7;
const USED: usize = 10;
const COUNT: usize = 5;
/// The narrowest algorithm name worth a column.
const NAME_MIN: usize = 12;
/// A catalog row: a type, then the identifiers seen of those listed.
const CATALOG: usize = 23;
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

fn ratio((part, all): (u64, u64)) -> String {
    format!("{}/{}", compact(part), compact(all))
}

struct Sample {
    elapsed: u64,
    records: u64,
    pqc_records: u64,
    packet_rate: u64,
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
            for row in rows.iter().copied().filter(|&r| stats.has(r)) {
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
            packet_rate: counts.packet_rate.round() as u64,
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
        }
    }
}

struct Dashboard {
    sample: Sample,
    source: String,
    replay: bool,
    extended: bool,
    chart: bool,
    history: VecDeque<f64>,
    paused: bool,
    help: bool,
    detail: bool,
    /// The detail lists the sovereign PQC in use instead of the row's algorithms.
    sovereign: bool,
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
            source: printable(&stats.setup.interface),
            replay: stats.setup.replay.is_some(),
            extended: stats.setup.extended,
            chart: true,
            history: VecDeque::with_capacity(HISTORY),
            paused: false,
            help: false,
            detail: false,
            sovereign: false,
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
            Key::Layer(n) => self.select(n),
            // The table lists Application first, so "next" moves down.
            Key::PreviousLayer => self.select(current % APPLICATION + 1),
            Key::NextLayer => self.select(if current == 1 { APPLICATION } else { current - 1 }),
            // Esc backs out one step: the help, then the details, then the selected layer.
            Key::Back => {
                if self.help {
                    self.help = false;
                } else if self.detail {
                    self.detail = false;
                    self.sovereign = false;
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
                self.sovereign = false;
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
                self.sovereign = false;
                let count = self.measures(APPLICATION).count().max(1);
                let inside = layer == APPLICATION;
                if key == Key::ScrollDown {
                    if inside && self.measure + 1 < count {
                        self.measure += 1;
                    } else {
                        self.select(if layer == 1 { APPLICATION } else { layer - 1 });
                    }
                } else if inside && self.measure > 0 {
                    self.measure -= 1;
                } else if inside {
                    self.select(1);
                } else {
                    self.select(layer + 1);
                    if layer + 1 == APPLICATION {
                        self.measure = count - 1;
                    }
                }
                self.offset = 0;
            }
            // d opens the row's algorithms, then the sovereign PQC in use, if any, then closes.
            Key::ToggleDetail => {
                self.layer = Some(current);
                if !self.detail {
                    self.detail = true;
                    self.sovereign = false;
                } else if !self.sovereign && self.sample.sovereign.0.used > 0 {
                    self.sovereign = true;
                } else {
                    self.detail = false;
                    self.sovereign = false;
                }
                self.offset = 0;
            }
            Key::PageUp | Key::PageDown => {
                self.layer = Some(current);
                self.detail = true;
                let count = if self.sovereign {
                    self.sample.sovereign.1.len()
                } else {
                    self.selected().map_or(0, |m| m.names.len())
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
        if self.sovereign {
            return self.sovereign_lines(inner);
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
                let line = fitted(left, name_width).add(Style::Plain, right);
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
            let highlight = self.layer == Some(n);
            let cursor = highlight && n != APPLICATION;
            let label = Self::label(name, true, highlight, cursor, g);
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
                2 => {
                    let rate = format!("{} pkt/s", compact(self.sample.packet_rate));
                    let full = format!("{} IP packets{}{rate}", grouped(c.ipv4 + c.ipv6), g.dot);
                    let text = if LABEL + full.len() <= inner { full } else { rate };
                    Self::text_row(label, Line::of(Style::Plain, text))
                }
                _ => {
                    let text = if c.packets == 0 {
                        format!("Idle{}{}", g.dot, self.sample.rate)
                    } else {
                        let link = link_name(traffic.linktype);
                        [
                            format!("{link}{d}{} frames{d}{}{d}{}", grouped(c.packets), bytes_text(c.bytes), self.sample.rate, d = g.dot),
                            format!("{link}{d}{} frames{d}{}", compact(c.packets), self.sample.rate, d = g.dot),
                            format!("{link} {}", self.sample.rate),
                        ]
                        .into_iter()
                        .find(|text| LABEL + text.len() <= inner)
                        .unwrap_or_else(|| link.to_string())
                    };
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
                for event in self.sample.wire.iter().filter(|e| e.source.layer() == n).take(extra) {
                    lines.push(boxed(g, vec![(self.wire_line(event, inner), inner)]));
                    extra -= 1;
                }
            }
        }
        lines
    }

    /// The most recent events, newest first: time, server, type and algorithm.
    fn event_lines(&self, rows: usize, width: usize) -> Vec<Line> {
        let count = rows.min(MAX_EVENTS);
        // The newest event comes first.
        let mut events = self.sample.events.iter().take(count);
        // Keep room for X25519+ML-KEM-768 on compact screens whenever the types allow it.
        let type_width = events
            .clone()
            .map(|event| components::lookup(event.name).0.len())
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
            .map(|event| match components::lookup(event.name).1 {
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
            let (kind, (classical, pqc)) = components::lookup(event.name);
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

    // Six kinds when they fit, otherwise KEMs and signatures with a total.
    fn catalog_lines(&self, rows: usize, g: &Glyphs) -> Vec<Line> {
        let row = |label: &str, counts: CatalogCounts| {
            Line::of(Style::Plain, format!("{label:<13}"))
                .add(
                    if counts.used == 0 { Style::Dim } else { Style::Good },
                    format!("{:>3}", counts.used),
                )
                .add(Style::Dim, format!(" of {:>3}", counts.total))
        };
        // A sovereign PQC algorithm in use turns its row bold orange.
        let sovereign = |counts: CatalogCounts| {
            if counts.used == 0 {
                row("Sovereign PQC", counts)
            } else {
                Line::of(Style::Alert, format!("{:<13}{:>3} of {:>3}", "Sovereign PQC", counts.used, counts.total))
            }
        };
        let mut lines = Vec::new();
        let mut total = CatalogCounts::default();
        for counts in self.sample.catalog.values() {
            total.total += counts.total;
            total.used += counts.used;
        }
        // Each type and the sovereign row; Total, also in the key line, when there is room.
        if rows > self.sample.catalog.len() {
            for (kind, label) in components::TYPES {
                if let Some(&counts) = self.sample.catalog.get(kind) {
                    lines.push(row(label, counts));
                }
            }
        } else {
            for (suffix, label) in [("kem", "All KEMs"), ("signature", "All sigs.")] {
                let mut counts = CatalogCounts::default();
                for (kind, part) in &self.sample.catalog {
                    if kind.ends_with(suffix) {
                        counts.total += part.total;
                        counts.used += part.used;
                    }
                }
                lines.push(row(label, counts));
            }
        }
        // A rule sets the sovereign row apart: its algorithms are also counted
        // in the types above. Total, also in the key line, comes with the rule.
        if rows >= lines.len() + 3 {
            lines.push(row("Total", total));
        }
        if rows >= lines.len() + 2 {
            lines.push(Line::of(Style::Dim, g.rule.repeat(CATALOG)));
        }
        // The sovereign row stays when the panel is short.
        lines.truncate(rows.saturating_sub(1));
        if rows > 0 {
            lines.push(sovereign(self.sample.sovereign.0));
        }
        lines.resize_with(rows, Line::default);
        lines
    }

    fn help_entries(g: &Glyphs) -> [(&str, &'static str); 15] {
        [
            (g.arrows.0, "move the cursor"),
            ("1-4", "jump to a layer"),
            (g.arrows.1, "previous/next layer"),
            ("d", "row algorithms, sovereign"),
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
        let (host, port) = match destination.rsplit_once(':') {
            Some((host, port)) if port.parse::<u16>().is_ok() && (!host.contains(':') || host.starts_with('[')) => (host, Some(port)),
            _ => (destination, None),
        };
        use std::hash::{Hash, Hasher};
        let mut hasher = std::hash::DefaultHasher::new();
        host.hash(&mut hasher);
        let masked = format!("server-{:04x}", hasher.finish() & 0xffff);
        port.map_or(masked.clone(), |port| format!("{masked}:{port}"))
    }

    /// The key exchanges by server, with who should upgrade: the server when
    /// the client offered PQC, the client when it offered none.
    fn target_lines(&self, rows: usize, width: usize) -> Vec<Line> {
        let client = if width >= 64 { CLIENT } else { 0 };
        let destination = width.saturating_sub(PROTOCOL + client + CHOICE + ACTION + COUNT + 1).max(1);
        let mut lines = Vec::with_capacity(rows);
        let mut header = Line::of(Style::Dim, fit("SERVER", destination)).add(Style::Dim, fit(" PROTO", PROTOCOL));
        if client > 0 {
            header = header.add(Style::Dim, fit(" CLIENT OFFERED", client));
        }
        header = header
            .add(Style::Dim, fit(" SERVER CHOSE", CHOICE))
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
                .add(chose, format!(" {}", fit(&clip(&key.chosen, CHOICE - 1), CHOICE - 1)))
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
        let mut room = width.saturating_sub(status.len());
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
        take(&mut left, LAYERS.len());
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
            self.sample.catalog.len() + 3
        } else {
            MAX_EVENTS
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
                rule.title_before(fw - 5, vec![(Style::Dim, "? closes".into())]);
                frame.push(rule.line());
                for line in self.help_lines(inner, g).into_iter().take(panel) {
                    frame.push(boxed(g, vec![(line, inner)]));
                }
            } else if self.targets {
                rule.title(1, title("UPGRADE TARGETS"));
                rule.title_before(fw - 5, vec![(Style::Dim, "t closes".into())]);
                frame.push(rule.line());
                for line in self.target_lines(panel, inner) {
                    frame.push(boxed(g, vec![(line, inner)]));
                }
            } else if split {
                rule.mark(divider, g.tee.0);
                rule.title(1, title("RECENT PQC EVENTS"));
                rule.title(divider + 1, title("Unique PQC Seen"));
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
                    match std::fs::write("pqsee-live-snapshot.txt", text) {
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
        assert!(lines[0].starts_with("┏━ PQSee 0.") && lines[0].ends_with("━┓"), "{}", lines[0]);
        assert!(lines[0].contains("LIVE test0") && lines[0].contains("PQC records 6/11 · 54.5%"));
        assert!(lines[1].contains("100% │ PQC share of records over time"));
        assert!(lines[2].ends_with("* ┃") && lines[3].contains("  0% │"));
        assert!(lines[4].starts_with("┣━ LAYER ━"), "{}", lines[4]);
        for title in ["OFFERED", "PQC IN USE", "TOP ALGORITHM"] {
            assert!(lines[4].contains(title), "{}", lines[4]);
        }
        for (line, start) in lines[5..17].iter().zip([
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
            "┃  INTERNET",
            "┃  LINK",
        ]) {
            assert!(line.starts_with(start), "{line}");
            assert_eq!(line.chars().count(), 79);
            assert!(line.ends_with(" ┃"), "{line}");
        }
        assert!(lines[6].contains("1/2 ███░░░  50.0%       1/2 ✓X25519MLKEM768    1"), "{}", lines[6]);
        assert!(lines[5].contains("key exchanges"));
        assert!(lines[15].contains("4,180 IP packets · 0 pkt/s"));
        assert!(lines[16].contains("Ethernet · 4,200 frames · 4.2 MB"));
        assert!(lines[17].starts_with("┣━ RECENT PQC EVENTS ━") && lines[17].contains("┳━ Unique PQC Seen ━"));
        for (line, (event, catalog)) in lines[18..22].iter().zip([
            // The newest event comes first.
            ("Signature    MLDSA44", "All KEMs       2 of 235"),
            ("Signature    ML-DSA-65", "All sigs.      2 of 700"),
            ("Signature    MLDSA44", "───────────────────────"),
            ("Signature    ML-DSA-65", "Sovereign PQC  0 of 126"),
        ]) {
            assert!(line.contains(event) && line.contains(catalog), "{line}");
        }
        assert!(lines[22].starts_with("┗━") && lines[22].contains('┻') && lines[22].ends_with("━┛"));
        assert!(lines[23].starts_with("↑↓ select  d details") && lines[23].contains("q quit"));
        assert!(lines[23].ends_with("4/935 Unique PQC Seen"), "{}", lines[23]);
        let divider = lines[17].chars().position(|c| c == '┳');
        for line in &lines[18..22] {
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
        assert!(expanded[16..].iter().any(|line| line.contains("Stateful sig   0 of   8")));
        assert!(row(&expanded, "Sovereign PQC").contains("0 of 126"));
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
            stats.record(Kind::Ssl, &format!(r#"{{"ts":{},"uid":"{uid}","curve":"X25519MLKEM768","pqsee.transport":"quic","server_name":"www.example.org","id.resp_p":443}}"#, 1_700_000_000 + ts));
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
    fn events_stay_newest_first_by_record_time() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        let at = |seconds: i64| stats.record(Kind::Ssl, &format!(r#"{{"ts":{},"curve":"X25519MLKEM768"}}"#, 1_700_000_000 + seconds));
        // Records arrive when connections end, not in the order they started.
        for seconds in [30, 10, 50, 20, 40, 60] {
            at(seconds);
        }
        let times = |stats: &LiveStats| -> Vec<i64> {
            lock(&stats.counts).pqc_events.iter().map(|e| e.time.unwrap().as_second() - 1_700_000_000).collect()
        };
        assert_eq!(times(&stats), [60, 50, 40, 30, 20, 10]);
        // An older record that arrives late does not displace newer events.
        at(5);
        assert_eq!(times(&stats), [60, 50, 40, 30, 20, 10]);
        // One in between takes its place, and the oldest gives way.
        at(35);
        assert_eq!(times(&stats), [60, 50, 40, 35, 30, 20]);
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
        stats.record(
            Kind::Ssl,
            &format!(
                r#"{{"ts":{}.25,"curve":"SecP384r1MLKEM1024"}}"#,
                time.timestamp().as_second()
            ),
        );
        stats.record(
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
        assert!(lines[first].ends_with("┃ All KEMs       1 of 235 ┃"), "{}", lines[first]);
    }

    #[test]
    fn combined_offers_count_each_client_record_once_and_ignore_servers() {
        let stats = stats(true);
        stats.record(
            Kind::Ssl,
            r#"{"client_curves":[4588,29],"client_key_share_groups":[4588],"sigalgs":[5],"hashalgs":[9]}"#,
        );
        stats.record(
            Kind::Ssl,
            r#"{"client_curves":[29],"sigalgs":[5],"hashalgs":[9],"pqsee.transport":"quic"}"#,
        );
        stats.record(Kind::Ssh, r#"{"pqsee.client_kex_algorithms":["curve25519-sha256"],"pqsee.server_kex_algorithms":["mlkem768x25519-sha256"]}"#);
        stats.record(
            Kind::Ssh,
            r#"{"pqsee.server_kex_algorithms":["mlkem768x25519-sha256"]}"#,
        );
        stats.record(
            Kind::Ssh,
            r#"{"pqsee.client_kex_algorithms":["mlkem768x25519-sha256"]}"#,
        );
        stats.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768"}"#);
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
        stats.record(Kind::Ssl, r#"{"curve":"x25519"}"#);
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
        stats.record(Kind::Ssl, r#"{"uid":"CQuic1","curve":"X25519MLKEM768"}"#);
        view.refresh_sample(&stats);
        assert_eq!((view.sample.pqc_records, view.sample.records), (2, 4));
    }

    #[test]
    fn chart_and_log_count_usage_and_ignore_offers() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        assert!(view.history.is_empty());
        assert!(screen(&view, 80, 24)[2].contains("Waiting for protocol records"));
        assert!(row(&screen(&view, 80, 24), "RECENT PQC EVENTS").contains("Unique PQC Seen"));
        assert!(screen(&view, 80, 24)[18].contains("Waiting for PQC use"));
        stats.record(Kind::Ssl, r#"{"client_curves":[4588],"curve":"x25519"}"#);
        view.refresh_sample(&stats);
        assert_eq!(view.history[0], 0.);
        assert!(view.sample.events.is_empty());
        stats.record(
            Kind::X509,
            r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#,
        );
        view.refresh_sample(&stats);
        assert_eq!(view.history[1], 0.5);
        assert_eq!(view.sample.events.len(), 1);
        assert!(screen(&view, 80, 24)[0].contains("1/2 · 50.0%"));
        for _ in 0..HISTORY {
            stats.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768","pqsee.transport":"quic"}"#);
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
                assert!(text.matches(" Unique PQC Seen ━").count() <= 1 && text.matches("RECENT PQC EVENTS").count() <= 1);
                let fw = (cols - 1).min(MAX_WIDTH);
                let left = (cols - 1 - fw) / 2;
                for (_, name, _) in LAYERS {
                    let line = row(&lines, name);
                    assert_eq!(line.chars().nth(left), Some('┃'), "{line}");
                    assert_eq!(line.chars().count(), left + fw, "{line}");
                }
                if cols >= 80 && rows >= 24 {
                    assert!(text.contains("Unique PQC Seen") && text.contains("RECENT PQC EVENTS"));
                    assert!(text.contains("very-long-al"), "{text}");
                }
            }
        }
    }

    #[test]
    fn catalog_counts_identifiers_seen_of_each_type() {
        let mut view = Dashboard::new(&stats(true));
        assert_eq!(view.sample.catalog.len(), 6);
        assert_eq!(view.sample.catalog_size, 935);
        view.key(Key::ToggleChart);
        let lines = screen(&view, 80, 24);
        for (name, total) in [
            ("KEM", 95),
            ("Hybrid KEM", 140),
            ("Signature", 395),
            ("Hybrid sig.", 260),
            ("Composite", 37),
            ("Stateful sig", 8),
            ("Sovereign PQC", 126),
        ] {
            let catalog = format!("┃ {name:<13}  0 of {total:>3} ┃");
            assert!(lines.iter().any(|line| line.ends_with(&catalog)), "{catalog}\n{}", lines.join("\n"));
        }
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
        // d alone opens the row's algorithms and closes again without sovereign PQC.
        view.key(Key::ToggleDetail);
        view.key(Key::ToggleDetail);
        assert!(!view.detail && !view.sovereign);

        stats.record(Kind::Ssl, r#"{"curve":"curveSM2MLKEM768"}"#);
        view.refresh_sample(&stats);
        let (counts, seen) = &view.sample.sovereign;
        assert_eq!((counts.used, counts.total), (1, 126));
        assert_eq!((seen[0].name, seen[0].origin, seen[0].records), ("curveSM2MLKEM768", "China", 1));
        assert_eq!(orange(&view), Some(true));
        let lines = screen(&view, 80, 24);
        assert!(row(&lines, "Sovereign PQC").ends_with("Sovereign PQC  1 of 126 ┃"));
        // The status line carries the marker at every width, in bold orange.
        assert!(lines[0].contains(" · SOVEREIGN PQC 1 "), "{}", lines[0]);
        assert!(view.status_rule(79, &UTF8).render(79, true).contains("\x1b[1;38;5;208mSOVEREIGN PQC 1"));
        for width in [60, 40, 30] {
            let line = view.status_rule(width, &UTF8).render(width, false);
            assert!(line.contains("SOVEREIGN PQC 1") || line.contains("SOV 1"), "{line}");
        }

        // d: the row's algorithms, then the sovereign PQC, then closed.
        view.key(Key::ToggleDetail);
        assert!(view.detail && !view.sovereign);
        view.key(Key::ToggleDetail);
        assert!(view.detail && view.sovereign);
        let lines = screen(&view, 80, 24);
        let title = row(&lines, "SOVEREIGN PQC 1 of 126");
        assert!(title.starts_with("┃      SOVEREIGN"), "{title}");
        assert!(row(&lines, "curveSM2MLKEM768  China").contains("China · Hybrid KEM · 1 record"));
        view.key(Key::ToggleDetail);
        assert!(!view.detail && !view.sovereign);
        // Moving the cursor returns the detail to the rows.
        view.key(Key::ToggleDetail);
        view.key(Key::ToggleDetail);
        view.key(Key::ScrollDown);
        assert!(view.detail && !view.sovereign);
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
        stats.record(Kind::Ssl, r#"{"client_curves":[4588],"curve":"unknown-65535"}"#);
        assert_eq!(Sample::read(&stats).unique, 0);

        group(false, true, 0x11ec);
        group(false, true, 0x11ec);
        stats.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768","pqsee.transport":"quic"}"#);
        let sample = Sample::read(&stats);
        assert_eq!(sample.unique, 1);
        assert_eq!(sample.catalog["hybrid-kem"].used, 1);

        group(false, false, 0x11ec);
        stats.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768","pqsee.transport":"tcp"}"#);
        stats.record(
            Kind::X509,
            r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#,
        );
        let mut view = Dashboard::new(&stats);
        view.chart = false;
        let lines = screen(&view, 80, 24);
        assert!(row(&lines, "┃ Hybrid KEM ").ends_with("1 of 140 ┃"));
        assert!(row(&lines, "┃ Signature ").ends_with("1 of 395 ┃"));
        assert!(lines[23].ends_with("2/935 Unique PQC Seen"));
        view.key(Key::Pause);
        group(false, false, 0x0201);
        let frozen = screen(&view, 80, 24);
        assert!(frozen[0].contains("FROZEN") && frozen[23].contains("p resume"));
        assert!(frozen[23].ends_with("2/935 Unique PQC Seen"));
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
                    for hidden in ["TCP", "UDP", "IPv4", "IPv6", "App Trans"] {
                        assert!(!screen.contains(hidden), "{screen}");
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
        view.key(Key::ScrollDown);
        view.key(Key::ScrollDown);
        assert_eq!(view.layer, Some(1));
        view.key(Key::ScrollDown);
        assert_eq!((view.layer, view.measure), (Some(APPLICATION), 0));
        view.key(Key::ScrollUp);
        assert_eq!(view.layer, Some(1));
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
            stats.record(Kind::Ssl, &format!(r#"{{"curve":"group-{n:02}"}}"#));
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
        stats.record(Kind::Ssl, r#"{"curve":"x25519"}"#);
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
        stats.record(Kind::Ssl, r#"{"curve":"unknown-65535"}"#);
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
            stats.record(Kind::Ssl, r#"{"curve":"x25519","server_name":"api.example.com","id.resp_h":"192.0.2.10","id.resp_p":443,"client_curves":[4588,29],"client_key_share_groups":[4588,29]}"#);
        }
        // The client offered no PQC: upgrade the client.
        stats.record(Kind::Ssl, r#"{"curve":"secp256r1","server_name":"legacy.example.org","id.resp_p":443,"client_curves":[23,29]}"#);
        // PQC in use.
        stats.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768","server_name":"pq.example.net","id.resp_p":443,"client_curves":[4588,29],"pqsee.transport":"quic"}"#);
        // SSH without a client list: either side.
        stats.record(Kind::Ssh, r#"{"kex_alg":"curve25519-sha256","id.resp_h":"2001:db8::5","id.resp_p":22}"#);
        // No server to name: not a target.
        stats.record(Kind::Ssl, r#"{"curve":"x25519"}"#);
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
        stats.progress(&counters(2_000_000, 1_400_000, 600_000, 2_000_000, 0), 1, 2, 1);
        let mut view = Dashboard::new(&stats);
        view.sample.measures[0].1.used = (u64::MAX - 1, u64::MAX);
        let lines = screen(&view, 80, 24);
        assert!(row(&lines, "TLS key exchange").contains("18E/18E"));
        assert!(row(&lines, "INTERNET").contains("2,000,000 IP packets"));
    }
}
