# Testing PQSee locally

Run these commands from the root of the repository in the same shell.
The build script builds the release and saves the executable path Cargo reports in `bin`.

```sh
bin=$(scripts/build-pqsee.sh)
"$bin" --version
```

Each command below writes its results to a new folder in `/tmp`. Remove the folder before a second run, or choose another name, because `pqsee` refuses an existing output folder.

## Sovereign PQC row and the `d` key

A replay needs no `sudo`. `--speed 0.05` slows the replay so you have time to press keys.

```sh
"$bin" analyze data/pqc-pcaps/profiles/02-tls-sovereign.pcap --live --tui --extended --speed 0.05 /tmp/sov-test
```

- The `Sovereign PQC` row, below a rule, turns bold orange and reaches `8 of 167`.
- The top line shows a bold orange `SOVEREIGN PQC 8`, or `SOV 8` in a narrow terminal.
- The first `d` lists the algorithms of the selected row.
- The second `d` lists the traditional algorithms in use, by transition priority.
- The third `d` lists the sovereign PQC algorithms, with the national program of each. `curveSM2MLKEM768` and `Aigis-sig1` are two of them.
- The fourth `d` closes the list. `q` quits, and the summary table follows the report.

## Automatic theme

```sh
"$bin" analyze data/pqc-pcaps/real/real-handshakes.pcap --live --tui --extended /tmp/theme-test
TERM=linux "$bin" analyze data/pqc-pcaps/real/real-handshakes.pcap --live --tui --extended /tmp/theme-test2
```

The first command opens in NEON, with rounded corners. The second opens in the classic theme. To force a theme, put `PQSEE_THEME=classic`, `neon` or `matrix` before the command. `v` cycles through the themes.

## Summary after Ctrl+C or the end of the duration

```sh
sudo "$bin" analyze -i auto --live --tui --extended --duration 300 /tmp/live-test
```

Open a website, then press Ctrl+C. The report and the summary table follow. Without Ctrl+C, the same summary appears after 300 seconds. Leave out `--tui` to test the printed view.

## Installer default of 300 seconds

```sh
REPO=$PWD
mkdir -p /tmp/inst && cd /tmp/inst && bash "$REPO/install.sh" live
```

The capture stops after 300 seconds. The script still downloads the released binary named in `install.sh`, so this tests the installer default, not the dashboard of your build.

## Tests and checks

```sh
(cd src/pqsee-rs && env -u RUSTFLAGS cargo test && env -u RUSTFLAGS cargo clippy --all-targets)
(cd src/pqsee-tools && env -u RUSTFLAGS cargo test && env -u RUSTFLAGS cargo clippy --all-targets)
cargo run -q --manifest-path src/pqsee-tools/Cargo.toml -- bump-version --check
```

The second crate, [`src/pqsee-tools`](src/pqsee-tools), holds the repository tools: the community report checks, the bump script, the Zeek comparator and the catalog page and figure generators. It is not published. `env -u RUSTFLAGS` drops a `RUSTFLAGS` such as `-Awarnings` from the shell, so the compiler and clippy report every warning.

## The catalog page and figure

[`CATALOG.md`](CATALOG.md) and the figure `pqc-catalog.tex`, `.pdf` and `.png` are generated from [`pqc-identifiers.csv`](src/pqsee-rs/data/pqc-identifiers.csv). Rebuild them after the catalog changes:

```sh
cargo run -q --manifest-path src/pqsee-tools/Cargo.toml -- catalog-figure   # needs pdflatex; the PNG needs ImageMagick
cargo run -q --manifest-path src/pqsee-tools/Cargo.toml -- catalog-page     # --check fails when CATALOG.md is stale
```

`catalog-page` keeps the hand-written paragraph between the page title and the generated part. Run `catalog-figure` first, so the page links the PNG. The pqsee-tools tests fail when `CATALOG.md` is stale. Some pqsee tests pin catalog counts, such as `PQC catalog 1299 identifiers` in the live view, so update them with the catalog.
