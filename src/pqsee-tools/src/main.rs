//! Repository tools for PQSee. Run from the repository root:
//!
//!   pqsee-tools community-check BASE MERGE HEAD   validate a pull request's report
//!   pqsee-tools community-summary                 summarize the accepted reports (Markdown)
//!   pqsee-tools community-import                  import the report of $GITHUB_EVENT_PATH's issue
//!   pqsee-tools bump-version [VERSION] [--check] [--root DIR]
//!                            pin a release in the manifest, installers and docs,
//!                            and start its section of the release notes
//!   pqsee-tools package-recipes SHA256SUMS [--root DIR]
//!                            write the Homebrew, Arch and winget recipes of a published release
//!   pqsee-tools zeek-compare --zeek-dir DIR --pqsee-dir DIR [--register FILE]
//!                            [--profile default|extended] [--report FILE]
//!   pqsee-tools zeek-stale RESULTS REGISTER PROFILE TIER
//!   pqsee-tools catalog-page [--check] [--root DIR]
//!                            write CATALOG.md from the identifier catalog
//!   pqsee-tools catalog-figure [--tex-only] [--root DIR]
//!                            write pqc-catalog.tex, and with pdflatex and magick its PDF and PNG

mod bump;
mod catalog;
mod community;
mod issue;
mod recipes;
mod zeek;

use std::path::Path;
use std::process::ExitCode;

fn usage() -> ExitCode {
    let text = include_str!("main.rs");
    let lines: Vec<&str> = text.lines().skip(2).take_while(|line| line.starts_with("//!")).collect();
    for line in lines {
        eprintln!("{}", line.trim_start_matches("//!").strip_prefix(' ').unwrap_or_default());
    }
    ExitCode::from(2)
}

fn fail(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("error: {message}");
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["community-check", base, merge, head] => match community::check_change(base, merge, head, &mut community::git) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => fail(error),
        },
        ["community-summary"] => match community::accepted() {
            Ok(reports) => {
                print!("{}", community::summary(&reports));
                ExitCode::SUCCESS
            }
            Err(error) => fail(error),
        },
        ["community-import"] => {
            let Ok(path) = std::env::var("GITHUB_EVENT_PATH") else { return fail("GITHUB_EVENT_PATH is not set") };
            let event = std::fs::read_to_string(&path).map_err(|error| error.to_string()).and_then(|text| {
                serde_json::from_str::<serde_json::Value>(&text).map_err(|error| error.to_string())
            });
            match event.and_then(|event| issue::process(&event["issue"], &mut issue::Gh)) {
                Ok(result) => {
                    println!("{result}");
                    ExitCode::SUCCESS
                }
                Err(error) => fail(error),
            }
        }
        ["bump-version", rest @ ..] => {
            let (mut check, mut root, mut version) = (false, bump::default_root(), None);
            let mut rest = rest.iter();
            while let Some(arg) = rest.next() {
                match *arg {
                    "--check" => check = true,
                    "--root" => match rest.next() {
                        Some(dir) => root = dir.into(),
                        None => return usage(),
                    },
                    _ if arg.starts_with('-') || version.is_some() => return usage(),
                    _ => version = Some(*arg),
                }
            }
            match bump::bump(&root, version, check) {
                Ok((version, changes)) => {
                    for name in &changes {
                        println!("{} {name}", if check { "Stale" } else { "Updating" });
                    }
                    if check && !changes.is_empty() {
                        eprintln!("Run `{}` and commit the updated files.", bump::COMMAND);
                        return ExitCode::FAILURE;
                    }
                    if !bump::notes_written(&root, &version) {
                        eprintln!("RELEASE_NOTES.md: replace each TODO of PQSee {version} with the changes.");
                        if check {
                            return ExitCode::FAILURE;
                        }
                    }
                    println!("PQSee {version} release instructions are in sync.");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    ExitCode::from(2)
                }
            }
        }
        ["package-recipes", sums, rest @ ..] => {
            let root = match rest {
                [] => bump::default_root(),
                ["--root", dir] => dir.into(),
                _ => return usage(),
            };
            match recipes::write(&root, Path::new(sums)) {
                Ok(version) => {
                    println!("The package recipes install PQSee {version}");
                    ExitCode::SUCCESS
                }
                Err(error) => fail(error),
            }
        }
        ["zeek-compare", rest @ ..] => {
            let mut options = std::collections::HashMap::new();
            let mut rest = rest.iter();
            while let Some(flag) = rest.next() {
                let known = ["--zeek-dir", "--pqsee-dir", "--register", "--profile", "--report"];
                match (known.contains(flag), rest.next()) {
                    (true, Some(value)) => {
                        options.insert(*flag, *value);
                    }
                    _ => return usage(),
                }
            }
            let profile = options.get("--profile").copied().unwrap_or("default");
            let (Some(zeek_dir), Some(pqsee_dir)) = (options.get("--zeek-dir"), options.get("--pqsee-dir")) else {
                return usage();
            };
            if !["default", "extended"].contains(&profile) {
                return usage();
            }
            let options = zeek::Options {
                zeek_dir: Path::new(zeek_dir),
                pqsee_dir: Path::new(pqsee_dir),
                register: options.get("--register").map(Path::new),
                profile,
                report: options.get("--report").map(Path::new),
            };
            match zeek::compare(&options) {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::FAILURE,
                Err(error) => fail(error),
            }
        }
        ["zeek-stale", results, register, profile, tier] => {
            match zeek::stale(Path::new(results), Path::new(register), profile, tier) {
                Ok(stale) => {
                    println!("{}", stale.join(" "));
                    ExitCode::SUCCESS
                }
                Err(error) => fail(error),
            }
        }
        ["catalog-page" | "catalog-figure", rest @ ..] => {
            let (mut flag, mut root) = (false, bump::default_root());
            root = root.canonicalize().unwrap_or(root);
            let wanted = if args[0] == "catalog-page" { "--check" } else { "--tex-only" };
            let mut rest = rest.iter();
            while let Some(arg) = rest.next() {
                match *arg {
                    "--root" => match rest.next() {
                        Some(dir) => root = dir.into(),
                        None => return usage(),
                    },
                    _ if *arg == wanted => flag = true,
                    _ => return usage(),
                }
            }
            if args[0] == "catalog-page" {
                match catalog::write_page(&root, flag) {
                    Ok(true) if flag => {
                        println!("CATALOG.md is current");
                        ExitCode::SUCCESS
                    }
                    Ok(false) => fail(format!("CATALOG.md is stale; run {}", catalog::PAGE_COMMAND)),
                    Ok(_) => {
                        println!("wrote {}", root.join("CATALOG.md").display());
                        ExitCode::SUCCESS
                    }
                    Err(error) => fail(error),
                }
            } else {
                match catalog::write_figure(&root, flag) {
                    Ok(files) => {
                        for file in files {
                            println!("wrote {}", file.display());
                        }
                        ExitCode::SUCCESS
                    }
                    Err(error) => fail(error),
                }
            }
        }
        _ => usage(),
    }
}
