//! Imports one validated community report from a GitHub issue. Issue text never
//! becomes a command or a path: the report's name is the hash of its contents.

use crate::community::{Check, metadata_path, report_path, require, validate, validate_metadata};
use regex::Regex;
use serde_json::{Value, json};
use std::sync::LazyLock;

pub const TITLE: &str = "Community PQC adoption report";
const REPOSITORY: &str = "repos/ncsa/pqsee";

/// An HTTP failure of the GitHub API, with its status when the server sent one.
#[derive(Debug)]
pub struct ApiError {
    pub status: Option<u16>,
    pub message: String,
}

/// The GitHub REST API of the repository, relative to `repos/ncsa/pqsee`.
pub trait Api {
    fn call(&mut self, method: &str, endpoint: &str, body: Option<Value>) -> Result<Value, ApiError>;
}

/// The API through the `gh` CLI, which reads the token from `GH_TOKEN` or `GITHUB_TOKEN`.
pub struct Gh;

impl Api for Gh {
    fn call(&mut self, method: &str, endpoint: &str, body: Option<Value>) -> Result<Value, ApiError> {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut command = Command::new("gh");
        command.args(["api", "--include", "--method", method, &format!("{REPOSITORY}{endpoint}")]);
        if body.is_some() {
            command.args(["--input", "-"]);
        }
        let failed = |message: String| ApiError { status: None, message };
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| failed(format!("gh: {error}")))?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        if let Some(body) = &body {
            stdin.write_all(body.to_string().as_bytes()).map_err(|error| failed(format!("gh: {error}")))?;
        }
        drop(stdin);
        let output = child.wait_with_output().map_err(|error| failed(format!("gh: {error}")))?;
        let text = String::from_utf8_lossy(&output.stdout);
        // --include puts the status line and the headers before the body.
        let status = text.lines().next().and_then(|line| line.split_whitespace().nth(1)?.parse::<u16>().ok());
        let body = text.split_once("\r\n\r\n").or_else(|| text.split_once("\n\n")).map_or("", |(_, body)| body);
        if !output.status.success() || status.is_none_or(|status| status >= 400) {
            let message = format!("{method} {endpoint}: {}", String::from_utf8_lossy(&output.stderr).trim());
            return Err(ApiError { status, message });
        }
        if body.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(body).map_err(|error| ApiError { status, message: format!("{method} {endpoint}: {error}") })
    }
}

/// The report, and its metadata when a second CSV block follows.
pub fn parse_all(body: &str) -> Check<Vec<(String, Vec<u8>)>> {
    static BLOCKS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("^```csv\n([^`]+\n)```(?:\n\n```csv\n([^`]+\n)```)?\n?$").expect("valid pattern"));
    let body = body.replace("\r\n", "\n");
    let Some(blocks) = BLOCKS.captures(&body) else {
        return Err("Expected the report CSV block, optionally followed by its metadata CSV block".into());
    };
    let raw = blocks[1].as_bytes().to_vec();
    let path = report_path(&raw);
    validate(&path, &raw, None)?;
    let mut files = vec![(path.clone(), raw.clone())];
    if let Some(metadata) = blocks.get(2) {
        let metadata = metadata.as_str().as_bytes().to_vec();
        validate_metadata(&metadata_path(&path), &metadata, Some((&path, &raw)))?;
        files.push((metadata_path(&path), metadata));
    }
    Ok(files)
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() { ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// Decodes base64, skipping the line breaks and other characters outside the alphabet.
fn base64_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut bits, mut count) = (0u32, 0);
    for value in text.bytes().filter_map(|c| ALPHABET.iter().position(|&a| a == c)) {
        bits = bits << 6 | value as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

fn api_error(error: ApiError) -> String {
    error.message
}

fn store(api: &mut dyn Api, path: &str, raw: &[u8], number: u64) -> Check<&'static str> {
    let endpoint = format!("/contents/{path}");
    for attempt in 0..3 {
        match api.call("GET", &format!("{endpoint}?ref=main"), None) {
            Ok(existing) => {
                let content = base64_decode(existing["content"].as_str().unwrap_or_default());
                let content = String::from_utf8_lossy(&content).replace("\r\n", "\n");
                require(content.as_bytes() == raw, "A different report already uses this filename")?;
                return Ok("duplicate");
            }
            Err(error) if error.status != Some(404) => return Err(api_error(error)),
            Err(_) => {}
        }
        // No SHA is supplied, so GitHub cannot overwrite an existing report.
        let body = json!({
            "branch": "main",
            "message": format!("Add community PQC adoption report (#{number})"),
            "content": base64_encode(raw),
        });
        match api.call("PUT", &endpoint, Some(body)) {
            Ok(_) => return Ok("accepted"),
            Err(error) if matches!(error.status, Some(409 | 422)) && attempt < 2 => {
                std::thread::sleep(std::time::Duration::from_secs(attempt + 1));
            }
            Err(error) => return Err(api_error(error)),
        }
    }
    unreachable!("the last attempt returns")
}

/// Validates the report of an issue, adds it to `main` and closes the issue.
pub fn process(issue: &Value, api: &mut dyn Api) -> Check<&'static str> {
    if issue["title"] != TITLE || issue.get("pull_request").is_some() {
        return Ok("ignored");
    }
    let body = issue["body"].as_str().unwrap_or_default();
    let files = parse_all(body)?;
    let number = issue["number"].as_u64().ok_or("Invalid issue number")?;
    let endpoint = format!("/issues/{number}");
    let current = api.call("GET", &endpoint, None).map_err(api_error)?;
    if current["state"] != "open" || current["title"] != TITLE || current["body"] != issue["body"] {
        return Ok("changed or closed");
    }
    let mut results = Vec::new();
    for (path, raw) in &files {
        results.push(store(api, path, raw, number)?);
    }
    let result = if results.contains(&"accepted") { "accepted" } else { results[0] };
    api.call("PATCH", &endpoint, Some(json!({"state": "closed", "state_reason": "completed"}))).map_err(api_error)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::community::tests::{ROW, metadata_pair};
    use crate::community::{DIRECTORY, HEADER};

    /// Answers API calls from a script and records them.
    struct Scripted {
        answers: Vec<Result<Value, ApiError>>,
        calls: Vec<(String, String, Option<Value>)>,
    }

    impl Scripted {
        fn new(answers: Vec<Result<Value, ApiError>>) -> Self {
            Scripted { answers: answers.into_iter().rev().collect(), calls: Vec::new() }
        }
    }

    impl Api for Scripted {
        fn call(&mut self, method: &str, endpoint: &str, body: Option<Value>) -> Result<Value, ApiError> {
            self.calls.push((method.into(), endpoint.into(), body));
            self.answers.pop().expect("an answer for each call")
        }
    }

    fn status(code: u16) -> Result<Value, ApiError> {
        Err(ApiError { status: Some(code), message: format!("HTTP {code}") })
    }

    #[test]
    fn base64_round_trips() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let encoded = base64_encode(data);
            assert_eq!(encoded.len() % 4, 0);
            // GitHub wraps the content it returns.
            assert_eq!(base64_decode(&encoded.replace('=', "").chars().flat_map(|c| [c, '\n']).collect::<String>()), data);
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
    }

    #[test]
    fn issue_accepts_a_report_with_its_metadata() {
        let ((path, report), (meta_path, metadata)) = metadata_pair(&[]);
        let text = |raw: &[u8]| String::from_utf8(raw.to_vec()).unwrap();
        let body = format!("```csv\n{}```\n\n```csv\n{}```", text(&report), text(&metadata));
        assert_eq!(parse_all(&body).unwrap(), vec![(path, report), (meta_path, metadata)]);
        assert!(parse_all(&body.replace("AS38\n", "AS39\n")).is_err());
    }

    #[test]
    fn issue_import_is_create_only_and_closes_after_commit() {
        let raw = format!("{HEADER}\n{ROW}\n");
        let body = format!("```csv\n{raw}```").replace('\n', "\r\n");
        let event = json!({"title": TITLE, "number": 42, "state": "open", "body": body});

        let mut api = Scripted::new(vec![Ok(event.clone()), status(404), Ok(json!({})), Ok(json!({}))]);
        assert_eq!(process(&event, &mut api).unwrap(), "accepted");
        let (method, endpoint, create) = &api.calls[2];
        assert_eq!(method, "PUT");
        assert!(endpoint.starts_with(&format!("/contents/{DIRECTORY}/")));
        let create = create.as_ref().unwrap();
        assert_eq!(base64_decode(create["content"].as_str().unwrap()), raw.as_bytes());
        assert_eq!(create["branch"], "main");
        assert!(create.get("sha").is_none());
        let (method, endpoint, close) = api.calls.last().unwrap();
        assert_eq!((method.as_str(), endpoint.as_str()), ("PATCH", "/issues/42"));
        assert_eq!(close.as_ref().unwrap(), &json!({"state": "closed", "state_reason": "completed"}));

        let existing = json!({"content": base64_encode(raw.as_bytes())});
        let mut api = Scripted::new(vec![Ok(event.clone()), Ok(existing), Ok(json!({}))]);
        assert_eq!(process(&event, &mut api).unwrap(), "duplicate");
        let methods: Vec<&str> = api.calls.iter().map(|(method, ..)| method.as_str()).collect();
        assert_eq!(methods, ["GET", "GET", "PATCH"]);

        let failed = Err(ApiError { status: Some(500), message: "failed write".into() });
        let mut api = Scripted::new(vec![Ok(event.clone()), status(404), failed]);
        assert!(process(&event, &mut api).is_err());
        assert_eq!(api.calls.len(), 3);
    }

    #[test]
    fn ignores_unrelated_and_rejects_malformed_issues() {
        let mut api = Scripted::new(Vec::new());
        assert_eq!(process(&json!({"title": "Bug report"}), &mut api).unwrap(), "ignored");
        for body in ["".to_string(), "```csv\nprivate\n```".into(), format!("```csv\n{HEADER}\n{ROW}\n```\nextra")] {
            assert!(process(&json!({"title": TITLE, "body": body}), &mut api).is_err(), "{body}");
        }
        assert!(api.calls.is_empty());
    }
}
