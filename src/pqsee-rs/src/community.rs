//! Sending a community report to the PQSee intake service, or, when that
//! fails, opening the intake page with the report filled in.
use std::process::Command;

fn encode(text: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            write!(out, "%{byte:02X}").unwrap();
        }
    }
    out
}

/// The community intake page on GitHub Pages (docs/intake in the repository).
pub const INTAKE_URL: &str = "https://ncsa.github.io/pqsee/intake/";

/// The intake page with the report and its metadata in the fragment. The
/// browser keeps a fragment to itself, and the page fills its form from it.
/// None when the link is too long to hand to the browser (Windows passes it
/// on a command line of at most 32,767 characters).
/// The page sends the run ID along, so that a report the service did get is not stored twice.
fn intake_url(csv: &str, metadata: &str, run: &str) -> Option<String> {
    let url = format!("{INTAKE_URL}#run={run}&csv={}", encode(&format!("{csv}\n{metadata}")));
    (url.len() <= 24_000).then_some(url)
}

/// The PQSee intake service: a Cloudflare Worker that keeps reports in a D1
/// database without the sender's IP address.
pub const INTAKE_API: &str = "https://pqsee-intake.phuong-m-cao.workers.dev/v1/report";

/// A random number for this run. The service tells two machines with equal
/// reports apart by it, and recognizes a repeated upload of the same run.
fn run_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    let random = || std::collections::hash_map::RandomState::new().build_hasher().finish();
    format!("{:016x}{:016x}", random(), random())
}

/// The body the intake service accepts: the report and its metadata as JSON.
fn intake_body(csv: &str, metadata: &str, run: &str) -> String {
    serde_json::json!({
        "run_id": run,
        "report_csv": csv,
        "metadata_csv": metadata,
        "pqsee_version": env!("CARGO_PKG_VERSION"),
    })
    .to_string()
}

/// Why an upload failed, and whether another try may work.
#[derive(Debug, PartialEq)]
struct Failure {
    why: String,
    retry: bool,
}

/// POST the report to `endpoint` with the system curl, the body on standard
/// input so it never shows on a command line. The service's answer, such as
/// "accepted, id 0123456789abcdef", or why the upload failed.
fn upload(endpoint: &str, csv: &str, metadata: &str, run: &str) -> Result<String, Failure> {
    use std::io::Write;
    use std::process::Stdio;
    let lasting = |why: String| Failure { why, retry: false };
    let passing = |why: String| Failure { why, retry: true };
    #[cfg(windows)]
    let curl = std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or_else(|| lasting("SystemRoot is not set".into()))?).join("System32/curl.exe");
    #[cfg(not(windows))]
    let curl = pqsee::report::system_curl();
    let mut child = Command::new(curl)
        .args(["-q", "--silent", "--show-error", "--max-time", "30", "--max-filesize", "16384", "--write-out", "\n%{http_code}"])
        .args(["-X", "POST", "-H", "Content-Type: application/json"])
        .arg("-H")
        .arg(format!("X-PQSee-Version: {}", env!("CARGO_PKG_VERSION")))
        .args(["--data-binary", "@-", endpoint])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| lasting(format!("could not run curl: {error}")))?;
    let body = intake_body(csv, metadata, run);
    // A curl that cannot connect may exit before it reads the report; its own message says why.
    let written = child.stdin.take().map_or(Ok(()), |mut stdin| stdin.write_all(body.as_bytes()));
    let output = child.wait_with_output().map_err(|error| passing(format!("curl failed: {error}")))?;
    if !output.status.success() {
        return Err(passing(String::from_utf8_lossy(&output.stderr).trim().to_string()));
    }
    written.map_err(|error| passing(format!("could not hand the report to curl: {error}")))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let (answer, code) = text.rsplit_once('\n').unwrap_or(("", &text));
    let answer: serde_json::Value = serde_json::from_str(answer).unwrap_or_default();
    let field = |name: &str| answer.get(name).and_then(|v| v.as_str()).unwrap_or_default().to_string();
    match code.trim() {
        "200" | "201" if !field("status").is_empty() && !field("id").is_empty() => Ok(format!("{}, id {}", field("status"), field("id"))),
        // A proxy or a network's login page can answer in place of the service.
        code @ ("200" | "201") => Err(lasting(format!("HTTP {code}, but the answer is not from the intake service"))),
        // Too many requests, or trouble at the service: later may work.
        code => Err(Failure { why: format!("the service answered HTTP {code}: {}", field("error")), retry: code == "429" || code.starts_with('5') }),
    }
}

/// The waits before the second and third try.
const RETRIES: [std::time::Duration; 2] = [std::time::Duration::from_secs(2), std::time::Duration::from_secs(8)];

/// Uploads under the run ID `run`, again after each wait while another try may work.
fn upload_with_retries(endpoint: &str, csv: &str, metadata: &str, run: &str, waits: &[std::time::Duration]) -> Result<String, String> {
    let mut waits = waits.iter();
    loop {
        match upload(endpoint, csv, metadata, run) {
            Ok(answer) => return Ok(answer),
            Err(failure) => match waits.next().filter(|_| failure.retry) {
                Some(wait) => {
                    eprintln!("Could not send the report yet: {}. Trying again in {} seconds.", failure.why, wait.as_secs());
                    std::thread::sleep(*wait);
                }
                None => return Err(failure.why),
            },
        }
    }
}

/// Send the report and its metadata to the PQSee intake service. If that
/// fails, open the intake page with the report filled in instead. True when
/// the service has the report.
pub fn share_intake(csv: &str, metadata: &str) -> bool {
    println!("\nCommunity report:\n{csv}\nand its metadata:\n{metadata}");
    let run = run_id();
    match upload_with_retries(INTAKE_API, csv, metadata, &run, &RETRIES) {
        Ok(answer) => {
            println!("Sent the report and its metadata to the PQSee intake service ({answer}). Thank you for contributing.");
            true
        }
        Err(why) => {
            eprintln!("Could not send the report to the PQSee intake service: {why}");
            open_intake_page(csv, metadata, &run);
            false
        }
    }
}

/// Open the intake page with the report filled in, for the contributor to
/// submit. Nothing is sent until they select Submit CSV there.
fn open_intake_page(csv: &str, metadata: &str, run: &str) {
    let paste = format!("Open {INTAKE_URL} and paste the report and its metadata above.");
    let Some(url) = intake_url(csv, metadata, run) else {
        println!("This report is too long for a link. {paste}");
        launch(INTAKE_URL);
        return;
    };
    println!("Opening the PQSee intake page with this report filled in. Select Submit CSV there to send it.");
    if !launch(&url) {
        println!("Could not launch the browser. {paste}");
    }
}

/// Open a link with the desktop handler. False if nothing opened it.
fn launch(url: &str) -> bool {
    // Pass the URL as a single argument, without a shell. Always leave a copyable link.
    #[cfg(target_os = "macos")]
    let mut browser = Command::new("open");
    #[cfg(windows)]
    let mut browser = {
        let mut cmd = Command::new("rundll32.exe");
        cmd.arg("url.dll,FileProtocolHandler");
        cmd
    };
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let mut browser = if std::env::var_os("WSL_DISTRO_NAME").is_some() {
        let mut cmd = Command::new("/mnt/c/Windows/System32/rundll32.exe");
        cmd.arg("url.dll,FileProtocolHandler");
        cmd
    } else {
        Command::new("xdg-open")
    };
    // Never launch a desktop browser as root after a privileged capture.
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        let Some(uid) = std::env::var("SUDO_UID")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&v| v > 0)
        else {
            return false;
        };
        let mut user = Command::new("/usr/bin/sudo");
        user.args(["-n", "-u", &format!("#{uid}"), "--"])
            .arg(browser.get_program())
            .args(browser.get_args());
        browser = user;
    }
    // The handler's own errors, such as xdg-open trying text browsers, are noise here.
    browser.arg(url).stderr(std::process::Stdio::null()).status().is_ok_and(|s| s.success())
}

#[test]
fn intake_link_carries_both_csvs_in_the_fragment() {
    let url = intake_url("city,pqc\nMontréal,1\n", "section,field,value\n", "00ff").unwrap();
    assert_eq!(url, format!("{INTAKE_URL}#run=00ff&csv=city%2Cpqc%0AMontr%C3%A9al%2C1%0A%0Asection%2Cfield%2Cvalue%0A"));
    // Nothing of the report goes before the fragment, where the server would see it.
    assert!(!url.split('#').next().unwrap().contains("csv"));
    assert!(intake_url(&"x,".repeat(9000), "", "1").is_none());
}

/// A one-request HTTP server on localhost that answers `status` and `body`,
/// and hands back the request it read.
#[cfg(test)]
fn answer_once(status: &'static str, body: &'static str) -> (String, std::thread::JoinHandle<String>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1/report", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buffer = [0; 4096];
        // Read the headers, then as many body bytes as Content-Length says.
        loop {
            let n = stream.read(&mut buffer).unwrap();
            request.extend_from_slice(&buffer[..n]);
            let text = String::from_utf8_lossy(&request);
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()));
                if body.len() >= length.unwrap_or(0) { break; }
            }
            if n == 0 { break; }
        }
        write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        String::from_utf8_lossy(&request).into_owned()
    });
    (url, server)
}

#[test]
fn upload_posts_both_csvs_as_json_and_reads_the_answer() {
    let (url, server) = answer_once("201 Created", r#"{"id":"0123456789abcdef","status":"accepted","bytes":20}"#);
    let answer = upload(&url, "protocol,pqc\nTLS,1\n", "section,field,value\n", "00ff");
    let request = server.join().unwrap();
    assert_eq!(answer, Ok("accepted, id 0123456789abcdef".to_string()));
    assert!(request.starts_with("POST /v1/report "), "{request}");
    assert!(request.contains("Content-Type: application/json"));
    assert!(request.contains(&format!("X-PQSee-Version: {}", env!("CARGO_PKG_VERSION"))));
    let body: serde_json::Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["report_csv"], "protocol,pqc\nTLS,1\n");
    assert_eq!(body["metadata_csv"], "section,field,value\n");
    assert_eq!(body["run_id"], "00ff");
    let id = run_id();
    assert!(id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) && id != run_id());
}

#[test]
fn upload_reports_a_rejection_or_no_service() {
    let (url, server) = answer_once("400 Bad Request", r#"{"error":"Empty CSV payload."}"#);
    // The service refused the report, so there is one request only.
    let answer = upload_with_retries(&url, "", "", "1", &[std::time::Duration::ZERO; 2]);
    assert_eq!(answer, Err("the service answered HTTP 400: Empty CSV payload.".to_string()));
    server.join().unwrap();
    // Trouble at the service or on the way there may pass.
    let (url, server) = answer_once("503 Service Unavailable", "{}");
    assert!(upload(&url, "a,b\n", "", "1").unwrap_err().retry);
    server.join().unwrap();
    // A network's login page is not the service, whatever its status says.
    for body in ["<html>Sign in</html>", "{}", r#"{"status":"accepted"}"#] {
        let (url, server) = answer_once("200 OK", body);
        let failure = upload(&url, "a,b\n", "", "1").unwrap_err();
        assert!(failure.why.contains("not from the intake service") && !failure.retry, "{body}");
        server.join().unwrap();
    }
    // Nothing listens on port 9 of localhost.
    assert!(upload("http://127.0.0.1:9/v1/report", "a,b\n", "", "1").unwrap_err().retry);
    assert!(upload_with_retries("http://127.0.0.1:9/v1/report", "a,b\n", "", "1", &[std::time::Duration::ZERO]).is_err());
}
