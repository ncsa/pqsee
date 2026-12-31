//! fiber PORT DELAY_MS TARGET -- CLIENT...: run a client program whose bytes travel over a simulated fiber path.
//! It listens on 127.0.0.1:PORT, starts CLIENT, and passes the client's bytes to the server and back.
//! TARGET is PORT or PORT@PID. PID is a process on the far computer, which here is a separate Linux network namespace.
//! Three rules model the path:
//!   1. Each byte arrives DELAY_MS after it was sent.
//!   2. The client's first bytes wait for the TCP connection: one trip there and one trip back.
//!   3. TCP starts with a window of ten segments. More bytes wait until the first ones are acknowledged.
//! It leaves out packet loss, queues and limited bandwidth. After the client ends, standard error gets one line
//! for each piece of data: "flight SIDE TRIP BYTES SENT_MS ARRIVED_MS". TRIP counts one-way trips from the start.
//! `fiber now` prints the clock in milliseconds.
use std::{collections::VecDeque, env, io::{Read, Write}, net::{Shutdown, TcpListener, TcpStream}, process::{exit, Command},
    sync::{atomic::{AtomicU32, Ordering::SeqCst}, mpsc, Arc, Mutex}, thread, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

const SEGMENT: usize = 1448;
const WINDOW: usize = 10 * SEGMENT;
type Log = Arc<Mutex<Vec<String>>>;

struct Side { name: char, delay: Duration, start: Instant, seen: Arc<AtomicU32>, mine: Arc<AtomicU32>, log: Log }
/// Read from one side, work out when each segment leaves, and write it to the other side when it arrives.
fn carry(side: Side, mut from: impl Read + Send + 'static, mut to: impl Write + Send + 'static, close: impl FnOnce() + Send + 'static) {
    let (send, arrive) = mpsc::channel::<(Instant, u32, Vec<u8>)>();
    let (round, mine) = (side.delay * 2, side.mine);
    thread::spawn(move || {
        let (mut window, mut flying, mut last, mut trip) = (WINDOW, VecDeque::<(Instant, usize, u32)>::new(), side.start, 0);
        let mut buffer = vec![0; SEGMENT];
        while let Ok(n @ 1..) = from.read(&mut buffer) {
            let now = Instant::now();
            // The client's first bytes leave after the connection is open.
            let mut leave = now.max(last).max(if side.name == 'c' { side.start + round } else { side.start });
            let mut after = 0;
            loop {
                while flying.front().is_some_and(|f| f.0 <= leave) { window += flying.pop_front().unwrap().1; } // acknowledged: the window grows
                if flying.iter().map(|f| f.1).sum::<usize>() + n <= window { break; }
                (leave, after) = (flying[0].0, flying[0].2 + 2);
            }
            last = leave;
            // One more trip than the newest data from the other side. Data that waited for an acknowledgment
            // leaves two trips after the data it acknowledges: one there, and one back.
            trip = trip.max(side.seen.load(SeqCst) + 1).max(after);
            flying.push_back((leave + round, n, trip));
            let ms = |t: Instant| t.duration_since(side.start).as_secs_f64() * 1000.0;
            side.log.lock().unwrap().push(format!("flight {} {trip} {n} {:.1} {:.1}", side.name, ms(leave), ms(leave + side.delay)));
            if send.send((leave + side.delay, trip, buffer[..n].to_vec())).is_err() { break; }
        }
    });
    thread::spawn(move || {
        for (at, trip, data) in arrive {
            thread::sleep(at.saturating_duration_since(Instant::now()));
            mine.fetch_max(trip, SeqCst);
            if to.write_all(&data).is_err() { break; }
        }
        close();
    });
}

/// Move this thread to the network of another process.
#[cfg(target_os = "linux")]
fn enter(pid: &str) {
    use std::os::fd::AsRawFd;
    unsafe extern "C" { fn setns(fd: i32, kind: i32) -> i32; }
    let network = std::fs::File::open(format!("/proc/{pid}/ns/net")).expect("far network");
    assert_eq!(unsafe { setns(network.as_raw_fd(), 0x4000_0000) }, 0, "far network");
}
#[cfg(not(target_os = "linux"))]
fn enter(_: &str) {}

fn main() {
    let a: Vec<String> = env::args().skip(1).collect();
    if a.first().is_some_and(|x| x == "now") { println!("{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()); return; }
    let split = a.iter().position(|x| x == "--").filter(|i| *i == 3 && a.len() > 4).unwrap_or_else(|| { eprintln!("usage: fiber PORT DELAY_MS TARGET -- CLIENT..."); exit(2) });
    let port: u16 = a[0].parse().expect("port");
    let delay = Duration::from_secs_f64(a[1].parse::<f64>().expect("delay").clamp(0.0, 1000.0) / 1000.0);
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| { eprintln!("fiber: port {port}: {e}"); exit(1) });
    let log: Log = Default::default();
    let (target, lines) = (a[2].clone(), log.clone());
    thread::spawn(move || {
        let (client, _) = listener.accept().expect("client");
        let (start, clock) = (Instant::now(), SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis());
        lines.lock().unwrap().push(format!("start {clock}"));
        client.set_nodelay(true).ok();
        let (to, far) = target.split_once('@').unwrap_or((&target, ""));
        if !far.is_empty() { enter(far); } // this thread connects from the far side
        let server = TcpStream::connect(("127.0.0.1", to.parse().expect("target port"))).expect("server");
        server.set_nodelay(true).ok();
        // The trips that open the connection count first: one there, one back.
        let (from_client, from_server) = (Arc::new(AtomicU32::new(1)), Arc::new(AtomicU32::new(2)));
        let (c, s) = (client.try_clone().unwrap(), server.try_clone().unwrap());
        carry(Side { name: 'c', delay, start, seen: from_server.clone(), mine: from_client.clone(), log: lines.clone() },
            client.try_clone().unwrap(), server.try_clone().unwrap(), move || { s.shutdown(Shutdown::Write).ok(); });
        carry(Side { name: 's', delay, start, seen: from_client, mine: from_server, log: lines }, server, client, move || { c.shutdown(Shutdown::Write).ok(); });
    });
    let status = Command::new(&a[split + 1]).args(&a[split + 2..]).status().unwrap_or_else(|e| { eprintln!("fiber: {}: {e}", a[split + 1]); exit(127) });
    thread::sleep(delay * 2); // the last bytes are still on their way
    for line in log.lock().unwrap().iter() { eprintln!("{line}"); }
    exit(status.code().unwrap_or(1));
}
