//! Packet Monitor configures the inbox driver. Read its binary ETW events
//! directly, independently of the localized text printed by pktmon.exe.
use super::*;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, atomic::AtomicU64, mpsc};
use std::thread;
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex},
    System::{Console::*, Diagnostics::Etw::*},
};

fn pktmon() -> Command {
    // An elevated process must not search the working directory for pktmon.
    let mut cmd = Command::new(
        std::path::PathBuf::from(
            std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()),
        )
        .join("System32/pktmon.exe"),
    );
    cmd.creation_flags(0x200).stdin(Stdio::null()); // CREATE_NEW_PROCESS_GROUP
    cmd
}

fn component(interface: &str) -> io::Result<u16> {
    let alias: Vec<_> = interface.encode_utf16().chain([0]).collect();
    let mut luid = Default::default();
    let mut index = 0;
    // SAFETY: alias is NUL terminated and both output buffers are writable.
    unsafe {
        if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) != 0
            || ConvertInterfaceLuidToIndex(&luid, &mut index) != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "unknown adapter; list names with netsh interface show interface",
            ));
        }
    }
    let output = pktmon().args(["list", "--json"]).output()?;
    if !output.status.success() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let groups: Vec<serde_json::Value> =
        serde_json::from_str(&String::from_utf8_lossy(&output.stdout))?;
    for group in groups {
        for item in group["Components"].as_array().into_iter().flatten() {
            if item["Type"] != "Miniport" {
                continue;
            }
            if item["Properties"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|p| p["Name"] == "ifIndex" && p["Value"] == index)
                && let Some(id) = item["Id"].as_u64().and_then(|n| u16::try_from(n).ok())
            {
                return Ok(id);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no Packet Monitor miniport for this adapter",
    ))
}

fn logger() -> Vec<u16> {
    "PktMon".encode_utf16().chain([0]).collect()
}

fn running() -> io::Result<bool> {
    #[repr(C)]
    struct Properties {
        props: EVENT_TRACE_PROPERTIES,
        names: [u16; 2048],
    }
    let mut p = Properties {
        props: Default::default(),
        names: [0; 2048],
    };
    p.props.Wnode.BufferSize = std::mem::size_of::<Properties>() as u32;
    // SAFETY: the properties buffer includes space for both returned strings. The pointer is to the
    // whole buffer, as the size says, not only to its first field.
    match unsafe {
        ControlTraceW(
            Default::default(),
            logger().as_ptr(),
            std::ptr::addr_of_mut!(p).cast(),
            EVENT_TRACE_CONTROL_QUERY,
        )
    } {
        4201 => Ok(false), // ERROR_WMI_INSTANCE_NOT_FOUND
        0 => Ok(true),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

#[derive(Default)]
struct QueueStats {
    bytes: AtomicU64,
    lost: AtomicU64,
}

struct Sink {
    component: u16,
    tx: mpsc::SyncSender<Vec<u8>>,
    queue: Arc<QueueStats>,
}

unsafe extern "system" fn record(event: *mut EVENT_RECORD) {
    // SAFETY: ETW lends the record and its payload for the callback. The
    // worker owns the sink until ProcessTrace returns.
    let event = unsafe { &*event };
    let header = &event.EventHeader;
    let id = header.ProviderId;
    if id.data1 != 0x4d4f80d9
        || id.data2 != 0xc8bd
        || id.data3 != 0x4d73
        || id.data4 != [0xbb, 0x5b, 0x19, 0xc9, 0x04, 0x02, 0xc5, 0xac]
        || header.EventDescriptor.Id != 160
        || header.EventDescriptor.Version != 0
        || event.UserData.is_null()
    {
        return;
    }
    let sink = unsafe { &*event.UserContext.cast::<Sink>() };
    let bytes =
        unsafe { std::slice::from_raw_parts(event.UserData.cast(), event.UserDataLength as usize) };
    if let Some((wire, data)) = super::pktmon::frame(bytes, sink.component) {
        // ProcessTrace converts timestamps to FILETIME (100 ns since 1601).
        let Some(ticks) = (header.TimeStamp as u64).checked_sub(116444736000000000) else {
            return;
        };
        // Limit retained packet data even with large offloaded frames.
        let size = (16 + data.len()) as u64;
        if sink.queue.bytes.fetch_add(size, Ordering::Relaxed) + size > 64 * 1024 * 1024 {
            sink.queue.bytes.fetch_sub(size, Ordering::Relaxed);
            sink.queue.lost.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut buf = Vec::with_capacity(size as usize);
        pcap_record(
            &mut buf,
            ticks / 10000000,
            ((ticks % 10000000) / 10) as u32,
            wire,
            data,
        );
        if sink.tx.try_send(buf).is_err() {
            sink.queue.bytes.fetch_sub(size, Ordering::Relaxed);
            sink.queue.lost.fetch_add(1, Ordering::Relaxed);
        }
    }
}

unsafe extern "system" fn interrupt(code: u32) -> i32 {
    if matches!(code, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        return (!STOP.swap(true, Ordering::Relaxed)) as i32;
    }
    0
}

pub struct Capture {
    child: Child,
    _scratch: tempfile::TempDir,
    trace: Option<PROCESSTRACE_HANDLE>,
    worker: Option<thread::JoinHandle<io::Result<()>>>,
    rx: mpsc::Receiver<Vec<u8>>,
    queue: Arc<QueueStats>,
}

impl Capture {
    pub fn open(interface: &str, _promiscuous: bool, _lite: bool) -> io::Result<Self> {
        let component = component(interface)?;
        if running()? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Packet Monitor is already running",
            ));
        }
        // ETW delivers bursts. Bound the queue and count overflow without blocking the callback.
        let (tx, rx) = mpsc::sync_channel(32768);
        let queue = Arc::new(QueueStats::default());
        let mut sink = Sink {
            component,
            tx,
            queue: queue.clone(),
        };
        // Some Windows builds create an ETL even in real-time mode.
        // Bound its size and isolate it from any existing PktMon.etl.
        let scratch = tempfile::Builder::new().prefix("pqsee-etw-").tempdir()?;
        let child = pktmon()
            .current_dir(scratch.path())
            .args([
                "start",
                "--capture",
                "--comp",
                &component.to_string(),
                "--pkt-size",
                "0",
                "--file-size",
                "2",
                "--log-mode",
                "real-time",
            ])
            .stderr(Stdio::null())
            .stdout(Stdio::null())
            .spawn()?;
        let mut capture = Self {
            child,
            _scratch: scratch,
            rx,
            queue,
            trace: None,
            worker: None,
        };
        STOP.store(false, Ordering::Relaxed);
        // SAFETY: the callback has static lifetime and only updates an atomic.
        if unsafe { SetConsoleCtrlHandler(Some(interrupt), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let start = Instant::now();
        while !running()? {
            if capture.child.try_wait()?.is_some() {
                return Err(capture.failure());
            }
            if start.elapsed() > Duration::from_secs(8) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "waiting for Packet Monitor",
                ));
            }
            thread::sleep(Duration::from_millis(50));
        }
        let (ready, started) = mpsc::channel();
        capture.worker = Some(thread::Builder::new().spawn(move || {
            let mut name = logger();
            let mut log = EVENT_TRACE_LOGFILEW { LoggerName: name.as_mut_ptr(), ..Default::default() };
            log.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            log.Anonymous2.EventRecordCallback = Some(record);
            log.Context = std::ptr::addr_of_mut!(sink).cast();
            let start = Instant::now();
            let handle = loop {
                // SAFETY: name, log, and sink live on this thread through CloseTrace.
                let h = unsafe { OpenTraceW(&mut log) };
                if h.Value != usize::MAX as u64 {
                    break h;
                }
                let err = io::Error::last_os_error();
                if start.elapsed() >= Duration::from_secs(3) {
                    return Err(err);
                }
                thread::sleep(Duration::from_millis(30));
            };
            if ready.send(handle).is_err() {
                unsafe { CloseTrace(handle) };
                return Ok(());
            }
            // SAFETY: Capture closes this handle to cancel ProcessTrace.
            let code = unsafe { ProcessTrace(&handle, 1, std::ptr::null(), std::ptr::null()) };
            if code != 0 {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            Ok(())
        })?);
        capture.trace = started.recv().ok();
        if capture.trace.is_none() || capture.child.try_wait()?.is_some() {
            return Err(capture.failure());
        }
        Ok(capture)
    }
    fn failure(&mut self) -> io::Error {
        if self.worker.as_ref().is_some_and(|w| w.is_finished())
            && let Ok(Err(e)) = self.worker.take().unwrap().join()
        {
            return e;
        }
        io::Error::other("Packet Monitor ended unexpectedly; run Command Prompt as Administrator")
    }
}

impl Source for Capture {
    fn linktype(&self) -> u32 {
        LINKTYPE_ETHERNET
    }
    fn receive(&mut self, out: &mut Vec<u8>, max: u64) -> io::Result<u64> {
        match self.rx.recv_timeout(POLL) {
            Ok(packet) => {
                *out = packet;
                let mut count = 1;
                while count < max.min(64) {
                    let Ok(next) = self.rx.try_recv() else { break };
                    out.extend_from_slice(&next);
                    count += 1;
                }
                self.queue
                    .bytes
                    .fetch_sub(out.len() as u64, Ordering::Relaxed);
                Ok(count)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(0),
            Err(_) => Err(self.failure()),
        }
    }
    fn dropped(&mut self) -> Option<u64> {
        Some(self.queue.lost.load(Ordering::Relaxed))
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        // SAFETY: closing a real-time consumer requests ProcessTrace cancellation.
        // Its callback context remains on the worker stack until it returns.
        if let Some(handle) = self.trace.take() {
            unsafe { CloseTrace(handle) };
        }
        // Target only our process group. A global "pktmon stop" could stop
        // somebody else's capture if the original session ended externally.
        if let Ok(None) = self.child.try_wait() {
            // SAFETY: the child is the leader of a new console process group.
            if unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, self.child.id()) } == 0 {
                eprintln!("Could not signal Packet Monitor. Check pktmon status.");
            } else {
                let start = Instant::now();
                while let Ok(None) = self.child.try_wait() {
                    if start.elapsed() > Duration::from_secs(5) {
                        eprintln!("Packet Monitor did not exit. Check pktmon status.");
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        unsafe { SetConsoleCtrlHandler(Some(interrupt), 0) };
    }
}
