//! Two processes on one machine send each other a recorded conversation.
//!
//! `replay FILE` starts the server and, as a second process, the client. Both
//! read the same recording and take turns, so the bytes reach the network in
//! their original order. tools/demo/build.py writes the recordings.
//!
//! File: "tcp PORT" or "udp PORT", a newline, then for each message one byte
//! ('c' from the client, 's' from the server), a 4-byte length and the bytes.
use std::io::{Error, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::{env, fs, process::Command, time::Duration};

type Messages = Vec<(u8, Vec<u8>)>;

fn load(path: &str) -> Result<(bool, u16, Messages), Error> {
    let bad = || Error::other("not a recording");
    let data = fs::read(path)?;
    let line = data.iter().position(|&b| b == b'\n').ok_or_else(bad)?;
    let head = String::from_utf8_lossy(&data[..line]).into_owned();
    let (kind, port) = head.split_once(' ').ok_or_else(bad)?;
    let (mut rest, mut messages) = (&data[line + 1..], Vec::new());
    while rest.len() >= 5 {
        let len = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;
        messages.push((rest[0], rest.get(5..5 + len).ok_or_else(bad)?.to_vec()));
        rest = &rest[5 + len..];
    }
    Ok((kind == "tcp", port.parse().map_err(|_| bad())?, messages))
}

fn tcp(mut stream: TcpStream, me: u8, messages: &Messages) -> Result<(), Error> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    for (from, bytes) in messages {
        if *from == me {
            stream.write_all(bytes)?;
        } else {
            stream.read_exact(&mut vec![0; bytes.len()])?;
        }
    }
    Ok(())
}

fn udp(socket: UdpSocket, me: u8, messages: &Messages) -> Result<(), Error> {
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    // The client's socket is connected. macOS and the BSDs refuse an address with each send there.
    let connected = socket.peer_addr().is_ok();
    let (mut buffer, mut peer) = (vec![0; 65536], None);
    for (from, bytes) in messages {
        if *from == me && connected {
            socket.send(bytes)?;
        } else if *from == me {
            socket.send_to(bytes, peer.ok_or_else(|| Error::other("no client yet"))?)?;
        } else {
            peer = Some(socket.recv_from(&mut buffer)?.1);
        }
    }
    Ok(())
}

fn main() -> Result<(), Error> {
    let args: Vec<String> = env::args().collect();
    let path = args.get(1).ok_or_else(|| Error::other("usage: replay FILE"))?;
    let (is_tcp, port, messages) = load(path)?;
    let server = ("127.0.0.1", port);
    if args.get(2).is_some_and(|arg| arg == "client") {
        return if is_tcp {
            tcp(TcpStream::connect(server)?, b'c', &messages)
        } else {
            let socket = UdpSocket::bind(("127.0.0.1", 0))?;
            socket.connect(server)?;
            udp(socket, b'c', &messages)
        };
    }
    let client = || Command::new(env::current_exe()?).args([path, "client"]).spawn();
    if is_tcp {
        let listener = TcpListener::bind(server)?;
        let mut child = client()?;
        tcp(listener.accept()?.0, b's', &messages)?;
        child.wait()?;
    } else {
        let socket = UdpSocket::bind(server)?;
        let mut child = client()?;
        udp(socket, b's', &messages)?;
        child.wait()?;
    }
    Ok(())
}
