use std::{
    env,
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc::sync_channel, Arc, Mutex},
    thread,
    time::Duration,
};

fn smtp(stream: &mut TcpStream) {
    let _ = stream.write_all(b"220 mail.tarnwick.invalid ESMTP ready\r\n");
    let mut buffer = [0u8; 1024];
    if let Ok(size) = stream.read(&mut buffer) {
        let command = String::from_utf8_lossy(&buffer[..size]).to_ascii_uppercase();
        if command.starts_with("EHLO") || command.starts_with("HELO") {
            let _ = stream.write_all(b"250-mail.tarnwick.invalid\r\n250 NOOP QUIT HELP\r\n");
        } else if command.starts_with("QUIT") {
            let _ = stream.write_all(b"221 bye\r\n");
        } else {
            let _ = stream.write_all(b"502 command not implemented\r\n");
        }
    }
}

fn imap(stream: &mut TcpStream) {
    let _ = stream.write_all(b"* OK IMAP4rev1 mail.tarnwick.invalid ready\r\n");
    let mut buffer = [0u8; 1024];
    if let Ok(size) = stream.read(&mut buffer) {
        let line = String::from_utf8_lossy(&buffer[..size]).trim().to_string();
        let upper = line.to_ascii_uppercase();
        let tag = line.split_whitespace().next().unwrap_or("A1");
        if upper.contains("CAPABILITY") {
            let _ = write!(stream, "* CAPABILITY IMAP4rev1 NAMESPACE LITERAL+\r\n{} OK CAPABILITY completed\r\n", tag);
        } else if upper.contains("LOGOUT") {
            let _ = write!(stream, "* BYE logging out\r\n{} OK LOGOUT completed\r\n", tag);
        } else {
            let _ = write!(stream, "{} BAD command unavailable on synthetic decoy\r\n", tag);
        }
    }
}

fn mysql(stream: &mut TcpStream) {
    // Protocol-10 handshake only. No account lookup or authentication response is implemented.
    let mut payload = Vec::new();
    payload.push(10);
    payload.extend_from_slice(b"8.0.36-trapman\0");
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(b"12345678");
    payload.push(0);
    let capabilities: u32 = 0x0008_8205;
    payload.extend_from_slice(&(capabilities as u16).to_le_bytes());
    payload.push(45);
    payload.extend_from_slice(&2u16.to_le_bytes());
    payload.extend_from_slice(&((capabilities >> 16) as u16).to_le_bytes());
    payload.push(21);
    payload.extend_from_slice(&[0u8; 10]);
    payload.extend_from_slice(b"abcdefghijkl\0");
    payload.extend_from_slice(b"mysql_native_password\0");
    let length = payload.len();
    let header = [
        (length & 0xff) as u8,
        ((length >> 8) & 0xff) as u8,
        ((length >> 16) & 0xff) as u8,
        0,
    ];
    let _ = stream.write_all(&header);
    let _ = stream.write_all(&payload);
    let mut ignored = [0u8; 1024];
    let _ = stream.read(&mut ignored);
}

fn modbus(stream: &mut TcpStream) {
    let mut request = [0u8; 260];
    if let Ok(size) = stream.read(&mut request) {
        // Modbus/TCP exception response: explicitly reject every function (especially writes).
        if size >= 8 && request[2] == 0 && request[3] == 0 {
            let response = [
                request[0], request[1], 0, 0, 0, 3,
                request[6], request[7] | 0x80, 0x01,
            ];
            let _ = stream.write_all(&response);
        }
    }
}

fn reply(mut stream: TcpStream, port: u16) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    match port {
        2222 => { let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"); }
        2525 => smtp(&mut stream),
        1143 => imap(&mut stream),
        13306 => mysql(&mut stream),
        1502 => modbus(&mut stream),
        25432 => {
            let mut startup = [0u8; 4096];
            if stream.read(&mut startup).is_ok() {
                let payload = b"SERROR\0C0A000\0Msynthetic PostgreSQL decoy: execution disabled\0\0";
                let length = (payload.len() as u32 + 4).to_be_bytes();
                let _ = stream.write_all(b"E");
                let _ = stream.write_all(&length);
                let _ = stream.write_all(payload);
            }
        }
        26379 => {
            let mut buffer = [0u8; 512];
            if let Ok(size) = stream.read(&mut buffer) {
                let text = String::from_utf8_lossy(&buffer[..size]).to_ascii_uppercase();
                if text.contains("PING") {
                    let _ = stream.write_all(b"+PONG\r\n");
                } else if text.contains("INFO") {
                    let _ = stream.write_all(b"$27\r\n# Server\r\ntrapman_decoy:1\r\n");
                } else {
                    let _ = stream.write_all(b"-ERR command disabled on decoy\r\n");
                }
            }
        }
        _ => { let _ = stream.write_all(b"Trapman synthetic service\r\n"); }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn spawn_tcp_decoy(bind: &str, port: u16) -> std::io::Result<()> {
    let listener = TcpListener::bind(format!("{}:{}", bind, port))?;
    let (sender, receiver) = sync_channel::<TcpStream>(8);
    let receiver = Arc::new(Mutex::new(receiver));

    // Fixed worker pool and bounded backlog: a scan cannot create an unbounded thread per socket.
    for _ in 0..2 {
        let queue = Arc::clone(&receiver);
        thread::spawn(move || loop {
            let next = {
                let guard = queue.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.recv()
            };
            match next {
                Ok(stream) => reply(stream, port),
                Err(_) => break,
            }
        });
    }

    thread::spawn(move || {
        for incoming in listener.incoming() {
            match incoming {
                Ok(stream) => {
                    if sender.send(stream).is_err() { break; }
                }
                Err(error) => eprintln!("accept failed on {}: {}", port, error),
            }
        }
    });
    eprintln!("synthetic decoy listening on {}:{}", bind, port);
    Ok(())
}

fn main() {
    let bind = env::var("DECOY_BIND").unwrap_or_else(|_| "0.0.0.0".into());
    let raw_ports = env::var("DECOY_PORTS").unwrap_or_else(|_| "2222,2525,1143,13306,1502,25432,26379".into());
    let ports: Vec<u16> = raw_ports.split(',').map(|value| value.trim().parse::<u16>())
        .collect::<Result<Vec<_>, _>>().unwrap_or_else(|_| {
            eprintln!("DECOY_PORTS must be a comma-separated list of valid TCP ports");
            std::process::exit(2);
        });
    if ports.is_empty() || ports.iter().any(|port| *port == 0) {
        eprintln!("DECOY_PORTS must contain at least one valid non-zero TCP port");
        std::process::exit(2);
    }

    let mut listeners = 0usize;
    for port in ports {
        match spawn_tcp_decoy(&bind, port) {
            Ok(()) => listeners += 1,
            Err(error) => eprintln!("cannot bind {}:{}: {}", bind, port, error),
        }
    }
    if listeners == 0 {
        eprintln!("no TCP decoy ports could be bound");
        std::process::exit(1);
    }

    if let Ok(dns) = UdpSocket::bind(format!("{}:5353", bind)) {
        thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            loop {
                if let Ok((size, peer)) = dns.recv_from(&mut buffer) {
                    if size >= 12 {
                        let mut response = buffer[..size].to_vec();
                        response[2] = (buffer[2] & 0x79) | 0x80;
                        response[3] = 0x03;
                        response[6..12].fill(0);
                        let _ = dns.send_to(&response, peer);
                    }
                }
            }
        });
        eprintln!("synthetic DNS NXDOMAIN decoy listening on {}:5353/udp", bind);
    }
    loop { thread::park(); }
}
