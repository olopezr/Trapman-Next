mod log;
mod protocols;
#[cfg(test)]
mod tests;

use protocols::{Seen, Session};
use std::{
    env, io,
    net::{IpAddr, Shutdown, TcpListener, TcpStream, UdpSocket},
    sync::{atomic::{AtomicUsize, Ordering}, Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

// A visitor never waits for a free place: when a limit is reached, an older connection is closed.
// Seven ports of 14 stay below the process limit of the container (compose.yml: pids_limit).
const PER_PORT: usize = 14;
const PER_SOURCE: usize = 4;
// Threads of all ports together, those that are still closing included.
const LIVE_MAX: usize = 112;
static LIVE: AtomicUsize = AtomicUsize::new(0);

type Handler = fn(&mut Session<TcpStream>) -> io::Result<()>;

fn service(port: u16) -> Option<(&'static str, Handler)> {
    Some(match port {
        2222 => ("ssh", protocols::ssh as Handler),
        2525 => ("smtp", protocols::smtp as Handler),
        1143 => ("imap", protocols::imap as Handler),
        13306 => ("mysql", protocols::mysql as Handler),
        1502 => ("modbus", protocols::modbus as Handler),
        25432 => ("postgresql", protocols::postgres as Handler),
        26379 => ("redis", protocols::redis as Handler),
        _ => return None,
    })
}

/// One line per connection. Every string in it is our own or an address.
fn record(name: &str, port: u16, source: &str, seen: &Seen) -> String {
    let list = |items: &[&str]| items.iter().map(|i| format!("\"{i}\"")).collect::<Vec<_>>().join(",");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    format!(
        "{{\"schema\":\"trapman.decoy/v1\",\"ts\":{now},\"service\":\"{name}\",\"port\":{port},\"source\":\"{source}\",\"commands\":[{}],\"signals\":[{}]}}",
        list(&seen.commands),
        list(&seen.signals)
    )
}

fn reply(mut stream: TcpStream, port: u16, host: &str, log: &log::Log) {
    let Some((name, handler)) = service(port) else { return };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let source = stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let mut session = Session::new(&mut stream, host, &source);
    let _ = handler(&mut session);
    let seen = session.finish();
    log.write(&record(name, port, &source, &seen));
    let _ = stream.shutdown(Shutdown::Both);
}

/// Which of the open connections of a port, oldest first, makes room for one from `from`.
fn to_close(open: &[IpAddr], from: IpAddr) -> Option<usize> {
    let held = |ip: IpAddr| open.iter().filter(|other| **other == ip).count();
    if held(from) >= PER_SOURCE {
        return open.iter().position(|ip| *ip == from);
    }
    if open.len() < PER_PORT {
        return None;
    }
    // The oldest of whoever holds the most: a single visitor loses a connection before others do.
    let most = open.iter().map(|ip| held(*ip)).max()?;
    open.iter().position(|ip| held(*ip) == most)
}

struct Open {
    id: u64,
    ip: IpAddr,
    stream: TcpStream,
}

fn lock(open: &Mutex<Vec<Open>>) -> MutexGuard<'_, Vec<Open>> {
    open.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One thread for each connection, within the limits above.
fn serve(listener: TcpListener, port: u16, host: Arc<str>, log: Arc<log::Log>) {
    let open: Arc<Mutex<Vec<Open>>> = Arc::default();
    let mut id = 0u64;
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("accept failed on {}: {}", port, error);
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if LIVE.load(Ordering::SeqCst) >= LIVE_MAX {
            continue;
        }
        let (Ok(address), Ok(handle)) = (stream.peer_addr(), stream.try_clone()) else { continue };
        id += 1;
        {
            let mut list = lock(&open);
            let sources: Vec<IpAddr> = list.iter().map(|entry| entry.ip).collect();
            if let Some(index) = to_close(&sources, address.ip()) {
                // Its thread sees the connection end, writes its line and goes.
                let _ = list.remove(index).stream.shutdown(Shutdown::Both);
            }
            list.push(Open { id, ip: address.ip(), stream: handle });
        }
        let (list, host, log, own) = (Arc::clone(&open), Arc::clone(&host), Arc::clone(&log), id);
        LIVE.fetch_add(1, Ordering::SeqCst);
        let spawned = thread::Builder::new().stack_size(128 * 1024).spawn(move || {
            reply(stream, port, &host, &log);
            lock(&list).retain(|entry| entry.id != own);
            LIVE.fetch_sub(1, Ordering::SeqCst);
        });
        if let Err(error) = spawned {
            lock(&open).retain(|entry| entry.id != own);
            LIVE.fetch_sub(1, Ordering::SeqCst);
            eprintln!("no thread for a connection on {}: {}", port, error);
        }
    }
}

fn spawn_tcp_decoy(bind: &str, port: u16, host: Arc<str>, log: Arc<log::Log>) -> io::Result<()> {
    let listener = TcpListener::bind(format!("{}:{}", bind, port))?;
    thread::spawn(move || serve(listener, port, host, log));
    eprintln!("synthetic decoy listening on {}:{}", bind, port);
    Ok(())
}

/// The name the decoys call themselves. It goes into protocol lines, so it is checked.
fn hostname(value: Option<String>) -> String {
    value
        .filter(|v| !v.is_empty() && v.len() <= 100 && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'))
        .unwrap_or_else(|| "mail.tarnwick.internal".into())
}

fn main() {
    let bind = env::var("DECOY_BIND").unwrap_or_else(|_| "0.0.0.0".into());
    let raw_ports = env::var("DECOY_PORTS").unwrap_or_else(|_| "2222,2525,1143,13306,1502,25432,26379".into());
    let ports: Vec<u16> = raw_ports.split(',').map(|value| value.trim().parse::<u16>())
        .collect::<Result<Vec<_>, _>>().unwrap_or_else(|_| {
            eprintln!("DECOY_PORTS must be a comma-separated list of valid TCP ports");
            std::process::exit(2);
        });
    if ports.is_empty() || ports.iter().any(|port| service(*port).is_none()) {
        eprintln!("DECOY_PORTS may only name decoy ports: 2222,2525,1143,13306,1502,25432,26379");
        std::process::exit(2);
    }
    let host: Arc<str> = hostname(env::var("DECOY_HOSTNAME").ok()).into();

    let log = Arc::new(log::Log::new(env::var("DECOY_LOG").ok()));

    let mut listeners = 0usize;
    for port in ports {
        match spawn_tcp_decoy(&bind, port, Arc::clone(&host), Arc::clone(&log)) {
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
                    if let Some(answer) = protocols::dns_refusal(&buffer[..size]) {
                        let _ = dns.send_to(&answer, peer);
                    }
                }
            }
        });
        eprintln!("synthetic DNS decoy listening on {}:5353/udp", bind);
    }
    loop { thread::park(); }
}
