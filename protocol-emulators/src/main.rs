mod log;
mod protocols;
#[cfg(test)]
mod tests;

use protocols::{Seen, Session};
use std::{
    env, io,
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc::sync_channel, Arc, Mutex},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const WORKERS: usize = 8;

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
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn spawn_tcp_decoy(bind: &str, port: u16, host: Arc<str>, log: Arc<log::Log>) -> io::Result<()> {
    let listener = TcpListener::bind(format!("{}:{}", bind, port))?;
    let (sender, receiver) = sync_channel::<TcpStream>(8);
    let receiver = Arc::new(Mutex::new(receiver));

    // Fixed worker pool and bounded backlog: a scan cannot create an unbounded thread per socket.
    for _ in 0..WORKERS {
        let queue = Arc::clone(&receiver);
        let host = Arc::clone(&host);
        let log = Arc::clone(&log);
        thread::Builder::new().stack_size(128 * 1024).spawn(move || loop {
            let next = {
                let guard = queue.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.recv()
            };
            match next {
                Ok(stream) => reply(stream, port, &host, &log),
                Err(_) => break,
            }
        })?;
    }

    thread::spawn(move || {
        for incoming in listener.incoming() {
            match incoming {
                // A full queue drops the connection instead of holding up the listener.
                Ok(stream) => drop(sender.try_send(stream)),
                Err(error) => eprintln!("accept failed on {}: {}", port, error),
            }
        }
    });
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
