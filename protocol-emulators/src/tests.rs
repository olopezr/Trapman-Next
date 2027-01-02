use crate::protocols::{self, Session};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    sync::Arc,
    thread,
    time::Duration,
};

/// A visitor who sends these pieces, one per read, and keeps what comes back.
struct Wire {
    input: Vec<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for Wire {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.input.is_empty() {
            return Ok(0);
        }
        let piece = self.input.remove(0);
        buffer[..piece.len()].copy_from_slice(&piece);
        Ok(piece.len())
    }
}

impl Write for Wire {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

type Handler = fn(&mut Session<Wire>) -> io::Result<()>;

fn talk(handler: Handler, input: &[&[u8]]) -> (Vec<u8>, Vec<&'static str>, Vec<&'static str>) {
    let mut wire = Wire { input: input.iter().map(|p| p.to_vec()).collect(), output: Vec::new() };
    let mut session = Session::new(&mut wire, "mail.example.internal", "192.0.2.7");
    handler(&mut session).unwrap();
    let seen = session.finish();
    (wire.output, seen.commands, seen.signals)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn no_decoy_names_itself() {
    let all: [Handler; 7] = [protocols::ssh, protocols::smtp, protocols::imap, protocols::mysql, protocols::postgres, protocols::redis, protocols::modbus];
    for handler in all {
        let (out, _, _) = talk(handler, &[b"hello\r\n"]);
        let said = text(&out).to_lowercase();
        for tell in ["trapman", "decoy", "synthetic", ".invalid"] {
            assert!(!said.contains(tell), "{said}");
        }
    }
}

#[test]
fn ssh_sends_its_algorithms_to_an_ssh_client_only() {
    let (out, commands, _) = talk(protocols::ssh, &[b"SSH-2.0-Go\r\n"]);
    let banner = out.iter().position(|b| *b == b'\n').unwrap() + 1;
    let packet = &out[banner..];
    let length = u32::from_be_bytes(packet[..4].try_into().unwrap()) as usize;
    assert_eq!(length + 4, packet.len());
    assert_eq!(packet.len() % 8, 0);
    assert_eq!(packet[5], 20);
    assert_eq!(commands, ["identification"]);
    let (out, _, signals) = talk(protocols::ssh, &[b"GET / HTTP/1.1\r\n"]);
    assert!(text(&out).ends_with("Invalid SSH identification string.\r\n"));
    assert!(signals.contains(&"http_on_other_port"));
}

#[test]
fn smtp_keeps_talking_and_relays_nothing() {
    let (out, commands, _) = talk(protocols::smtp, &[b"EHLO a\r\nMAIL FROM:<a@b>\r\n", b"RCPT TO:<c@d>\r\nDATA\r\nQUIT\r\n"]);
    let said = text(&out);
    assert!(said.contains("554 5.7.1 Relay access denied"));
    assert!(said.ends_with("221 2.0.0 Bye\r\n"));
    assert!(!said.contains("354"));
    assert_eq!(commands, ["EHLO", "MAIL", "RCPT", "DATA", "QUIT"]);
}

#[test]
fn imap_and_redis_refuse_logins_without_keeping_passwords() {
    let (out, commands, _) = talk(protocols::imap, &[b"a1 LOGIN admin hunter2\r\n"]);
    assert!(text(&out).contains("a1 NO [AUTHENTICATIONFAILED]"));
    assert_eq!(commands, ["LOGIN"]);
    let (out, commands, _) = talk(protocols::redis, &[b"*1\r\n$4\r\nPING\r\n*2\r\n$4\r\nAUTH\r\n$7\r\nhunter2\r\n"]);
    assert_eq!(text(&out), "-NOAUTH Authentication required.\r\n-WRONGPASS invalid username-password pair or user is disabled.\r\n");
    assert_eq!(commands, ["PING", "AUTH"]);
}

#[test]
fn mysql_has_a_new_salt_each_time_and_denies_access() {
    let (first, _, _) = talk(protocols::mysql, &[]);
    let (second, _, signals) = talk(protocols::mysql, &[]);
    assert_ne!(first, second);
    assert_eq!(signals, ["no_input"]);
    let mut login = vec![0u8; 32];
    login.extend_from_slice(b"root\0");
    let mut packet = vec![login.len() as u8, 0, 0, 1];
    packet.extend(login);
    let (out, commands, _) = talk(protocols::mysql, &[&packet]);
    assert!(text(&out).contains("Access denied for user 'root'@'192.0.2.7'"));
    assert_eq!(commands, ["login"]);
}

#[test]
fn postgres_declines_tls_then_rejects_the_password() {
    let ssl = [0, 0, 0, 8, 4, 210, 22, 47];
    let mut startup = vec![0, 0, 0, 0, 0, 3, 0, 0];
    startup.extend_from_slice(b"user\0postgres\0\0");
    startup[3] = startup.len() as u8;
    let password = [b'p', 0, 0, 0, 8, b'a', b'b', b'c', 0];
    let (out, commands, _) = talk(protocols::postgres, &[&ssl, &startup, &password]);
    assert_eq!(out[0], b'N');
    assert_eq!(out[1], b'R');
    assert!(text(&out).contains("password authentication failed for user \"postgres\""));
    assert_eq!(commands, ["ssl_request", "startup", "password"]);
}

#[test]
fn modbus_answers_with_an_exception() {
    let (out, _, _) = talk(protocols::modbus, &[&[0, 9, 0, 0, 0, 6, 1, 6, 0, 1, 0, 2]]);
    assert_eq!(out, [0, 9, 0, 0, 0, 3, 1, 0x86, 1]);
}

#[test]
fn dns_refuses_questions_and_ignores_answers() {
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    query.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    let question = query.len();
    query.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
    let answer = protocols::dns_refusal(&query).unwrap();
    assert_eq!(answer.len(), question);
    assert_eq!(answer[3], 5);
    assert_eq!(answer[10..12], [0, 0]);
    assert_eq!(protocols::dns_refusal(&answer), None);
    assert_eq!(protocols::dns_refusal(&query[..10]), None);
}

#[test]
fn the_log_file_is_set_aside_when_full() {
    let dir = std::env::temp_dir().join(format!("decoy-log-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("decoys.jsonl");
    for line in ["first", "second", "third"] {
        crate::log::append(&path, line, 10).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "third\n");
    assert_eq!(std::fs::read_to_string(dir.join("decoys.jsonl.1")).unwrap(), "first\nsecond\n");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_oldest_connection_of_the_greediest_source_makes_room() {
    let ip = |last: u8| IpAddr::from([192, 0, 2, last]);
    assert_eq!(crate::to_close(&[ip(1), ip(1)], ip(1)), None);
    // A source at its own limit loses its own oldest connection, however free the port is.
    assert_eq!(crate::to_close(&[ip(2), ip(1), ip(1), ip(1), ip(1)], ip(1)), Some(1));
    // A full port: whoever holds the most gives way, not the visitor who came first.
    let mut full = vec![ip(9)];
    full.extend([ip(3); 4]);
    full.extend((10..19).map(ip));
    assert_eq!(full.len(), 14);
    assert_eq!(crate::to_close(&full, ip(200)), Some(1));
}

#[test]
fn connections_that_trickle_do_not_keep_a_visitor_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let log = Arc::new(crate::log::Log::new(None));
    thread::spawn(move || crate::serve(listener, 26379, "cache.example.internal".into(), log));

    let held: Vec<TcpStream> = (0..40)
        .map(|_| {
            let mut stream = TcpStream::connect(address).unwrap();
            stream.write_all(b"x").unwrap();
            stream
        })
        .collect();
    let mut visitor = TcpStream::connect(address).unwrap();
    visitor.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    visitor.write_all(b"PING\r\n").unwrap();
    let mut answer = [0u8; 64];
    assert!(visitor.read(&mut answer).unwrap() > 0);
    drop(held);
}
