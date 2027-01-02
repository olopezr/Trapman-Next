//! What each decoy says. Every one of them behaves like a server that refuses to let anybody in:
//! nothing is authenticated, executed, relayed or stored. Passwords are read and dropped.
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const MAX_LINE: usize = 1024;
const MAX_COMMANDS: usize = 20;
const SESSION: Duration = Duration::from_secs(20);

/// What is logged about a connection: names from fixed lists, never what the visitor typed.
#[derive(Default)]
pub struct Seen {
    pub commands: Vec<&'static str>,
    pub signals: Vec<&'static str>,
}

impl Seen {
    fn command(&mut self, name: &'static str) {
        if self.commands.len() < MAX_COMMANDS {
            self.commands.push(name);
        }
    }
    pub fn signal(&mut self, name: &'static str) {
        if !self.signals.contains(&name) {
            self.signals.push(name);
        }
    }
}

pub struct Session<'a, S: Read + Write> {
    stream: &'a mut S,
    buffer: Vec<u8>,
    until: Instant,
    received: usize,
    pub host: &'a str,
    pub peer: &'a str,
    pub seen: Seen,
}

impl<'a, S: Read + Write> Session<'a, S> {
    pub fn new(stream: &'a mut S, host: &'a str, peer: &'a str) -> Self {
        Session { stream, buffer: Vec::new(), until: Instant::now() + SESSION, received: 0, host, peer, seen: Seen::default() }
    }

    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.stream.write_all(bytes)
    }

    /// More bytes into the buffer; false when the visitor is done or out of time.
    fn fill(&mut self) -> bool {
        if Instant::now() >= self.until {
            return false;
        }
        let mut chunk = [0u8; 1024];
        match self.stream.read(&mut chunk) {
            Ok(0) | Err(_) => false,
            Ok(size) => {
                if self.received == 0 {
                    if chunk[0] == 0x16 {
                        self.seen.signal("tls_on_plain_port");
                    } else if [&b"GET "[..], b"HEAD ", b"POST ", b"OPTIONS "].iter().any(|m| chunk[..size].starts_with(m)) {
                        self.seen.signal("http_on_other_port");
                    }
                }
                self.received += size;
                self.buffer.extend_from_slice(&chunk[..size]);
                true
            }
        }
    }

    fn exact(&mut self, size: usize) -> Option<Vec<u8>> {
        while self.buffer.len() < size {
            if !self.fill() {
                return None;
            }
        }
        Some(self.buffer.drain(..size).collect())
    }

    fn line(&mut self) -> Option<String> {
        loop {
            if let Some(end) = self.buffer.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=end).collect();
                return Some(String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n']).to_string());
            }
            if self.buffer.len() > MAX_LINE || !self.fill() {
                return None;
            }
        }
    }

    pub fn finish(mut self) -> Seen {
        if self.received == 0 {
            self.seen.signal("no_input");
        }
        self.seen
    }
}

/// Bytes from the system, for salts and cookies: fixed ones give a decoy away.
pub fn random(size: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; size];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes)).is_err() {
        use std::hash::{BuildHasher, Hasher};
        for byte in bytes.iter_mut() {
            *byte = std::collections::hash_map::RandomState::new().build_hasher().finish() as u8;
        }
    }
    bytes
}

/// A name the visitor sent, cut down to what is safe to say back to them.
fn echoed(bytes: &[u8]) -> String {
    bytes.iter().take(32).map(|b| *b as char).filter(|c| c.is_ascii_alphanumeric() || "._-@".contains(*c)).collect()
}

fn name_of(word: &str, known: &[&'static str]) -> &'static str {
    known.iter().find(|k| k.eq_ignore_ascii_case(word)).copied().unwrap_or("other")
}

// ---- SSH: banner, then the algorithm list of a stock server. No key exchange. --------------
const SSH_LISTS: [&str; 10] = [
    "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
    "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519",
    "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
    "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
    "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
    "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
    "none,zlib@openssh.com",
    "none,zlib@openssh.com",
    "",
    "",
];

fn kexinit() -> Vec<u8> {
    let mut payload = vec![20u8];
    payload.extend(random(16));
    for list in SSH_LISTS {
        payload.extend((list.len() as u32).to_be_bytes());
        payload.extend_from_slice(list.as_bytes());
    }
    payload.extend([0u8; 5]);
    let mut padding = 8 - (payload.len() + 5) % 8;
    if padding < 4 {
        padding += 8;
    }
    let mut packet = ((payload.len() + padding + 1) as u32).to_be_bytes().to_vec();
    packet.push(padding as u8);
    packet.extend(payload);
    packet.extend(random(padding));
    packet
}

pub fn ssh<S: Read + Write>(s: &mut Session<S>) -> io::Result<()> {
    s.send(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")?;
    let Some(ident) = s.line() else { return Ok(()) };
    if !ident.starts_with("SSH-") {
        s.seen.signal("wrong_protocol");
        return s.send(b"Invalid SSH identification string.\r\n");
    }
    s.seen.command("identification");
    s.send(&kexinit())?;
    // The client's own list, and whatever it sends next: there is no answer to give.
    if s.buffer.is_empty() {
        s.fill();
    }
    Ok(())
}

// ---- SMTP: a mail server that relays for nobody. --------------------------------------------
pub fn smtp<S: Read + Write>(s: &mut Session<S>) -> io::Result<()> {
    let host = s.host;
    s.send(format!("220 {host} ESMTP Postfix\r\n").as_bytes())?;
    for _ in 0..MAX_COMMANDS {
        let Some(line) = s.line() else { break };
        let verb = name_of(line.split_whitespace().next().unwrap_or(""), &["EHLO", "HELO", "MAIL", "RCPT", "DATA", "RSET", "NOOP", "VRFY", "STARTTLS", "AUTH", "QUIT"]);
        s.seen.command(verb);
        let answer = match verb {
            "EHLO" => format!("250-{host}\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-ETRN\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 DSN\r\n"),
            "HELO" => format!("250 {host}\r\n"),
            "MAIL" | "RSET" | "NOOP" => "250 2.0.0 Ok\r\n".into(),
            "RCPT" => "554 5.7.1 Relay access denied\r\n".into(),
            "DATA" => "554 5.5.1 Error: no valid recipients\r\n".into(),
            "VRFY" => "252 2.0.0 Cannot VRFY user\r\n".into(),
            "STARTTLS" => "454 4.7.0 TLS not available due to local problem\r\n".into(),
            "AUTH" => "503 5.5.1 Error: authentication not enabled\r\n".into(),
            "QUIT" => "221 2.0.0 Bye\r\n".into(),
            _ => {
                s.seen.signal("unknown_command");
                "502 5.5.2 Error: command not recognized\r\n".into()
            }
        };
        s.send(answer.as_bytes())?;
        if verb == "QUIT" {
            break;
        }
    }
    Ok(())
}

// ---- IMAP: every login fails. ----------------------------------------------------------------
const IMAP_CAPABILITY: &str = "IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE AUTH=PLAIN";

pub fn imap<S: Read + Write>(s: &mut Session<S>) -> io::Result<()> {
    s.send(format!("* OK [CAPABILITY {IMAP_CAPABILITY}] Dovecot ready.\r\n").as_bytes())?;
    for _ in 0..MAX_COMMANDS {
        let Some(line) = s.line() else { break };
        let mut words = line.split_whitespace();
        let tag: String = words.next().unwrap_or("*").chars().filter(char::is_ascii_alphanumeric).take(16).collect();
        let tag = if tag.is_empty() { "*".to_string() } else { tag };
        let verb = name_of(words.next().unwrap_or(""), &["CAPABILITY", "NOOP", "LOGIN", "AUTHENTICATE", "STARTTLS", "ID", "LOGOUT"]);
        s.seen.command(verb);
        let answer = match verb {
            "CAPABILITY" => format!("* CAPABILITY {IMAP_CAPABILITY}\r\n{tag} OK Capability completed.\r\n"),
            "NOOP" => format!("{tag} OK NOOP completed.\r\n"),
            "ID" => format!("* ID (\"name\" \"Dovecot\")\r\n{tag} OK ID completed.\r\n"),
            "LOGIN" | "AUTHENTICATE" => format!("{tag} NO [AUTHENTICATIONFAILED] Authentication failed.\r\n"),
            "LOGOUT" => format!("* BYE Logging out\r\n{tag} OK Logout completed.\r\n"),
            _ => {
                s.seen.signal("unknown_command");
                format!("{tag} BAD Error in IMAP command received by server.\r\n")
            }
        };
        s.send(answer.as_bytes())?;
        if verb == "LOGOUT" {
            break;
        }
    }
    Ok(())
}

// ---- MySQL: greeting, then "access denied". --------------------------------------------------
static CONNECTION: AtomicU32 = AtomicU32::new(0);

fn mysql_packet(sequence: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = (payload.len() as u32).to_le_bytes()[..3].to_vec();
    packet.push(sequence);
    packet.extend_from_slice(payload);
    packet
}

pub fn mysql<S: Read + Write>(s: &mut Session<S>) -> io::Result<()> {
    // Thread ids of a server that has been up for a while, counting upwards.
    CONNECTION.compare_exchange(0, 1000 + u32::from(random(1)[0]) * 37, Ordering::Relaxed, Ordering::Relaxed).ok();
    let id = CONNECTION.fetch_add(1, Ordering::Relaxed);
    let salt: Vec<u8> = random(20).iter().map(|b| 33 + b % 94).collect();
    let capabilities: u32 = 0x0008_8205;
    let mut hello = vec![10u8];
    hello.extend_from_slice(b"8.0.36-0ubuntu0.22.04.1\0");
    hello.extend(id.to_le_bytes());
    hello.extend_from_slice(&salt[..8]);
    hello.push(0);
    hello.extend((capabilities as u16).to_le_bytes());
    hello.push(45);
    hello.extend(2u16.to_le_bytes());
    hello.extend(((capabilities >> 16) as u16).to_le_bytes());
    hello.push(21);
    hello.extend([0u8; 10]);
    hello.extend_from_slice(&salt[8..]);
    hello.push(0);
    hello.extend_from_slice(b"mysql_native_password\0");
    s.send(&mysql_packet(0, &hello))?;

    let Some(header) = s.exact(4) else { return Ok(()) };
    let length = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
    if !(33..=4096).contains(&length) {
        s.seen.signal("wrong_protocol");
        return Ok(());
    }
    let Some(login) = s.exact(length) else { return Ok(()) };
    s.seen.command("login");
    let user = echoed(login[32..].split(|b| *b == 0).next().unwrap_or(b""));
    let mut error = vec![0xff];
    error.extend(1045u16.to_le_bytes());
    error.extend_from_slice(format!("#28000Access denied for user '{user}'@'{}' (using password: YES)", s.peer).as_bytes());
    s.send(&mysql_packet(header[3].wrapping_add(1), &error))
}

// ---- PostgreSQL: no TLS, asks for a password, refuses it. -----------------------------------
fn pg_message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut message = vec![tag];
    message.extend((body.len() as u32 + 4).to_be_bytes());
    message.extend_from_slice(body);
    message
}

pub fn postgres<S: Read + Write>(s: &mut Session<S>) -> io::Result<()> {
    for _ in 0..3 {
        let Some(header) = s.exact(8) else { return Ok(()) };
        let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        match u32::from_be_bytes([header[4], header[5], header[6], header[7]]) {
            // SSLRequest and GSSENCRequest: "no", and the client goes on in the clear.
            80877103 | 80877104 if length == 8 => {
                s.seen.command("ssl_request");
                s.send(b"N")?;
            }
            196608 if (9..=4096).contains(&length) => {
                let Some(body) = s.exact(length - 8) else { return Ok(()) };
                s.seen.command("startup");
                let mut fields = body.split(|b| *b == 0);
                let mut user = String::new();
                while let (Some(key), Some(value)) = (fields.next(), fields.next()) {
                    if key == b"user" {
                        user = echoed(value);
                    }
                }
                let mut ask = 5u32.to_be_bytes().to_vec();
                ask.extend(random(4));
                s.send(&pg_message(b'R', &ask))?;
                let Some(reply) = s.exact(5) else { return Ok(()) };
                let size = u32::from_be_bytes([reply[1], reply[2], reply[3], reply[4]]) as usize;
                if reply[0] != b'p' || !(4..=1024).contains(&size) || s.exact(size - 4).is_none() {
                    return Ok(());
                }
                s.seen.command("password");
                let error = format!("SFATAL\0VFATAL\0C28P01\0Mpassword authentication failed for user \"{user}\"\0Fauth.c\0L335\0Rauth_failed\0\0");
                return s.send(&pg_message(b'E', error.as_bytes()));
            }
            _ => {
                s.seen.signal("wrong_protocol");
                return Ok(());
            }
        }
    }
    Ok(())
}

// ---- Redis: a server with a password. --------------------------------------------------------
fn redis_command<S: Read + Write>(s: &mut Session<S>) -> Option<String> {
    let first = s.line()?;
    let Some(count) = first.strip_prefix('*') else {
        return Some(first.split_whitespace().next().unwrap_or("").to_string());
    };
    let count: usize = count.parse().ok().filter(|n| (1..=16).contains(n))?;
    let mut name = None;
    for _ in 0..count {
        s.line()?.strip_prefix('$')?;
        let value = s.line()?;
        name.get_or_insert(value);
    }
    name
}

pub fn redis<S: Read + Write>(s: &mut Session<S>) -> io::Result<()> {
    for _ in 0..MAX_COMMANDS {
        let Some(word) = redis_command(s) else { break };
        let verb = name_of(&word, &["PING", "INFO", "AUTH", "HELLO", "CONFIG", "GET", "SET", "KEYS", "COMMAND", "QUIT"]);
        s.seen.command(verb);
        if verb == "other" {
            s.seen.signal("unknown_command");
        }
        let answer: &[u8] = match verb {
            "AUTH" => b"-WRONGPASS invalid username-password pair or user is disabled.\r\n",
            "QUIT" => b"+OK\r\n",
            _ => b"-NOAUTH Authentication required.\r\n",
        };
        s.send(answer)?;
        if verb == "QUIT" {
            break;
        }
    }
    Ok(())
}

// ---- Modbus/TCP: every function is refused. --------------------------------------------------
pub fn modbus<S: Read + Write>(s: &mut Session<S>) -> io::Result<()> {
    for _ in 0..MAX_COMMANDS {
        let Some(request) = s.exact(8) else { break };
        let length = u16::from_be_bytes([request[4], request[5]]) as usize;
        if request[2] != 0 || request[3] != 0 || !(2..=254).contains(&length) {
            s.seen.signal("wrong_protocol");
            break;
        }
        if s.exact(length - 2).is_none() {
            break;
        }
        s.seen.command("request");
        s.send(&[request[0], request[1], 0, 0, 0, 3, request[6], request[7] | 0x80, 0x01])?;
    }
    Ok(())
}

// ---- DNS: a server that answers for no zone it is asked about. -------------------------------
/// REFUSED with the question and nothing else, so the answer is never larger than the query.
/// Answers and malformed packets get nothing: replying to a reply can loop between two servers.
pub fn dns_refusal(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 17 || query[2] & 0x80 != 0 || query[4..6] != [0, 1] {
        return None;
    }
    let mut at = 12;
    while *query.get(at)? != 0 {
        if query[at] & 0xc0 != 0 {
            return None;
        }
        at += 1 + query[at] as usize;
    }
    let mut answer = query.get(..at + 5)?.to_vec();
    answer[2] = (query[2] & 0x79) | 0x80;
    answer[3] = 0x05;
    answer[6..12].fill(0);
    Some(answer)
}
