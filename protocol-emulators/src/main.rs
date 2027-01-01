use std::{env, io::{Read, Write}, net::{TcpListener, TcpStream}, thread, time::Duration};

fn reply(mut s: TcpStream, port: u16) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
    match port {
        2222 => { let _ = s.write_all(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\\r\\n"); }
        2525 => {
            let _ = s.write_all(b"220 mail.tarnwick.invalid ESMTP ready\\r\\n");
            let mut buf=[0u8;1024];
            if let Ok(n)=s.read(&mut buf) {
                let cmd=String::from_utf8_lossy(&buf[..n]).to_ascii_uppercase();
                if cmd.starts_with("EHLO") || cmd.starts_with("HELO") { let _=s.write_all(b"250-mail.tarnwick.invalid\\r\\n250 NOOP QUIT HELP\\r\\n"); }
                else if cmd.starts_with("QUIT") { let _=s.write_all(b"221 bye\\r\\n"); }
                else { let _=s.write_all(b"502 command not implemented\\r\\n"); }
            }
        },
        26379 => {
            let mut buf=[0u8;512];
            if let Ok(n)=s.read(&mut buf) {
                let text=String::from_utf8_lossy(&buf[..n]).to_ascii_uppercase();
                if text.contains("PING") { let _=s.write_all(b"+PONG\\r\\n"); }
                else if text.contains("INFO") { let _=s.write_all(b"$35\\r\\n# Server\\r\\ntrapman_decoy:1\\r\\n"); }
                else { let _=s.write_all(b"-ERR command disabled on decoy\\r\\n"); }
            }
        },
        _ => { let _=s.write_all(b"Trapman synthetic service\\r\\n"); }
    }
    let _=s.shutdown(std::net::Shutdown::Both);
}
fn main() {
    let ports: Vec<u16>=env::var("DECOY_PORTS").unwrap_or_else(|_|"2222,2525,26379".into()).split(',').filter_map(|x|x.parse().ok()).collect();
    if ports.is_empty(){eprintln!("no valid DECOY_PORTS");std::process::exit(2);}
    for port in ports {
        let bind=env::var("DECOY_BIND").unwrap_or_else(|_|"0.0.0.0".into());
        let addr=format!("{}:{}",bind,port);
        let listener=match TcpListener::bind(&addr){Ok(v)=>v,Err(e)=>{eprintln!("cannot bind {}: {}",addr,e);continue;}};
        thread::spawn(move || for stream in listener.incoming().flatten(){thread::spawn(move||reply(stream,port));});
        eprintln!("synthetic decoy listening on {}",addr);
    }
    loop { thread::park(); }
}
