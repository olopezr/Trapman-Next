//! One line per connection, to standard output and, if asked, to a file that the web side reads.
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::PathBuf,
    sync::Mutex,
};

/// When the file is this big it is set aside as `.1`, over the one before.
const MAX_BYTES: u64 = 5 * 1024 * 1024;

pub struct Log {
    file: Mutex<Option<PathBuf>>,
}

impl Log {
    pub fn new(file: Option<String>) -> Self {
        Log { file: Mutex::new(file.filter(|f| !f.is_empty()).map(PathBuf::from)) }
    }

    /// A closed pipe or a full disk must not take a worker down.
    pub fn write(&self, line: &str) {
        let _ = writeln!(io::stdout(), "{line}");
        let guard = self.file.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(path) = guard.as_ref() {
            if let Err(error) = append(path, line, MAX_BYTES) {
                eprintln!("decoy log not written: {error}");
            }
        }
    }
}

pub fn append(path: &PathBuf, line: &str, max: u64) -> io::Result<()> {
    if fs::metadata(path).map(|m| m.len() >= max).unwrap_or(false) {
        let mut old = path.clone().into_os_string();
        old.push(".1");
        fs::rename(path, old)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(format!("{line}\n").as_bytes())
}
