use std::io::Write;
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::thread;

/// Access lines leave the request task. A full queue drops the line.
#[derive(Clone)]
pub struct AccessLog {
    tx: SyncSender<String>,
}

impl AccessLog {
    pub fn open(path: &str) -> std::io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        let (tx, rx) = sync_channel::<String>(1024);
        thread::Builder::new()
            .name("access-log".into())
            .spawn(move || {
                let mut file = file;
                while let Ok(line) = rx.recv() {
                    let _ = writeln!(file, "{line}");
                }
            })
            .map_err(std::io::Error::other)?;
        Ok(Self { tx })
    }

    pub fn record(&self, line: String) {
        match self.tx.try_send(line) {
            Ok(()) | Err(TrySendError::Disconnected(_)) | Err(TrySendError::Full(_)) => {}
        }
    }
}
