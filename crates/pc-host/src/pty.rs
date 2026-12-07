use anyhow::Result;
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use zeronet_proto::{flags, E2eeCipher, Frame, StreamType};

pub struct PtySession {
    pub input_tx: mpsc::Sender<Vec<u8>>,
    master: Mutex<Box<dyn MasterPty + Send>>,
    child: Mutex<Box<dyn Child + Send + Sync>>,
}

impl PtySession {
    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        if let Ok(m) = self.master.lock() {
            m.resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })?;
        }
        Ok(())
    }

    pub fn kill(&self) {
        if let Ok(mut c) = self.child.lock() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        self.kill();
    }
}

pub fn spawn_pty(
    channel_id: u32,
    outbound: mpsc::Sender<Frame>,
    cipher: Arc<E2eeCipher>,
) -> Result<PtySession> {
    let pty_system = native_pty_system();
    let pair = pty_system.openpty(PtySize {
        rows: 30,
        cols: 120,
        pixel_width: 0,
        pixel_height: 0,
    })?;

    #[cfg(windows)]
    let shell = "powershell.exe";
    #[cfg(not(windows))]
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".to_string());

    let cmd = CommandBuilder::new(shell);
    let child = pair.slave.spawn_command(cmd)?;

    let mut reader = pair.master.try_clone_reader()?;
    let mut writer = pair.master.take_writer()?;

    let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(128);

    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Ok(encrypted) = cipher.encrypt_next(&buf[..n]) {
                        let frame = Frame::new(
                            channel_id,
                            StreamType::PtyTerminal,
                            flags::E2EE_ENCRYPTED,
                            encrypted,
                        );
                        if outbound.blocking_send(frame).is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        while let Some(data) = in_rx.recv().await {
            if writer.write_all(&data).is_err() || writer.flush().is_err() {
                break;
            }
        }
    });

    Ok(PtySession {
        input_tx: in_tx,
        master: Mutex::new(pair.master),
        child: Mutex::new(child),
    })
}
