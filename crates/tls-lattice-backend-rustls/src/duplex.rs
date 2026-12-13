//! One protocol-state owner with independent encrypted transport pumps.

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use async_lattice::{
    io::{AsyncRead, AsyncWrite, write_all},
    runtime::{
        race::{Either, race},
        signal::ChangeSignal,
    },
};
use rustls::Connection;

use crate::session::{READ_CHUNK, WRITE_CHUNK};

mod engine;

#[derive(Default)]
struct State {
    terminal: Option<io::ErrorKind>,
    read_limit: Option<usize>,
    read_reply: Option<Vec<u8>>,
    write_request: Option<Vec<u8>>,
    write_reply: Option<usize>,
    // At most one raw operation per direction, with owned buffers passed
    // between the engine and transport pumps.
    read_start: Option<Vec<u8>>,
    read_done: Option<Vec<u8>>,
    write_start: Option<Vec<u8>>,
    write_done: Option<Vec<u8>>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    changed: ChangeSignal,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stop(&self, kind: io::ErrorKind) {
        let changed = {
            let mut state = self.lock();
            if state.terminal.is_some() {
                false
            } else {
                state.terminal = Some(kind);
                true
            }
        };
        if changed {
            self.changed.notify();
        }
    }

    fn check(&self) -> io::Result<()> {
        self.lock().terminal.map_or(Ok(()), |kind| Err(kind.into()))
    }

    // Register before checking the predicate, so no publication is lost.
    async fn wait<T>(&self, mut take: impl FnMut(&mut State) -> Option<T>) -> io::Result<T> {
        loop {
            let change = self.changed.listen();
            {
                let mut state = self.lock();
                if let Some(kind) = state.terminal {
                    return Err(kind.into());
                }
                if let Some(value) = take(&mut state) {
                    return Ok(value);
                }
            }
            change.wait().await;
        }
    }
}

struct StopGuard<'a> {
    shared: &'a Shared,
    armed: bool,
}

impl Drop for StopGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.shared.stop(io::ErrorKind::ConnectionAborted);
        }
    }
}

struct DriverGuard(Arc<Shared>);

impl DriverGuard {
    fn shared(&self) -> &Shared {
        &self.0
    }
}

impl Drop for DriverGuard {
    fn drop(&mut self) {
        self.0.stop(io::ErrorKind::BrokenPipe);
    }
}

/// Independently usable TLS reader. Cancelling an in-flight operation or
/// dropping either half terminates this connection rather than losing data.
pub struct DuplexReader(Arc<Shared>);

/// Independently usable TLS writer. Each successful write acknowledges
/// ciphertext delivery to the underlying writer, including its flush.
pub struct DuplexWriter(Arc<Shared>);

impl Drop for DuplexReader {
    fn drop(&mut self) {
        self.0.stop(io::ErrorKind::ConnectionAborted);
    }
}

impl Drop for DuplexWriter {
    fn drop(&mut self) {
        self.0.stop(io::ErrorKind::ConnectionAborted);
    }
}

impl AsyncRead for DuplexReader {
    async fn read_append(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
        let limit = (buffer.capacity() - buffer.len()).min(READ_CHUNK);
        if limit == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.0.check()?;
        let mut guard = StopGuard {
            shared: &self.0,
            armed: true,
        };
        self.0.lock().read_limit = Some(limit);
        self.0.changed.notify();
        let data = self.0.wait(|state| state.read_reply.take()).await?;
        let count = data.len();
        buffer.extend_from_slice(&data);
        guard.armed = false;
        Ok(count)
    }
}

impl AsyncWrite for DuplexWriter {
    async fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.check()?;
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut guard = StopGuard {
            shared: &self.0,
            armed: true,
        };
        // One bounded owned plaintext request is needed across the task
        // boundary. A borrowed slice cannot outlive this operation.
        self.0.lock().write_request = Some(buffer[..buffer.len().min(WRITE_CHUNK)].to_vec());
        self.0.changed.notify();
        let count = self.0.wait(|state| state.write_reply.take()).await?;
        guard.armed = false;
        Ok(count)
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.0.check()
    }
}

type Driver = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'static>>;

pub(super) fn split<R: AsyncRead + 'static, W: AsyncWrite + 'static>(
    connection: Connection,
    reader: R,
    writer: W,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
) -> (DuplexReader, DuplexWriter, Driver) {
    let shared = Arc::new(Shared::default());
    // Construct the guard before constructing the future: even dropping an
    // unpolled driver must close the application halves.
    let guard = DriverGuard(Arc::clone(&shared));
    let driver = Box::pin(async move {
        let shared = guard.shared();
        let result = match race(
            engine::run(shared, connection, incoming, outgoing),
            race(read_pump(shared, reader), write_pump(shared, writer)),
        )
        .await
        {
            Either::First(result)
            | Either::Second(Either::First(result))
            | Either::Second(Either::Second(result)) => result,
        };
        let kind = result
            .as_ref()
            .err()
            .map_or(io::ErrorKind::BrokenPipe, io::Error::kind);
        shared.stop(kind);
        result
    });
    (
        DuplexReader(Arc::clone(&shared)),
        DuplexWriter(shared),
        driver,
    )
}

async fn read_pump(shared: &Shared, mut reader: impl AsyncRead) -> io::Result<()> {
    loop {
        let mut buffer = shared.wait(|state| state.read_start.take()).await?;
        buffer.clear();
        buffer.reserve(READ_CHUNK);
        let count = reader.read_append(&mut buffer).await?;
        if count != buffer.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        shared.lock().read_done = Some(buffer);
        shared.changed.notify();
    }
}

async fn write_pump(shared: &Shared, mut writer: impl AsyncWrite) -> io::Result<()> {
    loop {
        let mut buffer = shared.wait(|state| state.write_start.take()).await?;
        write_all(&mut writer, &buffer).await?;
        writer.flush().await?;
        buffer.clear();
        shared.lock().write_done = Some(buffer);
        shared.changed.notify();
    }
}
