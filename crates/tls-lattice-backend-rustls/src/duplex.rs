//! One protocol-state owner with independent encrypted transport pumps.

use std::{
    future::Future,
    io, mem,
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
    read_request: Option<Vec<u8>>,
    read_reply: Option<Vec<u8>>,
    write_request: Option<Vec<u8>>,
    write_reply: Option<(usize, Vec<u8>)>,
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
pub struct DuplexReader(Arc<Shared>, Vec<u8>);

/// Independently usable TLS writer. Each successful write acknowledges
/// ciphertext delivery to the underlying writer, including its flush.
pub struct DuplexWriter(Arc<Shared>, Vec<u8>);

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
        // The driver owns the scratch allocation while a read is pending.
        // Cancellation leaves the caller's original buffer untouched.
        self.1.resize(limit, 0);
        self.0.lock().read_request = Some(mem::take(&mut self.1));
        self.0.changed.notify();
        let data = self.0.wait(|state| state.read_reply.take()).await?;
        let count = data.len();
        buffer.extend_from_slice(&data);
        self.1 = data;
        self.1.clear();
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
        // Reuse a bounded owned request across the task boundary.
        // A borrowed slice cannot outlive this operation.
        self.1.clear();
        self.1
            .extend_from_slice(&buffer[..buffer.len().min(WRITE_CHUNK)]);
        self.0.lock().write_request = Some(mem::take(&mut self.1));
        self.0.changed.notify();
        let (count, data) = self.0.wait(|state| state.write_reply.take()).await?;
        self.1 = data;
        self.1.clear();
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
        DuplexReader(Arc::clone(&shared), Vec::new()),
        DuplexWriter(shared, Vec::new()),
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


#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};

    #[test]
    fn read_reuses_plaintext_storage_across_requests() {
        let shared = Arc::new(Shared::default());
        let mut reader = DuplexReader(Arc::clone(&shared), Vec::new());
        let mut out = Vec::with_capacity(16);
        let mut cx = Context::from_waker(Waker::noop());
        let mut pointer = None;
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            out.clear();
            {
                let mut future = std::pin::pin!(reader.read_append(&mut out));
                assert!(future.as_mut().poll(&mut cx).is_pending());
                let mut request = shared.lock().read_request.take().unwrap();
                if let Some(previous) = pointer {
                    assert_eq!(request.as_ptr(), previous);
                }
                pointer = Some(request.as_ptr());
                assert!(request.len() >= payload.len());
                request[..payload.len()].copy_from_slice(payload);
                request.truncate(payload.len());
                shared.lock().read_reply = Some(request);
                shared.changed.notify();
                assert!(matches!(
                    future.as_mut().poll(&mut cx),
                    Poll::Ready(Ok(count)) if count == payload.len()
                ));
            }
            assert_eq!(out, payload);
        }
    }

    #[test]
    fn write_reuses_plaintext_storage_after_acknowledgement() {
        let shared = Arc::new(Shared::default());
        let mut writer = DuplexWriter(Arc::clone(&shared), Vec::new());
        let mut cx = Context::from_waker(Waker::noop());
        let mut pointer = None;
        for payload in [b"second".as_slice(), b"first".as_slice()] {
            let mut future = std::pin::pin!(writer.write(payload));
            assert!(future.as_mut().poll(&mut cx).is_pending());
            let request = shared.lock().write_request.take().unwrap();
            assert_eq!(request, payload);
            if let Some(previous) = pointer {
                assert_eq!(request.as_ptr(), previous);
            }
            pointer = Some(request.as_ptr());
            shared.lock().write_reply = Some((payload.len(), request));
            shared.changed.notify();
            assert!(matches!(
                future.as_mut().poll(&mut cx),
                Poll::Ready(Ok(count)) if count == payload.len()
            ));
        }
    }

    #[test]
    fn cancelled_read_preserves_caller_bytes_and_aborts_session() {
        let shared = Arc::new(Shared::default());
        let mut reader = DuplexReader(Arc::clone(&shared), Vec::new());
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(b"prefix");
        let mut cx = Context::from_waker(Waker::noop());
        {
            let mut future = std::pin::pin!(reader.read_append(&mut out));
            assert!(future.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(out, b"prefix");
        assert_eq!(
            shared.check().unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }
}
