use std::io::{self, Cursor, Read, Write};

use rustls::Connection;

use super::Shared;

/// The only owner of TLS state. Transport futures run in the other two
/// branches; no lock is held during cryptography or network I/O.
pub(super) async fn run(
    shared: &Shared,
    mut connection: Connection,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
) -> io::Result<()> {
    let mut incoming = Some(incoming);
    let mut outgoing = Some(outgoing);
    let mut pending_write = None;
    let mut pending_read = None;
    loop {
        let change = shared.changed.listen();
        shared.check()?;

        let (received, written) = {
            let mut state = shared.lock();
            (state.read_done.take(), state.write_done.take())
        };
        if let Some(mut bytes) = received {
            let mut input = Cursor::new(bytes.as_slice());
            while input.position() < bytes.len() as u64 {
                if connection.read_tls(&mut input)? == 0 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                connection.process_new_packets().map_err(|error| {
                    tls_lattice_platform::TlsProtocolError::into_io(
                        io::ErrorKind::InvalidData,
                        error,
                    )
                })?;
            }
            bytes.clear();
            incoming = Some(bytes);
        }
        if let Some(bytes) = written {
            outgoing = Some(bytes);
        }

        // A pending raw write does not prevent receiving/decrypting input.
        // Do not admit another application write until all previous
        // ciphertext has been delivered.
        if outgoing.is_some() && !connection.wants_write() {
            if let Some(reply) = pending_write.take() {
                shared.lock().write_reply = Some(reply);
                shared.changed.notify();
            }
            let request = shared.lock().write_request.take();
            if let Some(data) = request {
                let count = connection.writer().write(&data)?;
                if count == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                pending_write = Some((count, data));
            }
        }

        if pending_read.is_none() {
            pending_read = shared.lock().read_request.take();
        }
        if let Some(mut data) = pending_read.take() {
            match connection.reader().read(&mut data) {
                Ok(count) => {
                    data.truncate(count);
                    let mut state = shared.lock();
                    state.read_reply = Some(data);
                    drop(state);
                    shared.changed.notify();
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    // Keep the same initialized allocation for the next poll.
                    pending_read = Some(data);
                    // Bound TLS control-record buffering even when the
                    // peer stops reading. At most one encrypted read is
                    // in flight, and no new one while output is queued.
                    if !connection.wants_write()
                        && let Some(bytes) = incoming.take()
                    {
                        shared.lock().read_start = Some(bytes);
                        shared.changed.notify();
                    }
                }
                Err(error) => return Err(error),
            }
        }

        if connection.wants_write()
            && let Some(mut bytes) = outgoing.take()
        {
            bytes.clear();
            let count = connection.write_tls(&mut bytes)?;
            if count == 0 || count != bytes.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            shared.lock().write_start = Some(bytes);
            shared.changed.notify();
        } else if outgoing.is_some()
            && let Some(reply) = pending_write.take()
        {
            shared.lock().write_reply = Some(reply);
            shared.changed.notify();
        }

        // The driver polls the other branches whenever this future parks.
        // A notification published by this iteration may already be ready,
        // so explicitly yield once to keep the pumps fair.
        let mut yielded = false;
        std::future::poll_fn(|cx| {
            if yielded {
                std::task::Poll::Ready(())
            } else {
                yielded = true;
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            }
        })
        .await;
        change.wait().await;
    }
}
