use std::io::{self, Cursor, Read, Write};

use async_lattice::io::{AsyncRead, AsyncWrite, write_all};
use rustls::{Connection, ProtocolVersion};
use tls_lattice_model::TlsVersion;
use tls_lattice_platform::{DuplexTlsSession, TlsSession};

pub(crate) const READ_CHUNK: usize = 8192;
pub(crate) const WRITE_CHUNK: usize = 16384;
const BUFFER_LIMIT: usize = 65536;

/// A completed rustls session with reusable encrypted I/O buffers.
/// I/O is driven solely by the supplied asynchronous transport halves.
pub struct RustlsSession<R, W> {
    connection: Connection,
    reader: R,
    writer: W,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    version: TlsVersion,
    usable: bool,
}

impl<R: AsyncRead, W: AsyncWrite> RustlsSession<R, W> {
    pub(crate) async fn handshake(
        mut connection: Connection,
        reader: R,
        writer: W,
    ) -> io::Result<Self> {
        connection.set_buffer_limit(Some(BUFFER_LIMIT));
        let mut session = Self {
            connection,
            reader,
            writer,
            incoming: Vec::with_capacity(READ_CHUNK),
            outgoing: Vec::new(),
            version: TlsVersion::Tls13,
            usable: false,
        };
        loop {
            session.send_pending().await?;
            if !session.connection.is_handshaking() {
                break;
            }
            if !session.connection.wants_read() {
                return Err(io::Error::other("TLS handshake cannot make progress"));
            }
            session.receive().await?;
        }
        session.version = match session.connection.protocol_version() {
            Some(ProtocolVersion::TLSv1_2) => TlsVersion::Tls12,
            Some(ProtocolVersion::TLSv1_3) => TlsVersion::Tls13,
            _ => return Err(io::Error::other("unsupported negotiated TLS version")),
        };
        session.usable = true;
        Ok(session)
    }

    fn begin(&mut self) -> io::Result<()> {
        if !self.usable {
            return Err(io::Error::other("TLS session failed or cancelled"));
        }
        // Cancellation after a partial encrypted write cannot be resumed
        // safely. Only successful completion restores usability.
        self.usable = false;
        Ok(())
    }

    async fn send_pending(&mut self) -> io::Result<()> {
        while self.connection.wants_write() {
            self.outgoing.clear();
            let count = self.connection.write_tls(&mut self.outgoing)?;
            if count == 0 || count != self.outgoing.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            write_all(&mut self.writer, &self.outgoing).await?;
        }
        self.writer.flush().await
    }

    async fn receive(&mut self) -> io::Result<()> {
        self.incoming.clear();
        let count = self.reader.read_append(&mut self.incoming).await?;
        if count != self.incoming.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS transport closed without close_notify",
            ));
        }
        let mut input = Cursor::new(self.incoming.as_slice());
        while input.position() < count as u64 {
            if self.connection.read_tls(&mut input)? == 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.connection.process_new_packets().map_err(|error| {
                tls_lattice_platform::TlsProtocolError::into_io(io::ErrorKind::InvalidData, error)
            })?;
        }
        Ok(())
    }

    async fn read_plain(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
        let start = buffer.len();
        let spare = (buffer.capacity() - start).min(READ_CHUNK);
        if spare == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        loop {
            buffer.resize(start + spare, 0);
            let result = self.connection.reader().read(&mut buffer[start..]);
            buffer.truncate(start + result.as_ref().copied().unwrap_or(0));
            match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.send_pending().await?;
                    self.receive().await?;
                    self.send_pending().await?;
                }
                result => return result,
            }
        }
    }

    async fn write_plain(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.send_pending().await?;
        let count = self
            .connection
            .writer()
            .write(&buffer[..buffer.len().min(WRITE_CHUNK)])?;
        self.send_pending().await?;
        Ok(count)
    }
}

impl<R: AsyncRead, W: AsyncWrite> AsyncRead for RustlsSession<R, W> {
    async fn read_append(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
        if buffer.capacity() == buffer.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.begin()?;
        let result = self.read_plain(buffer).await;
        self.usable = result.is_ok();
        result
    }
}

impl<R: AsyncRead, W: AsyncWrite> AsyncWrite for RustlsSession<R, W> {
    async fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.begin()?;
        let result = self.write_plain(buffer).await;
        self.usable = result.is_ok();
        result
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.begin()?;
        let result = self.send_pending().await;
        self.usable = result.is_ok();
        result
    }
}

impl<R: AsyncRead, W: AsyncWrite> TlsSession for RustlsSession<R, W> {
    fn version(&self) -> TlsVersion {
        self.version
    }

    fn alpn(&self) -> Option<&[u8]> {
        self.connection.alpn_protocol()
    }

    async fn close(mut self) -> io::Result<()> {
        self.begin()?;
        self.connection.send_close_notify();
        self.send_pending().await
    }
}

impl<R: AsyncRead + 'static, W: AsyncWrite + 'static> DuplexTlsSession for RustlsSession<R, W> {
    type Reader = crate::duplex::DuplexReader;
    type Writer = crate::duplex::DuplexWriter;
    type Driver =
        std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'static>>;

    fn into_duplex(self) -> io::Result<(Self::Reader, Self::Writer, Self::Driver)> {
        if !self.usable {
            return Err(io::Error::other("TLS session failed or cancelled"));
        }
        Ok(crate::duplex::split(
            self.connection,
            self.reader,
            self.writer,
            self.incoming,
            self.outgoing,
        ))
    }
}
