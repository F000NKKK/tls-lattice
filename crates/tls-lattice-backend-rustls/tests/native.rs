#![cfg(all(
    any(target_os = "linux", target_os = "macos", target_os = "windows"),
    any(feature = "ring", feature = "aws-lc")
))]

use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use async_lattice::{
    io::{AsyncRead, AsyncWrite, write_all},
    native::Runtime,
    runtime::{
        oneshot,
        race::{Either, race},
        timer::{TimeoutError, timeout_at},
    },
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::PrivateKeyDer};
use tls_lattice_backend_rustls::{RustlsClient, RustlsServer};
use tls_lattice_model::TlsVersion;
use tls_lattice_platform::{ClientHandshake, DuplexTlsSession, ServerHandshake, TlsSession};
use transport_lattice::{
    NativeProvider,
    platform::{TcpBind, TcpConnection, TcpConnector, TcpListener},
};

fn configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = cert.der().clone();
    let key = PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();

    #[cfg(feature = "ring")]
    #[allow(deprecated)]
    let crypto = Arc::new(rustls::crypto::ring::default_provider());
    #[cfg(all(not(feature = "ring"), feature = "aws-lc"))]
    let crypto = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let mut server = ServerConfig::builder_with_provider(Arc::clone(&crypto))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    server.alpn_protocols = vec![b"dot".to_vec()];
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut client = ClientConfig::builder_with_provider(crypto)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"dot".to_vec()];
    (Arc::new(server), Arc::new(client))
}

async fn read_bytes(reader: &mut impl AsyncRead, length: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(length);
    while bytes.len() < length {
        assert_ne!(reader.read_append(&mut bytes).await.unwrap(), 0);
    }
    bytes
}

#[test]
fn authenticated_native_tls_roundtrip_and_clean_close() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (server_config, client_config) = configs();
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let server = async {
                let (reader, writer) = listener.accept().await.unwrap().split();
                let mut tls = RustlsServer::new(server_config)
                    .accept(reader, writer)
                    .await
                    .unwrap();
                assert_eq!(tls.alpn(), Some(&b"dot"[..]));
                assert_eq!(read_bytes(&mut tls, 3).await, b"abc".as_slice());
                write_all(&mut tls, b"xyz").await.unwrap();
                let mut bytes = Vec::with_capacity(8);
                assert_eq!(tls.read_append(&mut bytes).await.unwrap(), 0);
                drop(tls);
            };
            let client = async {
                let (reader, writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                let mut tls = RustlsClient::new(client_config, "localhost".try_into().unwrap())
                    .connect(reader, writer)
                    .await
                    .unwrap();
                assert_eq!(tls.version(), TlsVersion::Tls13);
                assert_eq!(tls.alpn(), Some(&b"dot"[..]));
                write_all(&mut tls, b"abc").await.unwrap();
                assert_eq!(read_bytes(&mut tls, 3).await, b"xyz".as_slice());
                tls.close().await.unwrap();
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
}

#[test]
fn wrong_identity_is_rejected() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (server_config, client_config) = configs();
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let server = async {
                let (reader, writer) = listener.accept().await.unwrap().split();
                assert!(
                    RustlsServer::new(server_config)
                        .accept(reader, writer)
                        .await
                        .is_err()
                );
            };
            let client = async {
                let (reader, writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                let result = RustlsClient::new(client_config, "wrong.example".try_into().unwrap())
                    .connect(reader, writer)
                    .await;
                let Err(error) = result else {
                    panic!("wrong identity accepted");
                };
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                assert!(tls_lattice_platform::TlsProtocolError::is_io(&error));
                assert!(
                    error
                        .get_ref()
                        .unwrap()
                        .source()
                        .unwrap()
                        .is::<rustls::Error>(),
                    "the original engine error remains available"
                );
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
}

#[test]
fn unclean_transport_eof_is_not_a_clean_tls_close() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (server_config, client_config) = configs();
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let server = async {
                let (reader, writer) = listener.accept().await.unwrap().split();
                let session = RustlsServer::new(server_config)
                    .accept(reader, writer)
                    .await
                    .unwrap();
                drop(session);
            };
            let client = async {
                let (reader, writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                let mut session = RustlsClient::new(client_config, "localhost".try_into().unwrap())
                    .connect(reader, writer)
                    .await
                    .unwrap();
                let mut buffer = Vec::with_capacity(32);
                assert_eq!(
                    session.read_append(&mut buffer).await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
                assert!(buffer.is_empty());
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
}

#[test]
fn cancelled_read_invalidates_session() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (server_config, client_config) = configs();
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let (done, wait) = oneshot::channel();
            let server = async {
                let (reader, writer) = listener.accept().await.unwrap().split();
                let session = RustlsServer::new(server_config)
                    .accept(reader, writer)
                    .await
                    .unwrap();
                wait.await.unwrap();
                drop(session);
            };
            let client = async {
                let (reader, writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                let mut session = RustlsClient::new(client_config, "localhost".try_into().unwrap())
                    .connect(reader, writer)
                    .await
                    .unwrap();
                let mut buffer = Vec::with_capacity(32);
                assert!(matches!(
                    timeout_at(
                        &clock,
                        Instant::now() + Duration::from_millis(50),
                        session.read_append(&mut buffer),
                    )
                    .await,
                    Err(TimeoutError::Elapsed)
                ));
                assert!(buffer.is_empty());
                assert!(session.read_append(&mut buffer).await.is_err());
                done.send(()).unwrap();
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
}

#[test]
fn duplex_read_wait_does_not_block_writing() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (server_config, client_config) = configs();
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let server = async {
                let (reader, writer) = listener.accept().await.unwrap().split();
                let mut session = RustlsServer::new(server_config)
                    .accept(reader, writer)
                    .await
                    .unwrap();
                assert_eq!(read_bytes(&mut session, 3).await, b"abc".as_slice());
                write_all(&mut session, b"xyz").await.unwrap();
                session.close().await.unwrap();
            };
            let client = async {
                let (reader, writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                let session = RustlsClient::new(client_config, "localhost".try_into().unwrap())
                    .connect(reader, writer)
                    .await
                    .unwrap();
                let (mut reader, mut writer, driver) = session.into_duplex().unwrap();
                let application = async {
                    let (answer, ()) = async_lattice::join!(read_bytes(&mut reader, 3), async {
                        write_all(&mut writer, b"abc").await.unwrap();
                        writer.flush().await.unwrap();
                    });
                    assert_eq!(answer, b"xyz".as_slice());
                    let mut eof = Vec::with_capacity(8);
                    assert_eq!(reader.read_append(&mut eof).await.unwrap(), 0);
                };
                assert!(matches!(
                    race(driver, application).await,
                    Either::Second(())
                ));
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
}

#[test]
fn dropping_unpolled_driver_terminates_both_halves() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (server_config, client_config) = configs();
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let (done, wait) = oneshot::channel();
            let server = async {
                let (reader, writer) = listener.accept().await.unwrap().split();
                let session = RustlsServer::new(server_config)
                    .accept(reader, writer)
                    .await
                    .unwrap();
                wait.await.unwrap();
                drop(session);
            };
            let client = async {
                let (reader, writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                let session = RustlsClient::new(client_config, "localhost".try_into().unwrap())
                    .connect(reader, writer)
                    .await
                    .unwrap();
                let (mut reader, mut writer, driver) = session.into_duplex().unwrap();
                let mut bytes = Vec::with_capacity(8);
                let mut read = std::pin::pin!(reader.read_append(&mut bytes));
                let mut write = std::pin::pin!(writer.write(b"abc"));
                std::future::poll_fn(|cx| {
                    use std::future::Future;
                    assert!(read.as_mut().poll(cx).is_pending());
                    assert!(write.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                drop(driver);
                assert_eq!(read.await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
                assert_eq!(write.await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
                done.send(()).unwrap();
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
}

#[test]
fn authenticated_tls_roundtrip_between_native_workers() {
    use std::{num::NonZeroUsize, sync::mpsc, thread};

    use async_lattice::{executor::TaskSpawner, native::ThreadPool};

    let owner = ThreadPool::new(NonZeroUsize::new(2).unwrap()).unwrap();
    let pool = owner.handle();
    let server = pool.next_worker().unwrap();
    let client = pool.next_worker().unwrap();
    let (listen, address) = oneshot::channel();
    let (done, completed) = mpsc::channel();
    let server_done = done.clone();
    let (server_config, client_config) = configs();

    let provider = NativeProvider::new(server.reactor().clone());
    server.spawn_task(async move {
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        listen.send(listener.local_addr().unwrap()).unwrap();
        let (reader, writer) = listener.accept().await.unwrap().split();
        let mut session = RustlsServer::new(server_config)
            .accept(reader, writer)
            .await
            .unwrap();
        assert_eq!(session.alpn(), Some(&b"dot"[..]));
        assert_eq!(read_bytes(&mut session, 3).await, b"abc".as_slice());
        write_all(&mut session, b"xyz").await.unwrap();
        assert_eq!(
            session
                .read_append(&mut Vec::with_capacity(8))
                .await
                .unwrap(),
            0
        );
        server_done.send(thread::current().id()).unwrap();
    });

    let provider = NativeProvider::new(client.reactor().clone());
    client.spawn_task(async move {
        let (reader, writer) = TcpConnector::connect(&provider, address.await.unwrap())
            .await
            .unwrap()
            .split();
        let mut session = RustlsClient::new(client_config, "localhost".try_into().unwrap())
            .connect(reader, writer)
            .await
            .unwrap();
        assert_eq!(session.version(), TlsVersion::Tls13);
        assert_eq!(session.alpn(), Some(&b"dot"[..]));
        write_all(&mut session, b"abc").await.unwrap();
        assert_eq!(read_bytes(&mut session, 3).await, b"xyz".as_slice());
        session.close().await.unwrap();
        done.send(thread::current().id()).unwrap();
    });

    let limit = Duration::from_secs(5);
    assert_ne!(
        completed.recv_timeout(limit).unwrap(),
        completed.recv_timeout(limit).unwrap()
    );
    owner.shutdown().unwrap();
}

#[test]
fn transport_closure_before_authentication_keeps_io_origin() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (_, client_config) = configs();
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let server = async {
                let (mut reader, writer) = listener.accept().await.unwrap().split();
                let mut bytes = Vec::with_capacity(4096);
                assert_ne!(reader.read_append(&mut bytes).await.unwrap(), 0);
                drop((reader, writer));
            };
            let client = async {
                let (reader, writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                let result = RustlsClient::new(client_config, "localhost".try_into().unwrap())
                    .connect(reader, writer)
                    .await;
                let Err(error) = result else {
                    panic!("closed transport completed TLS");
                };
                assert!(matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ));
                assert!(!tls_lattice_platform::TlsProtocolError::is_io(&error));
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
}
