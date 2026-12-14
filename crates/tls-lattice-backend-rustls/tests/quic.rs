#![cfg(any(feature = "ring", feature = "aws-lc"))]

use std::sync::Arc;

use rcgen::{CertifiedKey, generate_simple_self_signed};
use tls_lattice_backend_rustls::{
    ClientConfig, RootCertStore, RustlsClient, RustlsServer, ServerConfig, crypto, pki_types,
    quic::{Connection, KeyChange, Space},
};

const CLIENT_PARAMETERS: &[u8] = &[0x21, 1, 0x11];
const SERVER_PARAMETERS: &[u8] = &[0x21, 1, 0x22];

fn peers(name: &'static str) -> (Connection, Connection) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = cert.der().clone();
    let key = pki_types::PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();

    #[cfg(feature = "ring")]
    #[allow(deprecated)]
    let crypto = Arc::new(crypto::ring::default_provider());
    #[cfg(all(not(feature = "ring"), feature = "aws-lc"))]
    let crypto = Arc::new(crypto::aws_lc_rs::default_provider());

    let mut server = ServerConfig::builder_with_provider(Arc::clone(&crypto))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    server.alpn_protocols = vec![b"h3".to_vec()];
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut client = ClientConfig::builder_with_provider(crypto)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h3".to_vec()];
    (
        RustlsClient::new(Arc::new(client), name.try_into().unwrap())
            .start_quic_v1(CLIENT_PARAMETERS.to_vec())
            .unwrap(),
        RustlsServer::new(Arc::new(server))
            .start_quic_v1(SERVER_PARAMETERS.to_vec())
            .unwrap(),
    )
}

fn pass(
    sender: &mut Connection,
    receiver: &mut Connection,
    space: &mut Space,
    key_changes: &mut Vec<Space>,
) -> Result<(), tls_lattice_backend_rustls::quic::Error> {
    let mut bytes = Vec::new();
    let keys = sender.write_hs(&mut bytes);
    for fragment in bytes.chunks(7) {
        receiver.read_hs_in_space(fragment, *space)?;
    }
    if let Some(keys) = keys {
        *space = match keys {
            KeyChange::Handshake { .. } => Space::Handshake,
            KeyChange::OneRtt { .. } => Space::ApplicationData,
        };
        key_changes.push(*space);
    }
    Ok(())
}

#[test]
fn authenticates_and_negotiates_h3_with_both_key_transitions() {
    let (mut client, mut server) = peers("localhost");
    let (mut cs, mut ss) = (Space::Initial, Space::Initial);
    let mut client_keys = Vec::new();
    let mut server_keys = Vec::new();
    for _ in 0..12 {
        pass(&mut client, &mut server, &mut cs, &mut client_keys).unwrap();
        pass(&mut server, &mut client, &mut ss, &mut server_keys).unwrap();
        if !client.is_handshaking()
            && !server.is_handshaking()
            && cs == Space::ApplicationData
            && ss == Space::ApplicationData
        {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(client.alpn_protocol(), Some(&b"h3"[..]));
    assert_eq!(server.alpn_protocol(), Some(&b"h3"[..]));
    assert_eq!(client.quic_transport_parameters(), Some(SERVER_PARAMETERS));
    assert_eq!(server.quic_transport_parameters(), Some(CLIENT_PARAMETERS));
    assert_eq!(client_keys, [Space::Handshake, Space::ApplicationData]);
    assert_eq!(server_keys, [Space::Handshake, Space::ApplicationData]);
}

#[test]
fn rejects_a_name_not_covered_by_the_trusted_certificate() {
    let (mut client, mut server) = peers("not-localhost.example");
    let (mut cs, mut ss) = (Space::Initial, Space::Initial);
    let mut client_keys = Vec::new();
    let mut server_keys = Vec::new();
    let result = (0..12).try_for_each(|_| {
        pass(&mut client, &mut server, &mut cs, &mut client_keys)?;
        pass(&mut server, &mut client, &mut ss, &mut server_keys)
    });
    assert!(matches!(
        result,
        Err(tls_lattice_backend_rustls::quic::Error::InvalidCertificate(
            _
        ))
    ));
    assert!(!client_keys.contains(&Space::ApplicationData));
}

#[test]
fn rejects_switching_spaces_mid_message() {
    let (mut client, mut server) = peers("localhost");
    let mut hello = Vec::new();
    assert!(client.write_hs(&mut hello).is_none());
    assert!(hello.len() > 5);
    server
        .read_hs_in_space(&hello[..5], Space::Initial)
        .unwrap();
    assert!(
        server
            .read_hs_in_space(&hello[5..], Space::Handshake)
            .is_err()
    );
    assert!(server.is_handshaking());
}
