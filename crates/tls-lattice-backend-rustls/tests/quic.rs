#![cfg(any(feature = "ring", feature = "aws-lc"))]

use std::sync::Arc;

use rcgen::{CertifiedKey, generate_simple_self_signed};
use tls_lattice_backend_rustls::{
    ClientConfig, RootCertStore, RustlsClient, RustlsServer, ServerConfig, crypto, pki_types,
    quic::{Connection, KeyChange, Space},
};

const CLIENT_PARAMETERS: &[u8] = &[0x21, 1, 0x11];
const SERVER_PARAMETERS: &[u8] = &[0x21, 1, 0x22];

fn provider() -> crypto::CryptoProvider {
    #[cfg(feature = "ring")]
    #[allow(deprecated)]
    {
        crypto::ring::default_provider()
    }
    #[cfg(all(not(feature = "ring"), feature = "aws-lc"))]
    {
        crypto::aws_lc_rs::default_provider()
    }
}

fn peers(name: &'static str) -> (Connection, Connection) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = cert.der().clone();
    let key = pki_types::PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();

    let crypto = Arc::new(provider());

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

fn hex(bytes: &str) -> Vec<u8> {
    let digits: Vec<_> = bytes.bytes().filter(u8::is_ascii_hexdigit).collect();
    let (pairs, rest) = digits.as_chunks::<2>();
    assert!(rest.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn initial_keys_match_the_rfc9001_server_packet() {
    use tls_lattice_backend_rustls::quic::{Side, v1_initial_keys};
    // RFC 9001 Appendix A.3 uses this DCID from the preceding Client Initial.
    let dcid = hex("8394c8f03e515708");
    let provider = provider();
    let client = v1_initial_keys(&provider, &dcid, Side::Client).unwrap();
    let server = v1_initial_keys(&provider, &dcid, Side::Server).unwrap();
    let expected = hex(
        "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a
        5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3
        dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84
        022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4
        2158407dd074ee",
    );
    let header = hex("c1000000010008f067a5502a4262b50040750001");
    let plain = hex("02000000000600405a020000560303ee
        fce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200
        130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d10
        81287c834d5311bcf32bb9da1a002b00020304");
    let mut sealed = plain.clone();
    let tag = server
        .local
        .packet
        .encrypt_in_place(1, &header, &mut sealed)
        .unwrap();
    sealed.extend(tag.as_ref());
    let mut protected_header = header.clone();
    let (first, rest) = protected_header.split_first_mut().unwrap();
    let sample = &sealed[2..2 + server.local.header.sample_len()];
    server
        .local
        .header
        .encrypt_in_place(sample, first, &mut rest[17..])
        .unwrap();
    assert_eq!([&protected_header[..], &sealed].concat(), expected);

    let (protected_header, sealed) = expected.split_at(header.len());
    let mut recovered_header = protected_header.to_vec();
    let (first, rest) = recovered_header.split_first_mut().unwrap();
    let sample = &sealed[2..2 + client.remote.header.sample_len()];
    client
        .remote
        .header
        .decrypt_in_place(sample, first, &mut rest[17..])
        .unwrap();
    assert_eq!(recovered_header, header);
    let mut recovered_data = sealed.to_vec();
    let recovered = client
        .remote
        .packet
        .decrypt_in_place(1, &recovered_header, &mut recovered_data)
        .unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn initial_keys_refuse_an_unsupported_suite_or_connection_id_length() {
    use tls_lattice_backend_rustls::quic::{Side, v1_initial_keys};
    let mut provider = provider();
    assert!(v1_initial_keys(&provider, &[1; 20], Side::Client).is_ok());
    assert!(v1_initial_keys(&provider, &[1; 21], Side::Client).is_err());
    provider.cipher_suites.clear();
    assert!(v1_initial_keys(&provider, &[1; 8], Side::Server).is_err());
}
