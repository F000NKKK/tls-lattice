use rustls::{CipherSuite, SupportedCipherSuite, crypto::CryptoProvider, quic::Version};

pub use rustls::quic::{Connection, DirectionalKeys, KeyChange, Keys, Space};
pub use rustls::{Error, Side};

/// Derives local and remote QUIC v1 Initial keys with the chosen provider.
///
/// The DCID comes from the applicable Client Initial, not the incoming
/// Server Initial. Following a Retry the caller must select the new DCID.
/// This implements provider selection for RFC 9001 §5.2; the provider
/// performs the derivation. Initial keys are public derivations and do not
/// authenticate peer identity. Handshake and application keys come from TLS.
pub fn v1_initial_keys(
    provider: &CryptoProvider,
    client_dcid: &[u8],
    local_side: Side,
) -> Result<Keys, Error> {
    if client_dcid.len() > 20 {
        return Err(Error::General(
            "QUIC v1 connection ID exceeds 20 bytes".into(),
        ));
    }
    let suite = provider
        .cipher_suites
        .iter()
        .find_map(|candidate| match candidate {
            SupportedCipherSuite::Tls13(suite)
                if suite.common.suite == CipherSuite::TLS13_AES_128_GCM_SHA256 =>
            {
                suite.quic_suite()
            }
            _ => None,
        })
        .ok_or_else(|| {
            Error::General("initial keys require QUIC TLS13_AES_128_GCM_SHA256".into())
        })?;
    Ok(suite.keys(client_dcid, local_side, Version::V1))
}
