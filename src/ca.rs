//! The proxy's CA: generated once per host in the format mitmproxy used, so existing CAs keep working.
use anyhow::Result;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};

/// (key PEM, cert PEM) of a new CA.
pub fn generate() -> Result<(String, String)> {
    let mut p = CertificateParams::new(Vec::<String>::new())?;
    p.distinguished_name.push(DnType::CommonName, "mitmproxy");
    p.distinguished_name.push(DnType::OrganizationName, "mitmproxy");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::days(2);
    p.not_after = now + time::Duration::days(3650);
    let key = KeyPair::generate()?;
    let cert = p.self_signed(&key)?;
    Ok((key.serialize_pem(), cert.pem()))
}

/// Wrap a PKCS#1 RSA key (`BEGIN RSA PRIVATE KEY`, as mitmproxy writes it) into PKCS#8 DER.
pub fn pkcs1_to_pkcs8(pkcs1: &[u8]) -> Vec<u8> {
    fn der_len(n: usize) -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else {
            let b: Vec<u8> = n.to_be_bytes().iter().copied().skip_while(|x| *x == 0).collect();
            let mut v = vec![0x80 | b.len() as u8];
            v.extend(b);
            v
        }
    }
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        v.extend(der_len(body.len()));
        v.extend_from_slice(body);
        v
    }
    // AlgorithmIdentifier { rsaEncryption, NULL }
    let alg = tlv(0x30, &[&tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])[..], &[0x05, 0x00]].concat());
    tlv(0x30, &[&[0x02, 0x01, 0x00][..], &alg, &tlv(0x04, pkcs1)].concat())
}
