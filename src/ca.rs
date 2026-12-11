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

/// The CA (key and cert, PEM; the key PKCS#8 or mitmproxy's PKCS#1) as an rcgen issuer.
pub fn load(pem: &str) -> Result<rcgen::Issuer<'static, KeyPair>> {
    let block = |tag: &str| -> Option<Vec<u8>> {
        let begin = format!("-----BEGIN {tag}-----");
        let i = pem.find(&begin)? + begin.len();
        let j = pem[i..].find(&format!("-----END {tag}-----"))? + i;
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.decode(pem[i..j].split_whitespace().collect::<String>()).ok()
    };
    let key = if let Some(der) = block("PRIVATE KEY") {
        KeyPair::try_from(der.as_slice())?
    } else if let Some(der) = block("RSA PRIVATE KEY") {
        KeyPair::try_from(pkcs1_to_pkcs8(&der).as_slice())?
    } else if pem.contains("-----BEGIN EC PRIVATE KEY-----") {
        anyhow::bail!("the CA key is SEC1 (EC PRIVATE KEY); convert it to PKCS#8 with openssl pkcs8 -topk8 -nocrypt")
    } else {
        anyhow::bail!("no private key in the CA file")
    };
    let c = pem.find("-----BEGIN CERTIFICATE-----").ok_or_else(|| anyhow::anyhow!("no certificate in the CA file"))?;
    Ok(rcgen::Issuer::from_ca_cert_pem(&pem[c..], key)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ca_loads() {
        let (k, c) = generate().unwrap();
        load(&format!("{k}{c}")).unwrap();
        assert!(load(&c).is_err());
    }
}
