//! LiteLLM (a company's model gateway): its model list, fetched with the real key on the host.
use anyhow::{Context, Result};
use serde_json::Value;

/// An HTTP agent trusting the public CAs plus `extra_ca` (a company CA, PEM).
/// shortcut: webpki checks are stricter than OpenSSL without VERIFY_X509_STRICT; a company CA lacking
/// key usage fails here; relax with a custom verifier if one shows up.
pub fn agent(extra_ca: Option<&str>, timeout: std::time::Duration) -> Result<ureq::Agent> {
    use ureq::tls::{PemItem, RootCerts, TlsConfig};
    let mut pem = crate::session::public_cas().unwrap_or_default().into_bytes();
    if let Some(f) = extra_ca {
        pem.extend(std::fs::read(f).with_context(|| f.to_string())?);
    }
    let certs: Vec<_> = ureq::tls::parse_pem(&pem)
        .filter_map(|i| match i {
            Ok(PemItem::Certificate(c)) => Some(c.to_owned()),
            _ => None,
        })
        .collect();
    let mut b = ureq::Agent::config_builder().timeout_global(Some(timeout)).http_status_as_error(true);
    if !certs.is_empty() {
        b = b.tls_config(TlsConfig::builder().root_certs(RootCerts::new_with_certs(&certs)).build());
    }
    Ok(b.build().new_agent())
}

/// Model ids from LiteLLM's /v1/models.
pub fn fetch_models(url: &str, key: &str, ca_file: Option<&str>) -> Result<Vec<String>> {
    let a = agent(ca_file, std::time::Duration::from_secs(5))?;
    let v: Value = a
        .get(&format!("{}/v1/models", url.trim_end_matches('/')))
        .header("Authorization", &format!("Bearer {key}"))
        .call()?
        .body_mut()
        .read_json()?;
    Ok(v["data"].as_array().cloned().unwrap_or_default().iter().filter_map(|m| m["id"].as_str().map(String::from)).collect())
}
