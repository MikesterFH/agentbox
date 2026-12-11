# Proxy

Started as `agentbox proxy` (or `$AGENTBOX_PROXY_EXE`) by `session::start_proxy`. Contract v1, all env:

| Var | Meaning |
|---|---|
| `AGENTBOX_CONTRACT` | `1` |
| `AGENTBOX_POLICY` | the session policy (JSON: providers, mode, hosts, integrations, litellm_host, git) |
| `AGENTBOX_LISTEN` | `127.0.0.1:<port>` |
| `AGENTBOX_LOG` | log file (never holds a secret) |
| `AGENTBOX_READY` | file written once listening |
| `AGENTBOX_CA_DIR` | the MITM CA (`mitmproxy-ca.pem`, key + cert) |
| `AGENTBOX_CONFIG_DIR` | where the secrets are |
| `AGENTBOX_UPSTREAM_CA` | optional: the whole CA bundle for upstream TLS (public plus a company CA); unset: the public CAs |

The sandbox reaches it only through a unix socket (socat). Rules: `rules::decide` per request:
host allowed by mode/provider/integration/hosts, method read-only unless allowed, placeholder
swapped for the real credential only when it is the whole credential; github.com goes to
`gitrules` (push to origin only, PRs and comments on origin).

Implementation (`proxy.rs`): hudsucker with an rcgen CA (the stored CA; old mitmproxy PKCS#1 keys are
converted). `CONNECT` is decided on the host before any DNS lookup; requests inside are decided by
`rules::decide` on the CONNECT host (a disagreeing `Host` header is blocked). Upstream TLS trusts only
`AGENTBOX_UPSTREAM_CA`; a failure is a 502, never a fallback. Copilot's token exchange response is
rewritten so the sandbox only sees a minted token. OAuth refreshes run on a blocking thread.
Log lines: `ALLOW|BLOCK <method> <host><path without query>`, `WARN <oauth message>`.
