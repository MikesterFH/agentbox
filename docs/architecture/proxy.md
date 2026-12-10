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
| `AGENTBOX_UPSTREAM_CA` | CA bundle for upstream TLS |

The sandbox reaches it only through a unix socket (socat). Rules: `rules::decide` per request:
host allowed by mode/provider/integration/hosts, method read-only unless allowed, placeholder
swapped for the real credential only when it is the whole credential; github.com goes to
`gitrules` (push to origin only, PRs and comments on origin).
