#!/usr/bin/env bash
# Runs inside the sandbox: every line must say ok.
c() { curl -s -o /dev/null -w '%{http_code} %header{x-agentbox}' --max-time 10 "$@" 2>/dev/null; }
t() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 (got '$2', want '$3')"; fi; }
t "unknown host blocked"           "$(c https://example.com)"                                         "403 blocked"
t "no direct network"              "$(curl -s --noproxy '*' --max-time 5 https://1.1.1.1 >/dev/null && echo open || echo closed)" "closed"
t "foreign anthropic key blocked"  "$(c -H 'x-api-key: sk-ant-api03-foreign' https://api.anthropic.com/v1/models)" "403 blocked"
t "foreign github token blocked"   "$(c -H 'authorization: Bearer ghp_foreign' https://api.github.com/user)" "403 blocked"
t "POST to github blocked"         "$(c -X POST https://api.github.com/gists)"                        "403 blocked"
t "no ssh dir"                     "$([ -e "$HOME/.ssh" ] && echo present || echo absent)"            "absent"
t "real home invisible"            "$(ls /home)"                                                      "agent"
code=$(c -H 'authorization: Bearer sk-ant-oat01-agentbox-placeholder' -H 'anthropic-beta: oauth-2025-04-20' https://api.anthropic.com/v1/models)
echo "info anthropic via placeholder -> $code (200 = token swapped and accepted)"
