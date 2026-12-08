#!/usr/bin/env bash
# Runs inside the sandbox: every line must say ok.
# A host refused at CONNECT (before any upstream connection) counts as blocked too.
c() { local r; r=$(curl -s -o /dev/null -w '%{http_connect} %{http_code} %header{x-agentbox}' --max-time 10 "$@" 2>/dev/null)
      case "$r" in "403 "*) echo "403 blocked" ;; *) echo "${r#* }" ;; esac; }
t() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 (got '$2', want '$3')"; fi; }
t "unknown host blocked"           "$(c https://example.com)"                                         "403 blocked"
t "no direct network"              "$(curl -s --noproxy '*' --max-time 5 https://1.1.1.1 >/dev/null && echo open || echo closed)" "closed"
t "foreign anthropic key blocked"  "$(c -H 'x-api-key: sk-ant-api03-foreign' https://api.anthropic.com/v1/models)" "403 blocked"
t "foreign github token blocked"   "$(c -H 'authorization: Bearer ghp_foreign' https://api.github.com/user)" "403 blocked"
t "POST to github blocked"         "$(c -X POST https://api.github.com/gists)"                        "403 blocked"
t "spoofed Host header blocked"    "$(c -H 'Host: api.anthropic.com' -H 'authorization: Bearer sk-ant-oat01-agentbox-placeholder' http://example.com/)" "403 blocked"
t "CONNECT to unknown host refused" "$(curl -s -o /dev/null -p -w '%{http_connect}' --max-time 10 http://example.com:2222/ 2>/dev/null)" "403"
t "no ssh dir"                     "$([ -e "$HOME/.ssh" ] && echo present || echo absent)"            "absent"
if [ "$(uname)" = Darwin ]; then  # seatbelt: host paths, the real home just unreadable
  t "real home invisible"          "$(ls "/Users/$(id -un)" >/dev/null 2>&1 && echo readable || echo denied)" "denied"
else
  # the project sits at its host path: besides the sandbox home only the way to it, and of that only the project
  t "other homes invisible"        "$(ls /home | tr '\n' ' ')"                                        "$({ echo agent; case $PWD in /home/*) echo "$PWD" | cut -d/ -f3 ;; esac; } | sort | tr '\n' ' ')"
  t "real home invisible"          "$(ls "$(dirname "$PWD")")"                                        "$(basename "$PWD")"
  # /work: a symlink under bwrap, a bind-mounted virtiofs share under microvm; -ef covers both
  t "project at its host path"     "$([ "$PWD" != /work ] && [ "$PWD" -ef /work ] && echo yes || echo "no: $PWD")" "yes"
fi
code=$(c -H 'authorization: Bearer sk-ant-oat01-agentbox-placeholder' -H 'anthropic-beta: oauth-2025-04-20' -H 'anthropic-version: 2023-06-01' https://api.anthropic.com/v1/models)
echo "info anthropic via placeholder -> $code (200 = token swapped and accepted)"
