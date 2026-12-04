#!/usr/bin/env bash
# Runs a real microvm session on a KVM host (CI) against a local stub upstream.
# Needs sudo for /etc/hosts and port 443. Usage: microvm-smoke.sh AGENTBOX_BIN
set -euo pipefail
agentbox=$1
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
hosts="api.anthropic.com api.github.com example.com registry.npmjs.org"

cd "$t"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=stub-ca -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=stub -keyout key.pem -out req.csr 2>/dev/null
printf 'subjectAltName=%s\n' "$(for h in $hosts; do printf 'DNS:%s,' "$h"; done | sed 's/,$//')" > ext
openssl x509 -req -in req.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile ext -out cert.pem 2>/dev/null
echo "127.0.0.1 $hosts" | sudo tee -a /etc/hosts >/dev/null
sudo python3 "$here/stub-upstream.py" cert.pem key.pem "$t/stub.log" &
trap 'sudo kill %1 2>/dev/null || true' EXIT
for _ in $(seq 50); do curl -sk https://127.0.0.1 >/dev/null && break; sleep 0.1; done

export AGENTBOX_VIRTIOFSD_LOG=debug XDG_RUNTIME_DIR=$t/run
mkdir -p "$XDG_RUNTIME_DIR"
export HOME=$t/home AGENTBOX_CONFIG_DIR=$t/home/.config/agentbox AGENTBOX_UPSTREAM_CA=$t/ca.pem
mkdir -p "$HOME/proj" && cp "$here/isolation-checks.sh" "$HOME/proj/checks.sh"
echo sk-ant-oat01-DUMMYREAL | "$agentbox" login anthropic
# Build the guest image outside the timed run (NixOS eval + erofs build), nix errors visible.
"$agentbox" shell --backend microvm "$HOME/proj" -- true </dev/null || { echo "FAIL: image build or first boot"; exit 1; }
# script(1) gives the VM's serial console a terminal; the whole console lands in console.log.
cmd="$(printf '%q ' "$agentbox" shell --backend microvm "$HOME/proj" -- bash checks.sh)"
timeout --kill-after=30 600 script -qefc "$cmd" "$t/console.log" </dev/null >/dev/null 2>&1 || echo "agentbox exited with $?"
out=$(tr -d '\r' < "$t/console.log")

fail=0
grep -q FAIL <<<"$out" && { echo "FAIL: a check failed"; fail=1; }
[ "$(grep -c '^ok ' <<<"$out")" -ge 6 ] || { echo "FAIL: checks did not run"; fail=1; }
grep -q -- '-> 200' <<<"$out" || { echo "FAIL: placeholder request did not reach the upstream"; fail=1; }
grep -q 'auth=Bearer sk-ant-oat01-DUMMYREAL' stub.log || { echo "FAIL: real secret not swapped in"; fail=1; }
grep -qE 'placeholder|example.com|/gists' stub.log && { echo "FAIL: blocked or placeholder request reached upstream"; fail=1; }
if [ $fail != 0 ]; then
  echo "---- VM console (last 150 lines) ----"; tail -150 <<<"$out"
  echo "---- stub log ----"; cat stub.log 2>/dev/null || true
  for f in "$t"/run/agentbox/*-vm/*-virtiofsd.log; do echo "---- $f (last 40) ----"; tail -40 "$f"; done
  echo "---- runtime dir ----"; ls -la "$t"/run/agentbox/*-vm/
fi
exit $fail
