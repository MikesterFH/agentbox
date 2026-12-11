# Boots a host with a stub upstream and proves the isolation through the real CLI.
{ pkgs, nixpkgs, agentbox, hostConfig }:
let
  hosts = [ "api.anthropic.com" "api.github.com" "api.individual.githubcopilot.com" "example.com" "registry.npmjs.org" "litellm.corp.example" "mcp.corp.example" ];
  pki = pkgs.runCommand "stub-pki" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out && cd $out
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=stub-ca -keyout ca.key -out ca.pem
    openssl req -newkey rsa:2048 -nodes -subj /CN=stub -keyout key.pem -out req.csr
    printf 'subjectAltName=${pkgs.lib.concatMapStringsSep "," (h: "DNS:" + h) hosts}\n' > ext
    openssl x509 -req -in req.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 -extfile ext -out cert.pem
  '';
  litellmConfig = pkgs.writeText "litellm.json" (builtins.toJSON {
    harnesses = [ "pi" ]; defaultHarness = "pi"; defaultBackend = "bwrap";
    litellm = { url = "https://litellm.corp.example"; caFile = "${pki}/ca.pem"; };
  });
  # The VM has no nix daemon to build with: each project config gets its session built here
  # and handed to the CLI through AGENTBOX_SESSION_BUILD (agentbox.nix is still evaluated for real).
  session = project: (import ../session.nix {
    nixpkgs = nixpkgs.outPath;
    system = pkgs.stdenv.hostPlatform.system;
    projectJson = builtins.toJSON project;
  }).env;
  strict = { network.mode = "strict"; };
  corp = { integrations.corp = { hosts = [ { host = "mcp.corp.example"; methods = "any"; } ]; credential.type = "token"; }; };
  asNix = cfg: pkgs.writeText "agentbox.nix" "{ ... }: builtins.fromJSON ${builtins.toJSON (builtins.toJSON cfg)}";
  sessions = { base = session null; customer = session strict; corp = session corp; };
in
pkgs.testers.nixosTest {
  name = "agentbox-bwrap";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 2048;
    networking.hosts."127.0.0.1" = hosts;
    users.users.alice = { isNormalUser = true; };
    environment.systemPackages = [ agentbox pkgs.git ];
    systemd.services.stub = {
      wantedBy = [ "multi-user.target" ];
      script = "${pkgs.python3}/bin/python3 ${./stub-upstream.py} ${pki}/cert.pem ${pki}/key.pem /tmp/stub.log";
    };
  };
  testScript = ''
    machine.wait_for_unit("stub.service")
    machine.wait_for_open_port(443)

    def alice(cmd):
        return machine.succeed(f"su - alice -c '{cmd}'")

    S = {"base": "${sessions.base}", "customer": "${sessions.customer}", "corp": "${sessions.corp}"}

    def ab(name):  # the prebuilt session for a project config, plus the stub upstream's CA
        return f"AGENTBOX_SESSION_BUILD={S[name]} AGENTBOX_UPSTREAM_CA=${pki}/ca.pem agentbox"

    alice("mkdir -p proj && echo sk-ant-oat01-DUMMYREAL | agentbox login anthropic")
    machine.succeed("cp ${./isolation-checks.sh} /home/alice/proj/checks.sh && chown alice /home/alice/proj/checks.sh")
    out = alice(f"{ab('base')} shell --backend bwrap proj -- bash checks.sh")
    print(out)
    assert "FAIL" not in out, out
    assert out.count("ok ") >= 9, out
    assert "-> 200" in out, "placeholder request did not reach the upstream"

    # #6: a host orchestrator's launch wrap: host path, harness on PATH, stdio passed through unchanged
    assert alice(f"{ab('base')} shell --backend bwrap proj -- pwd").strip() == "/home/alice/proj"
    alice(f"{ab('base')} shell --backend bwrap proj -- claude --version")
    alice("head -c 262144 /dev/urandom > rt.in")  # binary, newlines included
    alice(f"{ab('base')} shell --backend bwrap proj -- cat < rt.in > rt.out 2> rt.err && cmp rt.in rt.out")

    # #27: the daemon answers its user only; root can open alice's socket but gets dropped unanswered
    sock = machine.succeed("find /run/user /tmp -name agentboxd.sock 2>/dev/null | head -1").strip()
    assert sock, "no daemon socket"
    machine.succeed("echo '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"hello\",\"params\":{}}' > /tmp/hello.json && chmod 644 /tmp/hello.json")
    hello = f"timeout 5 ${pkgs.socat}/bin/socat - UNIX-CONNECT:{sock} < /tmp/hello.json; true"
    assert '"result"' in alice(hello), "alice gets no answer from her daemon"
    assert machine.succeed(hello).strip() == "", "a foreign UID got an answer"

    seen = machine.succeed("cat /tmp/stub.log")
    print(seen)
    assert "auth=Bearer sk-ant-oat01-DUMMYREAL" in seen, "real secret was not swapped in"
    assert "placeholder" not in seen, "a placeholder reached the upstream"
    assert "example.com" not in seen and "/gists" not in seen and "/user" not in seen, "a blocked request reached the upstream"

    # registries mode: GET to a registry passes; strict: blocked, and the cache is an offline overlay
    # prints <CONNECT code>:<response code>; a refused CONNECT makes curl fail, hence "; true"
    reg = "curl -s -o /dev/null -w %{http_connect}:%{http_code} https://registry.npmjs.org/left-pad; true"
    assert alice(f"{ab('base')} shell --backend bwrap proj -- {reg}").strip().endswith(":200")
    assert alice(f"{ab('base')} shell --backend bwrap --mode strict proj -- {reg}").strip().endswith("403:000")
    out = alice(f"{ab('base')} shell --backend bwrap --mode strict proj -- bash -c \"echo \$npm_config_offline \$UV_OFFLINE; touch /cache/x && echo writable\"")
    assert "true 1" in out and "writable" in out, out
    # overlay writes are thrown away (and the cache dir really exists, so this is not vacuous)
    alice("for d in .local/state/agentbox/*/cache; do test -d $d && test ! -e $d/x || exit 1; done")
    machine.fail("su - alice -c 'agentbox prefetch proj'")  # no lockfile: refuses

    # host config from the home-manager module: default backend bwrap; the project's own agentbox.nix sets strict
    alice("mkdir -p .config/agentbox customer/frontend corp fresh && cp ${hostConfig} .config/agentbox/config.json")
    alice("install -m 644 ${asNix strict} customer/agentbox.nix && install -m 644 ${asNix corp} corp/agentbox.nix")
    # a project's agentbox.nix starts nothing until the user approved it
    machine.fail("su - alice -c '" + ab("customer") + " shell customer -- true'")
    def allow(d):  # asks on a terminal only: an agent cannot approve
        alice(f"echo y | script -qec \"agentbox allow {d}\" /dev/null")
    allow("customer"); allow("corp")
    doc = alice("agentbox doctor")
    assert "backend bwrap: available" in doc, doc
    assert alice(f"{ab('customer')} shell customer -- {reg}").strip().endswith("403:000")
    assert alice(f"{ab('customer')} shell customer/frontend -- {reg}").strip().endswith("403:000")  # subdir of a project: strict through the ancestor's agentbox.nix
    # The session build is the seam's (no nix daemon here), so also check the CLI loaded the ancestor's file for real.
    out = alice(f"{ab('customer')} shell customer/frontend -- true 2>&1")
    assert "loaded /home/alice/customer/agentbox.nix: integrations none; hosts none; mode strict" in out, out
    assert alice(f"{ab('base')} shell proj -- {reg}").strip().endswith(":200")
    machine.fail("su - alice -c 'agentbox shell --harness pi proj -- true'")  # pi not enabled

    # the file really feeds the project: what agentbox.nix evaluates to (the start line) must match
    # the policy of the prebuilt session, so a file and a session that diverge fail here
    import json
    def policy(name):
        return json.loads(machine.succeed(f"cat {S[name]}/policy.json"))
    out = alice(f"{ab('customer')} shell customer -- true 2>&1")
    assert "integrations none; hosts none; mode strict" in out and policy("customer")["mode"] == "strict", out
    out = alice(f"{ab('corp')} shell corp -- true 2>&1")
    assert "integrations corp; hosts none" in out and "mode" not in out.split("hosts none")[1].split("\n")[0], out
    assert [i["name"] for i in policy("corp")["integrations"]] == ["corp"] and policy("corp")["mode"] == "registries"
    assert policy("base")["integrations"] == [] and policy("base")["mode"] == "registries"

    # integration "corp": login shows the binding, placeholder swapped on its host only
    out = machine.succeed("su - alice -c 'echo REALCORP | " + ab("corp") + " login corp corp 2>&1'")
    assert "mcp.corp.example" in out, out
    curl = "curl -s -o /dev/null -w %{http_code} -X POST -H \"Authorization: Bearer TOK\" https://mcp.corp.example/x"
    assert alice(f"{ab('corp')} shell corp -- " + curl.replace("TOK", "agentbox-corp-placeholder")).strip() == "200"
    assert alice(f"{ab('corp')} shell corp -- " + curl.replace("TOK", "stolen")).strip() == "403"
    seen = machine.succeed("cat /tmp/stub.log")
    assert "POST mcp.corp.example/x auth=Bearer REALCORP" in seen, seen
    assert "stolen" not in seen and "corp-placeholder" not in seen, seen

    # agentbox.nix cannot be changed from inside; project config files are guarded the same way
    machine.succeed("cp ${./guard-write.sh} /home/alice/customer/guard-write.sh && cp ${./guard-write.sh} /home/alice/fresh/guard-write.sh && chown alice /home/alice/customer/guard-write.sh /home/alice/fresh/guard-write.sh")
    before = alice("sha256sum customer/agentbox.nix")
    st, out = machine.execute("su - alice -c '" + ab("customer") + " shell customer -- sh guard-write.sh 2>&1'")  # existing file: read-only bind
    assert st != 0 and "Read-only file system" in out, (st, out)
    assert alice("sha256sum customer/agentbox.nix") == before, "agentbox.nix was changed from inside"
    alice("test ! -e customer/agentbox.nix.rejected")
    alice(f"{ab('base')} shell fresh -- sh guard-write.sh")  # absent file: the write succeeds in the sandbox ...
    alice("test ! -e fresh/agentbox.nix && test -e fresh/agentbox.nix.rejected")  # ... and is removed afterwards, kept aside
    # an edit on the host shows up as a diff on the next run, which still starts
    alice('echo >> customer/agentbox.nix; echo "# host edit" >> customer/agentbox.nix')
    st, out = machine.execute("su - alice -c '" + ab("customer") + " shell customer -- true 2>&1'")  # changed: asks again
    assert st != 0 and "agentbox allow" in out, (st, out)
    allow("customer")
    out = alice(f"{ab('customer')} shell customer -- true 2>&1")
    assert "agentbox.nix changed since the last run" in out and "+# host edit" in out, out

    # #8: a linked worktree; git works inside, the shared hooks/ and config stay as they were
    g = "git -c user.name=t -c user.email=t@t"
    alice(f"git init -q -b main main && cd main && {g} commit -q --allow-empty -m init && git worktree add -q ../wt -b feat")
    out = alice(f"{ab('base')} shell wt -- sh -c \"git status --short && {g} commit -q --allow-empty -m from-sandbox && git log --oneline\"")
    assert "from-sandbox" in out, out
    assert "from-sandbox" in alice("git -C main log --oneline feat")
    st, out = machine.execute("su - alice -c '" + ab("base") + " shell wt -- sh -c \"echo evil > \\$(git rev-parse --git-common-dir)/hooks/post-commit\" 2>&1'")
    assert st != 0 and "Read-only file system" in out, (st, out)
    st, out = machine.execute("su - alice -c '" + ab("base") + " shell wt -- git config core.hooksPath /tmp 2>&1'")
    assert st != 0, out
    st, out = machine.execute("su - alice -c '" + ab("base") + " shell wt -- sh -c \"echo gitdir: /tmp > .git\" 2>&1'")
    assert st != 0 and "Read-only file system" in out, (st, out)  # the worktree's .git file cannot be repointed
    alice("test ! -e main/.git/hooks/post-commit && ! git -C main config core.hooksPath")
    assert alice(f"{ab('base')} shell main -- git log --oneline").count("init") == 1  # a normal checkout as before

    # LiteLLM for pi: company CA from caFile (no AGENTBOX_UPSTREAM_CA), models from /v1/models
    alice("install -m 600 ${litellmConfig} .config/agentbox/config.json")
    alice("echo sk-litellm-DUMMYREAL | agentbox login litellm")
    models = alice(ab("base") + " shell proj -- cat /home/agent/.pi/agent/models.json")
    assert "stub-model" in models and "sk-agentbox-litellm-placeholder" in models and "DUMMYREAL" not in models, models
    post = "curl -s -o /dev/null -w %{http_code} -X POST -H \"Authorization: Bearer KEY\" https://litellm.corp.example/v1/chat/completions"
    assert alice(ab("base") + " shell proj -- " + post.replace("KEY", "sk-agentbox-litellm-placeholder")).strip() == "200"
    assert alice(ab("base") + " shell proj -- " + post.replace("KEY", "sk-stolen")).strip() == "403"
    seen = machine.succeed("cat /tmp/stub.log")
    assert "POST litellm.corp.example/v1/chat/completions auth=Bearer sk-litellm-DUMMYREAL" in seen, seen
    assert "sk-stolen" not in seen and "litellm-placeholder" not in seen, seen
  '';
}
