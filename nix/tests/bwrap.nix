# Boots a host with a stub upstream and proves the isolation through the real CLI.
{ pkgs, agentbox, hostConfig }:
let
  hosts = [ "api.anthropic.com" "api.github.com" "api.individual.githubcopilot.com" "example.com" "registry.npmjs.org" "litellm.corp.example" ];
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
in
pkgs.testers.nixosTest {
  name = "agentbox-bwrap";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 2048;
    networking.hosts."127.0.0.1" = hosts;
    users.users.alice = { isNormalUser = true; };
    environment.systemPackages = [ agentbox ];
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

    alice("mkdir -p proj && echo sk-ant-oat01-DUMMYREAL | agentbox login anthropic")
    machine.succeed("cp ${../../docs/specs/spike-checks.sh} /home/alice/proj/checks.sh && chown alice /home/alice/proj/checks.sh")
    out = alice("AGENTBOX_UPSTREAM_CA=${pki}/ca.pem agentbox shell --backend bwrap proj -- bash checks.sh")
    print(out)
    assert "FAIL" not in out, out
    assert out.count("ok ") >= 9, out
    assert "-> 200" in out, "placeholder request did not reach the upstream"

    seen = machine.succeed("cat /tmp/stub.log")
    print(seen)
    assert "auth=Bearer sk-ant-oat01-DUMMYREAL" in seen, "real secret was not swapped in"
    assert "placeholder" not in seen, "a placeholder reached the upstream"
    assert "example.com" not in seen and "/gists" not in seen and "/user" not in seen, "a blocked request reached the upstream"

    # registries mode: GET to a registry passes; strict: blocked, and the cache is an offline overlay
    # prints <CONNECT code>:<response code>; a refused CONNECT makes curl fail, hence "; true"
    reg = "curl -s -o /dev/null -w %{http_connect}:%{http_code} https://registry.npmjs.org/left-pad; true"
    ca = "AGENTBOX_UPSTREAM_CA=${pki}/ca.pem"
    assert alice(f"{ca} agentbox shell --backend bwrap proj -- {reg}").strip().endswith(":200")
    assert alice(f"{ca} agentbox shell --backend bwrap --mode strict proj -- {reg}").strip().endswith("403:000")
    out = alice(f"{ca} agentbox shell --backend bwrap --mode strict proj -- bash -c \"echo \$npm_config_offline \$UV_OFFLINE; touch /cache/x && echo writable\"")
    assert "true 1" in out and "writable" in out, out
    # overlay writes are thrown away (and the cache dir really exists, so this is not vacuous)
    alice("for d in .local/state/agentbox/*/cache; do test -d $d && test ! -e $d/x || exit 1; done")
    machine.fail("su - alice -c 'agentbox prefetch proj'")  # no lockfile: refuses

    # host config from the home-manager module: default backend bwrap, a strict project
    alice("mkdir -p .config/agentbox customer && cp ${hostConfig} .config/agentbox/config.json")
    doc = alice("agentbox doctor")
    assert "project /home/alice/customer: mode=strict" in doc, doc
    assert alice(f"{ca} agentbox shell customer -- {reg}").strip().endswith("403:000")
    alice("mkdir -p customer/frontend")
    assert alice(f"{ca} agentbox shell customer/frontend -- {reg}").strip().endswith("403:000")  # subdir stays strict
    assert alice(f"{ca} agentbox shell proj -- {reg}").strip().endswith(":200")
    machine.fail("su - alice -c 'agentbox shell --harness pi proj -- true'")  # pi not enabled

    # LiteLLM for pi: company CA from caFile (no AGENTBOX_UPSTREAM_CA), models from /v1/models
    alice("install -m 600 ${litellmConfig} .config/agentbox/config.json")
    alice("echo sk-litellm-DUMMYREAL | agentbox login litellm")
    models = alice("agentbox shell proj -- cat /home/agent/.pi/agent/models.json")
    assert "stub-model" in models and "sk-agentbox-litellm-placeholder" in models and "DUMMYREAL" not in models, models
    post = "curl -s -o /dev/null -w %{http_code} -X POST -H \"Authorization: Bearer KEY\" https://litellm.corp.example/v1/chat/completions"
    assert alice("agentbox shell proj -- " + post.replace("KEY", "sk-agentbox-litellm-placeholder")).strip() == "200"
    assert alice("agentbox shell proj -- " + post.replace("KEY", "sk-stolen")).strip() == "403"
    seen = machine.succeed("cat /tmp/stub.log")
    assert "POST litellm.corp.example/v1/chat/completions auth=Bearer sk-litellm-DUMMYREAL" in seen, seen
    assert "sk-stolen" not in seen and "litellm-placeholder" not in seen, seen
  '';
}
