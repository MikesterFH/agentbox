# The guest: no network interface; the proxy is reached over vsock, the
# project/home/session files over virtiofs. Sources and sockets are relative
# paths, resolved in the runtime dir agentbox starts the runner in.
# `tools` is what the session sees on PATH (a list of packages).
{ tools }:
{ pkgs, lib, ... }:
let
  serial = if pkgs.stdenv.hostPlatform.isAarch64 then "ttyAMA0" else "ttyS0";
  share = tag: mountPoint: extra: { inherit tag mountPoint; source = tag; socket = "${tag}.sock"; proto = "virtiofs"; } // extra;
in
{
  networking.hostName = "agentbox";
  system.stateVersion = "26.05";
  nixpkgs.config.allowUnfree = true;

  microvm = {
    hypervisor = "cloud-hypervisor";
    vcpu = 4;
    mem = 4096;
    vsock.cid = 3;
    interfaces = [ ];
    shares = [
      (share "work" "/work" { })
      (share "home" "/home/agent" { })
    ];
  };
  # Session files (CA cert, env, start script) come in the home share.
  systemd.tmpfiles.rules = [ "L+ /run/agentbox - - - - /home/agent/.agentbox" ];
  networking.useDHCP = false;
  networking.firewall.enable = false;

  systemd.services.agentbox-proxy = {
    wantedBy = [ "multi-user.target" ];
    serviceConfig.ExecStart = "${pkgs.socat}/bin/socat TCP-LISTEN:8080,bind=127.0.0.1,fork,reuseaddr VSOCK-CONNECT:2:8080";
  };

  # The session owns the serial console; when it ends, the VM powers off.
  systemd.services."serial-getty@${serial}".enable = false;
  systemd.services.agentbox-session = {
    wantedBy = [ "multi-user.target" ];
    after = [ "agentbox-proxy.service" "local-fs.target" "systemd-tmpfiles-setup.service" ];
    path = tools;
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "${pkgs.bashInteractive}/bin/bash /run/agentbox/start";
      ExecStopPost = "${pkgs.systemd}/bin/systemctl poweroff --no-block";
      StandardInput = "tty-force";
      StandardOutput = "tty";
      StandardError = "tty";
      TTYPath = "/dev/${serial}";
    };
  };
}
