# Validation and merging of the global config (config.nix, a Nix function,
# may hold derivations) and the project config (agentbox.nix, arrives as
# JSON, data only). Pure: no pkgs, nothing is built here.
{ lib }:
let
  inherit (builtins) isString isList isAttrs isPath match elem;
  inherit (lib) concatLists concatStringsSep imap0 mapAttrsToList optional isDerivation;

  harnesses = [ "claude-code" "copilot" "opencode" "pi" ];
  # Names the proxy reserves for model providers (rules.PLACEHOLDERS).
  reserved = [ "anthropic" "github-copilot" "litellm" ];

  # A checker is file -> path -> value -> [error].
  at = p: n: if p == "" then n else "${p}.${n}";
  isSet = v: isAttrs v && !isDerivation v;
  str = f: p: v: optional (!isString v) "${f}: ${p} must be a string";
  enum = vals: f: p: v: optional (!elem v vals) "${f}: ${p} must be one of ${concatStringsSep ", " vals}";
  listOf = c: f: p: v:
    if isList v then concatLists (imap0 (i: c f "${p}.${toString i}") v) else [ "${f}: ${p} must be a list" ];
  attrsOf = c: f: p: v:
    if isSet v then concatLists (mapAttrsToList (n: c f (at p n)) v) else [ "${f}: ${p} must be an attribute set" ];
  record = required: fields: f: p: v:
    if !isSet v then [ "${f}: ${p} must be an attribute set" ]
    else map (n: "${f}: ${at p n} is missing") (lib.filter (n: !(v ? ${n})) required)
      ++ concatLists (mapAttrsToList (n: x:
        if fields ? ${n} then fields.${n} f (at p n) x else [ "${f}: unknown key ${at p n}" ]) v);
  # Alternatives chosen by the value's type, so the error comes from the one meant.
  orStr = c: f: p: v: if isString v then [ ] else c f p v;

  host = orStr (record [ "host" ] { host = str; methods = enum [ "read" "any" ]; });
  github = f: p: v:
    record [ "github" "rev" "hash" ] { github = str; rev = str; hash = str; } f p v
    ++ optional (isString (v.github or null) && match "[^/]+/[^/]+" v.github == null) "${f}: ${at p "github"} must be owner/repo";

  integration = global: name: f: p: v:
    let mcp = v.mcp or { }; in
    optional (match "[a-z0-9][a-z0-9-]{0,62}" name == null || elem name reserved)
      "${f}: ${p}: integration names are [a-z0-9-], at most 63 characters, not ${concatStringsSep ", " reserved}"
    ++ record [ ] {
      mcp = record [ ] { command = str; args = listOf str; env = attrsOf str; url = str; headers = attrsOf str; };
      hosts = listOf host;
      credential = record [ "type" ] { type = enum [ "token" "oauth" ]; header = str; scheme = enum [ "basic" ]; };
      plugin = if global then (f: p: v: if isDerivation v || isPath v then [ ] else github f p v) else github;
      harnesses = listOf (enum harnesses);
    } f p v
    ++ optional (v ? mcp && isSet mcp && (mcp ? command) == (mcp ? url)) "${f}: ${p}.mcp needs exactly one of command, url"
    ++ optional ((v.credential.type or null) == "oauth" && !(mcp ? url)) "${f}: ${p}: oauth needs mcp.url";

  config = global: record [ ] ({
    packages = listOf (if global then (f: p: v: if isDerivation v then [ ] else str f p v) else str);
    network = record [ ] { mode = enum [ "registries" "strict" ]; hosts = listOf host; };
    # "path" (same path, read-only) or { source; target?; mode? }; agentbox checks the paths (blocklist)
    mounts = listOf (orStr (record [ "source" ] { source = str; target = str; mode = enum [ "ro" "rw" ]; }));
    integrations = f: p: v: if isSet v
      then concatLists (mapAttrsToList (n: integration global n f (at p n)) v)
      else [ "${f}: ${p} must be an attribute set" ];
  });
in
{
  inherit harnesses reserved;
  placeholder = name: "agentbox-${name}-placeholder";

  checkProject = config false "agentbox.nix" "";
  checkGlobal = config true "config.nix" "";

  # Lists concatenate, integrations merge by name (project wins), project
  # scalars override. A key absent on both sides stays absent.
  merge = g: p:
    let
      both = k: g ? ${k} || p ? ${k};
      gn = g.network or { };
      pn = p.network or { };
    in
    g // p
    // lib.optionalAttrs (both "packages") { packages = g.packages or [ ] ++ p.packages or [ ]; }
    // lib.optionalAttrs (both "mounts") { mounts = g.mounts or [ ] ++ p.mounts or [ ]; }
    // lib.optionalAttrs (both "integrations") { integrations = g.integrations or { } // p.integrations or { }; }
    // lib.optionalAttrs (both "network") {
      network = gn // pn // lib.optionalAttrs (gn ? hosts || pn ? hosts) { hosts = gn.hosts or [ ] ++ pn.hosts or [ ]; };
    };
}
