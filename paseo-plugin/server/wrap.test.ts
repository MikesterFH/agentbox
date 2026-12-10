import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sandboxWrap } from "./wrap.ts";

const dir = mkdtempSync(join(tmpdir(), "agentbox-plugin-"));
const bin = join(dir, "agentbox");
writeFileSync(bin, "#!/bin/sh\n");
chmodSync(bin, 0o755);

test("wraps the launch in agentbox shell on its cwd", async () => {
  assert.deepEqual(await sandboxWrap(bin, "/home/dev/proj"), [bin, "shell", "/home/dev/proj", "--"]);
});

test("fails closed: never a launch without the sandbox", async () => {
  const notExecutable = join(dir, "plain");
  writeFileSync(notExecutable, "");
  for (const bad of [undefined, "", "agentbox", join(dir, "missing"), notExecutable]) {
    await assert.rejects(sandboxWrap(bad, "/home/dev/proj"), /agentbox/, String(bad));
  }
});

import { createServer } from "node:net";
import { ApiError, daemonApi, type Api } from "./api.ts";
import { ENABLED, agentWrap, workspaceWrap } from "./wrap.ts";
import { setWorkspace } from "./workspaces.ts";

type Harness = { name: string; usable: string[]; missing_logins: string[] };
function stub(harnesses: Harness[], approved = true) {
  const calls: string[] = [];
  const api = (): Api => async (method, params) => {
    calls.push(method);
    if (method === "harnesses.list") return harnesses;
    if (method === "sandboxes.check") {
      if (approved) return { approved: true };
      throw new ApiError(`${params.dir}/agentbox.nix is not approved; review it and run: agentbox allow`, "not_approved", {});
    }
    throw new Error(method);
  };
  return { api, calls };
}
const claude: Harness = { name: "claude-code", usable: ["anthropic"], missing_logins: [] };

test("agent: wrapped with its harness after checking harness and approval", async () => {
  const s = stub([claude]);
  assert.deepEqual(await agentWrap(bin, s.api, { provider: "claude", cwd: "/p", metadata: { [ENABLED]: true } }), [bin, "shell", "--harness", "claude-code", "/p", "--"]);
  assert.deepEqual(s.calls, ["harnesses.list", "sandboxes.check"]);
});

test("agent: switch off runs it unwrapped, without asking agentbox", async () => {
  const s = stub([]);
  assert.equal(await agentWrap(undefined, s.api, { provider: "codex", cwd: "/p", metadata: { [ENABLED]: false } }), undefined);
  assert.deepEqual(s.calls, []);
});

test("agent: fails closed with a reason", async () => {
  const wrap = (h: Harness[], provider: string, approved = true) => agentWrap(bin, stub(h, approved).api, { provider, cwd: "/p" });
  await assert.rejects(wrap([claude], "codex"), /provider codex has no agentbox harness/);
  await assert.rejects(wrap([], "claude"), /claude-code is not enabled/);
  await assert.rejects(wrap([{ ...claude, usable: [], missing_logins: ["agentbox login anthropic"] }], "claude"), /no login; run one of: agentbox login anthropic/);
  await assert.rejects(wrap([claude], "claude", false), /agentbox allow/);
  await assert.rejects(agentWrap(undefined, stub([claude]).api, { provider: "claude", cwd: "/p" }), /not starting unsandboxed/);
});

test("workspace: terminals sandboxed unless the workspace is switched off", async () => {
  const file = join(dir, "ws.json");
  assert.deepEqual(await workspaceWrap(bin, { cwd: "/p", workspaceId: "w1" }, file), [bin, "shell", "/p", "--"]);
  await setWorkspace("w1", false, file);
  assert.equal(await workspaceWrap(bin, { cwd: "/p", workspaceId: "w1" }, file), undefined);
  assert.deepEqual(await workspaceWrap(bin, { cwd: "/p", workspaceId: "w2" }, file), [bin, "shell", "/p", "--"]);
  await setWorkspace("w1", true, file);
  assert.deepEqual(await workspaceWrap(bin, { cwd: "/p", workspaceId: "w1" }, file), [bin, "shell", "/p", "--"]);
  writeFileSync(file, "garbage");
  assert.deepEqual(await workspaceWrap(bin, { cwd: "/p", workspaceId: "w1" }, file), [bin, "shell", "/p", "--"]);
});

test("daemonApi: JSON-RPC over the socket, errors carry their kind", async () => {
  const sock = join(dir, "d.sock");
  const srv = createServer((c) =>
    c.on("data", (d) => {
      const r = JSON.parse(d.toString());
      c.end(JSON.stringify(r.method === "hello"
        ? { jsonrpc: "2.0", id: r.id, result: { api: 1 } }
        : { jsonrpc: "2.0", id: r.id, error: { code: 1, message: "nope", data: { kind: "not_approved" } } }) + "\n");
    }));
  await new Promise<void>((ok) => srv.listen(sock, ok));
  const api = daemonApi(bin, sock);
  assert.deepEqual(await api("hello", {}), { api: 1 });
  await assert.rejects(api("x", {}), (e: unknown) => e instanceof ApiError && e.kind === "not_approved");
  srv.close();
});
