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
