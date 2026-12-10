import { mkdir, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { unsandboxedWorkspaces, workspacesFile } from "./wrap.ts";

/** Switch a workspace's terminals and scripts in (true) or out of agentbox; returns the new state. */
export async function setWorkspace(workspaceId: string, sandboxed: boolean, file = workspacesFile()): Promise<boolean> {
  const cur = new Set(await unsandboxedWorkspaces(file));
  if (sandboxed) cur.delete(workspaceId);
  else cur.add(workspaceId);
  await mkdir(dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp-${process.pid}`;
  await writeFile(tmp, JSON.stringify({ unsandboxed: [...cur].sort() }) + "\n", { mode: 0o600 });
  await rename(tmp, file);
  return sandboxed;
}
