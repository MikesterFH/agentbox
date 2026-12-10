import { access, constants, readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { ApiError, type Api } from "./api.ts";

export const ENABLED = "agentbox.enabled";

/** Paseo provider id -> agentbox harness. */
export const HARNESS: Record<string, string> = {
  claude: "claude-code",
  opencode: "opencode",
  copilot: "copilot",
  "github-copilot": "copilot",
  pi: "pi",
};

/** The agentbox binary, checked. Throws (fails the launch): never a launch without the sandbox. */
export async function agentboxBin(bin: string | undefined): Promise<string> {
  if (!bin || !isAbsolute(bin)) {
    throw new Error(`agentbox: AGENTBOX must be the absolute path of the agentbox binary (got ${JSON.stringify(bin)}); not starting unsandboxed`);
  }
  try {
    await access(bin, constants.X_OK);
  } catch {
    throw new Error(`agentbox: ${bin} is not executable; not starting unsandboxed`);
  }
  return bin;
}

/** The launch wrap for a terminal or a setup/teardown script. */
export async function sandboxWrap(bin: string | undefined, cwd: string): Promise<[string, ...string[]]> {
  return [await agentboxBin(bin), "shell", cwd, "--"];
}

/** The launch wrap of an agent, or undefined when its "In agentbox" switch is off. */
export async function agentWrap(
  bin: string | undefined,
  api: (bin: string) => Api,
  req: { provider: string; cwd: string; metadata?: Record<string, unknown> },
): Promise<[string, ...string[]] | undefined> {
  if (req.metadata?.[ENABLED] === false) return undefined;
  const b = await agentboxBin(bin);
  const h = HARNESS[req.provider];
  if (!h) {
    throw new Error(`agentbox: provider ${req.provider} has no agentbox harness (${Object.keys(HARNESS).join(", ")}); turn off "In agentbox" to start it unsandboxed`);
  }
  const call = api(b);
  const list = (await call("harnesses.list", {})) as { name: string; usable: string[]; missing_logins: string[] }[];
  const entry = list.find((x) => x.name === h);
  if (!entry) throw new Error(`agentbox: harness ${h} is not enabled on this host (programs.agentbox.harnesses)`);
  if (entry.usable.length === 0) {
    throw new Error(`agentbox: ${h} has no login; run one of: ${entry.missing_logins.join(", ")}`);
  }
  try {
    await call("sandboxes.check", { dir: req.cwd });
  } catch (e) {
    if (e instanceof ApiError && e.kind === "not_approved") {
      throw new Error(`agentbox: ${e.message}`);
    }
    throw e;
  }
  return [b, "shell", "--harness", h, req.cwd, "--"];
}

/** Workspaces whose terminals and scripts run outside agentbox. In the agentbox config dir, which no
 * sandbox mounts: an agent cannot switch its own workspace off. Unreadable: everything sandboxed. */
export function workspacesFile(env = process.env): string {
  return env.AGENTBOX_PASEO_WORKSPACES || join(env.AGENTBOX_CONFIG_DIR || join(env.HOME || homedir(), ".config/agentbox"), "paseo-workspaces.json");
}

export async function unsandboxedWorkspaces(file = workspacesFile()): Promise<string[]> {
  try {
    const v = JSON.parse(await readFile(file, "utf8"));
    return Array.isArray(v.unsandboxed) ? v.unsandboxed.filter((x: unknown) => typeof x === "string") : [];
  } catch {
    return [];
  }
}

/** The wrap of a terminal or script in a workspace, or undefined when the workspace switch is off. */
export async function workspaceWrap(bin: string | undefined, req: { cwd: string; workspaceId?: string | null }, file?: string) {
  if (req.workspaceId && (await unsandboxedWorkspaces(file)).includes(req.workspaceId)) return undefined;
  return sandboxWrap(bin, req.cwd);
}
