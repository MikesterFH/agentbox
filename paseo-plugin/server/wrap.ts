import { access, constants } from "node:fs/promises";
import { isAbsolute } from "node:path";

/** The launch wrap that runs a command in `agentbox shell` on cwd. Throws (fails the launch) when
 * agentbox can't be started: there is never a launch without the sandbox. */
export async function sandboxWrap(bin: string | undefined, cwd: string): Promise<[string, ...string[]]> {
  if (!bin || !isAbsolute(bin)) {
    throw new Error(`agentbox: AGENTBOX must be the absolute path of the agentbox binary (got ${JSON.stringify(bin)}); not starting unsandboxed`);
  }
  try {
    await access(bin, constants.X_OK);
  } catch {
    throw new Error(`agentbox: ${bin} is not executable; not starting unsandboxed`);
  }
  return [bin, "shell", cwd, "--"];
}
