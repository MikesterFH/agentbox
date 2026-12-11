// Runs Paseo's agents (with "In agentbox" on, the default), terminals and setup/teardown scripts
// (unless switched off for the workspace) in agentbox.
import type { PluginServerContext } from "@getpaseo/plugin/server";
import { daemonApi } from "./server/api.ts";
import { setWorkspace } from "./server/workspaces.ts";
import { ENABLED, agentWrap, unsandboxedWorkspaces, workspaceWrap } from "./server/wrap.ts";
import { workspaceGet, workspaceSet } from "./shared/rpc.ts";

export default function contribute(server: PluginServerContext) {
  // the switch is saved with the agent; on unless the composer turned it off
  server.addHook("agent.create.before", async ({ request }) =>
    request.metadata?.[ENABLED] === undefined ? { ...request, metadata: { ...request.metadata, [ENABLED]: true } } : undefined);
  server.addHook("agent.open.before", async ({ request }) => {
    const wrap = await agentWrap(process.env.AGENTBOX, daemonApi, request);
    return wrap ? { ...request, wrap } : undefined;
  });
  const ws = async <R extends { cwd: string; workspaceId?: string | null }>({ request }: { request: R }) => {
    const wrap = await workspaceWrap(process.env.AGENTBOX, request);
    return wrap ? { ...request, wrap } : undefined;
  };
  server.addHook("terminal.create.before", ws);
  // Setup/teardown scripts come from the repo, so they are as untrusted as the agent.
  server.addHook("command.run.before", ws);
  server.handle(workspaceGet, async ({ workspaceId }) => ({ sandboxed: !(await unsandboxedWorkspaces()).includes(workspaceId) }));
  server.handle(workspaceSet, async ({ workspaceId, sandboxed }) => ({ sandboxed: await setWorkspace(workspaceId, sandboxed) }));
  return () => {};
}
