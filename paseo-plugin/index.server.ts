// Runs every agent, terminal and workspace setup/teardown command that Paseo starts in agentbox.
import type { PluginServerContext } from "@getpaseo/plugin/server";
import { sandboxWrap } from "./server/wrap.ts";

export default function contribute(server: PluginServerContext) {
  const wrap = async <R extends { cwd: string }>({ request }: { request: R }) =>
    ({ ...request, wrap: await sandboxWrap(process.env.AGENTBOX, request.cwd) });
  server.addHook("agent.open.before", wrap);
  server.addHook("terminal.create.before", wrap);
  // Setup/teardown scripts come from the repo, so they are as untrusted as the agent.
  server.addHook("command.run.before", wrap);
  return () => {};
}
