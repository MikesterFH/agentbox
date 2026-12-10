import { defineRpc } from "@getpaseo/plugin";
import { z } from "zod";

/** Is this workspace's terminal/script launch sandboxed? */
export const workspaceGet = defineRpc({
  name: "agentbox.workspace.get",
  input: z.object({ workspaceId: z.string() }),
  output: z.object({ sandboxed: z.boolean() }),
});

export const workspaceSet = defineRpc({
  name: "agentbox.workspace.set",
  input: z.object({ workspaceId: z.string(), sandboxed: z.boolean() }),
  output: z.object({ sandboxed: z.boolean() }),
});
