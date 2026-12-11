// The "In agentbox" switch per agent, its state in the agent view, and the workspace switch.
import { type PluginClientContext, useAgent, useComposer } from "@getpaseo/plugin/client";
import { Toggle } from "@getpaseo/plugin/client/ui";
import { Text, View } from "react-native";
import { workspaceGet, workspaceSet } from "./shared/rpc";

const ENABLED = "agentbox.enabled";

function InAgentbox() {
  const composer = useComposer();
  if (composer.context === "new-workspace") return null;
  const on = composer.agent.metadata[ENABLED] !== false;
  // a running agent's switch applies from its next launch
  return (
    <Toggle
      title="In agentbox"
      icon="Shield"
      value={on}
      onValueChange={({ value }) => composer.setMetadata({ [ENABLED]: value })}
    />
  );
}

function AgentState({ agentId, theme }: { agentId: string; theme: { colors: Record<string, string> } }) {
  const on = useAgent(agentId, (a) => a.metadata[ENABLED] !== false);
  if (on === null) return null;
  return (
    <View style={{ paddingHorizontal: 12, paddingVertical: 4 }}>
      <Text style={{ color: on ? theme.colors.foregroundMuted : theme.colors.foreground, fontSize: 12 }}>
        {on ? "Runs in agentbox" : "Not in agentbox: unsandboxed"}
      </Text>
    </View>
  );
}

export default function contribute(client: PluginClientContext) {
  const removers: (() => void)[] = [];
  removers.push(client.addComposerItem({ id: "in-agentbox", Component: InAgentbox }));
  const c = client as PluginClientContext & { addChatFooterItem?: (i: unknown) => () => void };
  if (typeof c.addChatFooterItem === "function") {
    removers.push(c.addChatFooterItem({ id: "agentbox-state", Component: AgentState }));
  }
  removers.push(
    client.addCommandCenterItem({
      id: "workspace-sandbox",
      title: "agentbox: switch terminals and scripts of this workspace in or out",
      icon: "Shield",
      context: "workspace",
      async onSelect({ rpc, workspace }) {
        const cur = await rpc(workspaceGet, { workspaceId: workspace.id });
        await rpc(workspaceSet, { workspaceId: workspace.id, sandboxed: !cur.sandboxed });
      },
    }),
  );
  return () => removers.forEach((r) => r());
}
