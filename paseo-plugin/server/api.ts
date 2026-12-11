import { createConnection } from "node:net";
import { execFile } from "node:child_process";
import { join } from "node:path";

/** A call to the agentbox daemon (JSON-RPC 2.0, one line each way, unix socket). */
export type Api = (method: string, params: Record<string, unknown>) => Promise<unknown>;

export class ApiError extends Error {
  readonly kind: string;
  readonly data: Record<string, unknown>;
  constructor(message: string, kind: string, data: Record<string, unknown>) {
    super(message);
    this.kind = kind;
    this.data = data;
  }
}

export function socketPath(env = process.env): string {
  const rt = env.XDG_RUNTIME_DIR || `/tmp/agentbox-${process.getuid?.() ?? 0}`;
  return join(rt, "agentbox", "agentboxd.sock");
}

function callOnce(sock: string, method: string, params: Record<string, unknown>): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const c = createConnection(sock);
    let buf = "";
    c.setTimeout(25_000, () => c.destroy(new Error("agentbox daemon: timeout")));
    c.on("error", reject);
    c.on("data", (d) => {
      buf += d.toString("utf8");
      const i = buf.indexOf("\n");
      if (i < 0) return;
      c.end();
      const r = JSON.parse(buf.slice(0, i));
      if (r.error) reject(new ApiError(r.error.message, r.error.data?.kind ?? "", r.error.data ?? {}));
      else resolve(r.result);
    });
    c.on("connect", () => c.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) + "\n"));
  });
}

/** The API of the user's daemon; a CLI call starts it when none answers. */
export function daemonApi(bin: string, sock = socketPath()): Api {
  return async (method, params) => {
    try {
      return await callOnce(sock, method, params);
    } catch (e) {
      if (e instanceof ApiError) throw e;
      await new Promise<void>((ok) => execFile(bin, ["list"], () => ok())); // starts the daemon
      return callOnce(sock, method, params);
    }
  };
}
