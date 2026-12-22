/**
 * π-forensics tool extension (P2).
 *
 * Pi runs with --no-builtin-tools --no-mcp --no-extensions and only this
 * explicit extension.  The single registered `forensics` tool forwards
 * {tool, args} to the Python ToolGateway over localhost; the Runtime validates
 * authorization, executes the registered L2/L3 tool, writes the receipt and
 * returns a bounded observation.  No forensic command executes inside Node/Pi.
 */
import { Type } from "typebox";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

export default function (pi: ExtensionAPI) {
  pi.registerTool({
    name: "forensics",
    label: "Forensics",
    description:
      "Execute one authorized read-only forensic tool. Pass a registered tool name and its args object. " +
      "A successful result includes call_id; cite that call_id in evidence for the final answer.",
    parameters: Type.Object({
      tool: Type.String({ description: "Registered forensic tool name" }),
      args: Type.Any({ description: "Tool arguments object" }),
    }),
    async execute(_toolCallId, params, signal) {
      const base = process.env.PF_TOOL_GATEWAY_URL;
      const token = process.env.PF_TOOL_GATEWAY_TOKEN || "";
      const sessionId = process.env.PF_SESSION_ID || "";
      if (!base) {
        return {
          content: [{ type: "text", text: JSON.stringify({ ok: false, error: "PF_TOOL_GATEWAY_URL missing" }) }],
          details: { ok: false },
        };
      }
      try {
        const response = await fetch(base + "/tool", {
          method: "POST",
          headers: { "content-type": "application/json", "x-pf-token": token },
          body: JSON.stringify({ session_id: sessionId, tool: params.tool, args: params.args ?? {} }),
          signal,
        });
        const body = await response.json();
        return {
          content: [{ type: "text", text: JSON.stringify(body) }],
          details: body,
        };
      } catch (error) {
        return {
          content: [{ type: "text", text: JSON.stringify({ ok: false, error: String(error) }) }],
          details: { ok: false },
        };
      }
    },
  });
}
