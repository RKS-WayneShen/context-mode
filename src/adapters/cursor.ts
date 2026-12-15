// Cursor 3.x command-hook adapter (verified against Cursor 3.34.14 workbench hook spec and ~/.cursor/skills-cursor/create-hook/SKILL.md).
// Pure deny-only PreToolUse (never emits updated_input, eliminating CVE-2026-147798 command-rewrite injection).
import { OWN_TOOL_PREFIX } from "../core/contracts/constants.ts";
import type { CanonicalHookEvent, Decision, HookOutput, ToolResultInfo } from "../core/contracts/types.ts";

export const TOOL_NAME_PREFIX = "";
export const HOOK_MCP_PREFIX = "MCP:";

export const SHELL_TOOL_NAMES = ["Shell"] as const;
export const READ_TOOL_NAMES = ["Read"] as const;
export const GREP_TOOL_NAMES = ["Grep"] as const;
export const WEBFETCH_TOOL_NAMES = ["WebFetch", "mcp_web_fetch", "mcp_fetch_tool"] as const;
export const EDIT_TOOL_NAMES = ["StrReplace", "Write", "EditNotebook"] as const;

type Rec = Record<string, unknown>;
type Source = NonNullable<CanonicalHookEvent["source"]>;

const EVENTS: Readonly<Record<string, CanonicalHookEvent["event"]>> = {
  sessionStart: "SessionStart",
  SessionStart: "SessionStart",
  beforeSubmitPrompt: "UserPromptSubmit",
  UserPromptSubmit: "UserPromptSubmit",
  preToolUse: "PreToolUse",
  PreToolUse: "PreToolUse",
  postToolUse: "PostToolUse",
  PostToolUse: "PostToolUse",
  postToolUseFailure: "PostToolUse",
  PostToolUseFailure: "PostToolUse",
  preCompact: "PreCompact",
  PreCompact: "PreCompact",
  stop: "Stop",
  Stop: "Stop",
};

const SOURCES: Readonly<Record<string, Source>> = {
  startup: "startup",
  resume: "resume",
  clear: "clear",
  compact: "compact",
};

function isObj(v: unknown): v is Rec {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

function cwdOf(p: Rec): string {
  const direct = str(p.cwd);
  if (direct !== "") return direct;
  if (Array.isArray(p.workspace_roots)) {
    const first = str(p.workspace_roots[0]);
    if (first !== "") return first;
  }
  return "";
}

function extractOwnTool(name: string): string | null {
  const stripped = name.startsWith(HOOK_MCP_PREFIX) ? name.slice(HOOK_MCP_PREFIX.length).trim() : name;
  if (stripped.startsWith(OWN_TOOL_PREFIX)) return stripped;
  const idx = stripped.indexOf(OWN_TOOL_PREFIX);
  if (idx > 0) {
    const prev = stripped[idx - 1];
    if (prev === "/" || prev === "_" || prev === ":" || prev === "-" || prev === " ") return stripped.slice(idx);
  }
  return null;
}

function canonicalName(name: string): string {
  const own = extractOwnTool(name);
  if (own !== null) return own;
  if (name.startsWith(HOOK_MCP_PREFIX)) {
    const bare = name.slice(HOOK_MCP_PREFIX.length).trim();
    return "mcp:cursor:" + bare;
  }
  if ((SHELL_TOOL_NAMES as readonly string[]).includes(name)) return "Bash";
  if ((READ_TOOL_NAMES as readonly string[]).includes(name)) return "Read";
  if ((GREP_TOOL_NAMES as readonly string[]).includes(name)) return "Grep";
  if ((WEBFETCH_TOOL_NAMES as readonly string[]).includes(name)) return "WebFetch";
  if (name === "Write") return "Write";
  if ((EDIT_TOOL_NAMES as readonly string[]).includes(name)) return "Edit";
  return name;
}

function firstStr(raw: Rec, keys: readonly string[]): string | undefined {
  for (const k of keys) {
    const v = raw[k];
    if (typeof v === "string" && v !== "") return v;
  }
  return undefined;
}

function normalizeInput(canonical: string, raw: Rec): Rec {
  if (canonical === "Read" && raw.file_path === undefined) {
    const fp = firstStr(raw, ["path", "target_file"]);
    if (fp !== undefined) return { ...raw, file_path: fp };
  }
  if ((canonical === "Edit" || canonical === "Write") && raw.file_path === undefined) {
    const fp = firstStr(raw, ["path", "target_file", "target_notebook", "notebook_path"]);
    if (fp !== undefined) return { ...raw, file_path: fp };
  }
  return raw;
}

function decodeResult(p: Rec, failed: boolean): ToolResultInfo {
  const errMsg = str(p.error_message) || str(p.error);
  const out = p.tool_output ?? p.tool_response;
  const text = typeof out === "string" ? out : errMsg !== "" ? errMsg : out === undefined ? "" : JSON.stringify(out);
  return {
    isError: failed || errMsg !== "" || p.is_error === true,
    bytes: Buffer.byteLength(text),
    text,
  };
}

export function decode(raw: unknown): CanonicalHookEvent {
  if (!isObj(raw)) throw new Error("cursor: hook payload is not a JSON object");
  const rawEvent = str(raw.hook_event_name);
  const event = Object.hasOwn(EVENTS, rawEvent) ? EVENTS[rawEvent] : undefined;
  if (event === undefined) throw new Error(`cursor: unknown hook_event_name ${JSON.stringify(rawEvent)}`);
  const out: CanonicalHookEvent = {
    event,
    agent: "cursor",
    sessionId: str(raw.conversation_id) || str(raw.session_id),
    cwd: cwdOf(raw),
    turn: 0,
  };
  const source = str(raw.source);
  if (Object.hasOwn(SOURCES, source)) out.source = SOURCES[source];
  if (event === "UserPromptSubmit") out.prompt = str(raw.prompt);
  if (event === "PreToolUse" || event === "PostToolUse") {
    const name = str(raw.tool_name);
    const canonical = canonicalName(name);
    const rawInput = isObj(raw.tool_input) ? raw.tool_input : {};
    const callId = str(raw.tool_use_id);
    out.tool = {
      name,
      canonicalName: canonical,
      input: normalizeInput(canonical, rawInput),
      ...(callId !== "" ? { callId } : {}),
    };
  }
  if (event === "PostToolUse") {
    out.result = decodeResult(raw, rawEvent === "postToolUseFailure" || rawEvent === "PostToolUseFailure");
  }
  return out;
}

function jsonOut(body: Rec): HookOutput {
  return { stdout: JSON.stringify(body), exitCode: 0 };
}

export function encode(ev: CanonicalHookEvent, d: Decision, _extra?: string): HookOutput {
  if (ev.event === "PreToolUse") {
    if (d.kind === "deny") {
      const reason = d.rewritten !== undefined ? d.rewritten + "\n" + d.reason : d.reason;
      return jsonOut({ permission: "deny", user_message: reason, agent_message: reason });
    }
    if (d.kind === "ask") {
      return jsonOut({ permission: "ask", user_message: d.reason, agent_message: d.reason });
    }
    return jsonOut({ permission: "allow" });
  }
  if (ev.event === "SessionStart" || ev.event === "UserPromptSubmit") {
    if (d.kind === "hint") return jsonOut({ continue: true, additional_context: d.text });
    return jsonOut({ continue: true });
  }
  if (ev.event === "PostToolUse" && d.kind === "hint") {
    return jsonOut({ additional_context: d.text });
  }
  return jsonOut({});
}
