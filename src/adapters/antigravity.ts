// Google Antigravity unified adapter (Antigravity Desktop 2.x + agy CLI 1.5.x, verified against agy 1.5.25 embedded Hooks & MCP specification).
// Pure deny-only PreToolUse (never emits overwrite, eliminating command-rewrite injection).
import { OWN_TOOL_PREFIX } from "../core/contracts/constants.ts";
import type { CanonicalHookEvent, Decision, HookOutput, ToolResultInfo } from "../core/contracts/types.ts";

export const TOOL_NAME_PREFIX = "";

export const SHELL_TOOL_NAMES = ["run_command"] as const;
export const READ_TOOL_NAMES = ["view_file", "read_file"] as const;
export const GREP_TOOL_NAMES = ["grep_search"] as const;
export const WEBFETCH_TOOL_NAMES = ["web_fetch", "read_url_content"] as const;
export const EDIT_TOOL_NAMES = ["edit_file", "write_file", "write_to_file", "replace_file_content", "multi_replace_file_content"] as const;

type Rec = Record<string, unknown>;
type Source = NonNullable<CanonicalHookEvent["source"]>;

const EVENTS: Readonly<Record<string, CanonicalHookEvent["event"]>> = {
  SessionStart: "SessionStart",
  PreInvocation: "UserPromptSubmit",
  UserPromptSubmit: "UserPromptSubmit",
  PreToolUse: "PreToolUse",
  PostToolUse: "PostToolUse",
  PreCompact: "PreCompact",
  Stop: "Stop",
  PostInvocation: "Stop",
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

function firstStr(o: Rec, keys: readonly string[]): string | undefined {
  for (const k of keys) {
    const v = o[k];
    if (typeof v === "string" && v !== "") return v;
  }
  return undefined;
}

function cwdOf(p: Rec): string {
  const direct = str(p.cwd);
  if (direct !== "") return direct;
  if (isObj(p.workspace)) {
    const wsDir = str(p.workspace.current_dir);
    if (wsDir !== "") return wsDir;
  }
  if (Array.isArray(p.workspacePaths)) {
    const first = str(p.workspacePaths[0]);
    if (first !== "") return first;
  }
  return "";
}

function inferEvent(p: Rec): CanonicalHookEvent["event"] | undefined {
  const explicit = str(p.hookEventName) || str(p.hook_event_name);
  if (explicit !== "") {
    if (explicit === "PreInvocation" && typeof p.invocationNum === "number" && p.invocationNum > 0) return "Stop";
    return Object.hasOwn(EVENTS, explicit) ? EVENTS[explicit] : undefined;
  }
  if (typeof p.terminationReason === "string") return "Stop";
  if (isObj(p.toolCall) || typeof p.tool_name === "string") {
    return p.error !== undefined || p.tool_response !== undefined ? "PostToolUse" : "PreToolUse";
  }
  if (typeof p.lastUserInput === "string" || typeof p.prompt === "string") return "UserPromptSubmit";
  return undefined;
}

function extractOwnTool(name: string): string | null {
  if (name.startsWith(OWN_TOOL_PREFIX)) return name;
  const idx = name.indexOf(OWN_TOOL_PREFIX);
  if (idx > 0) {
    const prev = name[idx - 1];
    if (prev === "/" || prev === "_" || prev === ":") {
      const tail = name.slice(idx).replace(/\)$/, "");
      if (tail.startsWith(OWN_TOOL_PREFIX)) return tail;
    }
  }
  return null;
}

function canonicalName(name: string): string {
  const own = extractOwnTool(name);
  if (own !== null) return own;
  if ((SHELL_TOOL_NAMES as readonly string[]).includes(name) || name === "Bash") return "Bash";
  if ((READ_TOOL_NAMES as readonly string[]).includes(name) || name === "Read") return "Read";
  if ((GREP_TOOL_NAMES as readonly string[]).includes(name) || name === "Grep") return "Grep";
  if ((WEBFETCH_TOOL_NAMES as readonly string[]).includes(name) || name === "WebFetch") return "WebFetch";
  if (name === "write_file" || name === "write_to_file" || name === "Write") return "Write";
  if ((EDIT_TOOL_NAMES as readonly string[]).includes(name) || name === "Edit") return "Edit";
  if (name.startsWith("mcp(") && name.endsWith(")")) return "mcp:" + name.slice(4, -1).replace("/", ":");
  if (name.startsWith("mcp__")) return "mcp:" + name.slice(5).replace("__", ":");
  return name;
}

function normalizeInput(canonical: string, raw: Rec): Rec {
  const out: Rec = { ...raw };
  if (canonical === "Bash" && out.command === undefined) {
    const cmd = firstStr(raw, ["CommandLine", "command_line", "cmd"]);
    if (cmd !== undefined) out.command = cmd;
  } else if (canonical === "Read") {
    if (out.file_path === undefined) {
      const fp = firstStr(raw, ["Path", "AbsolutePath", "FilePath", "TargetFile", "path", "file_path"]);
      if (fp !== undefined) out.file_path = fp;
    }
    if (out.offset === undefined && typeof raw.StartLine === "number") out.offset = raw.StartLine;
    if (out.limit === undefined && typeof raw.EndLine === "number") {
      const start = typeof raw.StartLine === "number" ? raw.StartLine : 1;
      out.limit = Math.max(1, raw.EndLine - start + 1);
    }
  } else if (canonical === "Grep" && out.pattern === undefined) {
    const pat = firstStr(raw, ["Pattern", "Query", "query"]);
    if (pat !== undefined) out.pattern = pat;
  } else if (canonical === "WebFetch" && out.url === undefined) {
    const u = firstStr(raw, ["URL", "Url", "url"]);
    if (u !== undefined) out.url = u;
  } else if ((canonical === "Edit" || canonical === "Write") && out.file_path === undefined) {
    const fp = firstStr(raw, ["Path", "TargetFile", "AbsolutePath", "FilePath", "path", "file_path"]);
    if (fp !== undefined) out.file_path = fp;
  }
  return out;
}

function decodeResult(p: Rec): ToolResultInfo {
  const errText = str(p.error);
  const resp = p.tool_response;
  const text = errText !== "" ? errText : typeof resp === "string" ? resp : resp === undefined ? "" : JSON.stringify(resp);
  return {
    isError: errText !== "",
    bytes: Buffer.byteLength(text),
    text,
  };
}

export function decode(raw: unknown): CanonicalHookEvent {
  if (!isObj(raw)) throw new Error("antigravity: hook payload is not a JSON object");
  const event = inferEvent(raw);
  if (event === undefined) throw new Error(`antigravity: unknown hook event ${JSON.stringify(raw.hookEventName ?? raw.hook_event_name)}`);
  const out: CanonicalHookEvent = {
    event,
    agent: "antigravity",
    sessionId: str(raw.conversationId) || str(raw.session_id) || str(raw.sessionId),
    cwd: cwdOf(raw),
    turn: 0,
  };
  const source = str(raw.source);
  if (Object.hasOwn(SOURCES, source)) out.source = SOURCES[source];
  if (event === "UserPromptSubmit") {
    out.prompt = str(raw.lastUserInput) || str(raw.prompt);
  }
  if (event === "PreToolUse" || event === "PostToolUse") {
    const tc = isObj(raw.toolCall) ? raw.toolCall : undefined;
    const name = tc !== undefined ? str(tc.name) : str(raw.tool_name);
    const rawArgs = tc !== undefined && isObj(tc.args) ? tc.args : isObj(raw.tool_input) ? raw.tool_input : {};
    const canonical = canonicalName(name);
    const callId = (tc !== undefined ? str(tc.id) : "") || str(raw.tool_use_id);
    out.tool = {
      name,
      canonicalName: canonical,
      input: normalizeInput(canonical, rawArgs),
      ...(callId !== "" ? { callId } : {}),
    };
  }
  if (event === "PostToolUse") {
    out.result = decodeResult(raw);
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
      return jsonOut({ decision: "deny", reason });
    }
    if (d.kind === "ask") {
      return jsonOut({ decision: "ask", reason: d.reason });
    }
    return jsonOut({ decision: "allow" });
  }
  if ((ev.event === "SessionStart" || ev.event === "UserPromptSubmit") && d.kind === "hint") {
    return jsonOut({ injectSteps: [{ systemMessage: { systemMessage: d.text } }] });
  }
  return jsonOut({});
}
