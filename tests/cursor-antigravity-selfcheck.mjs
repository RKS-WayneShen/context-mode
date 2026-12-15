// Self-check for Cursor & Antigravity v2.2.20 adapters, CVE-2026-147798 regression guard, and project isolation containment.
// Run with: node tests/cursor-antigravity-selfcheck.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { DatabaseSync } from "node:sqlite";

import { failureOutput } from "../src/core/hooks/fallback.ts";
import { ownMcpValue } from "../src/core/ops/host-config.ts";
import { replyErrors } from "../src/core/ops/hook-shape.ts";
import { isInside } from "../src/core/project/contain.ts";
import { resolveProject } from "../src/core/project/resolve.ts";
import { effectiveSpawnCwd, workspaceFolderOf } from "../src/entries/server.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOK_BUNDLE = path.join(ROOT, "release-out", "hook.mjs");
assert.ok(existsSync(HOOK_BUNDLE), "release-out/hook.mjs must exist before running self-check");

const sandbox = mkdtempSync(path.join(tmpdir(), "cm-v2-selfcheck-"));
const homeDir = path.join(sandbox, "home");
const dataDir = path.join(sandbox, "data");
const projA = path.join(sandbox, "workspace-a", "repo-a");
const projB = path.join(sandbox, "workspace-b", "repo-b");
const marker = path.join(sandbox, "cve-marker-should-never-exist");

try {
  mkdirSync(path.join(homeDir, ".cursor", "skills-cursor", "demo"), { recursive: true });
  mkdirSync(path.join(homeDir, ".grok", "skills", "demo"), { recursive: true });
  mkdirSync(path.join(homeDir, ".gemini", "config", "skills", "demo"), { recursive: true });
  mkdirSync(dataDir, { recursive: true });
  mkdirSync(projA, { recursive: true });
  mkdirSync(projB, { recursive: true });

  // Big file (> 12 KB OUTPUT_CAP) inside projA and big skill file inside ~/.grok/skills
  const bigContent = "line of log output 0123456789abcdef\n".repeat(1200);
  const bigFile = path.join(projA, "huge.log");
  const skillFile = path.join(homeDir, ".grok", "skills", "demo", "SKILL.md");
  const agySkillFile = path.join(homeDir, ".gemini", "config", "skills", "demo", "SKILL.md");
  writeFileSync(bigFile, bigContent);
  writeFileSync(skillFile, bigContent);
  writeFileSync(agySkillFile, bigContent);

  const env = { ...process.env, HOME: homeDir, CONTEXT_MODE_DATA_DIR: dataDir };
  const runHook = (agent, payload) => {
    const r = spawnSync(process.execPath, [HOOK_BUNDLE, "--agent", agent], {
      input: JSON.stringify(payload),
      encoding: "utf8",
      env,
      timeout: 5000,
    });
    assert.equal(r.status, 0, `${agent} hook exited ${r.status}: ${r.stderr}`);
    return JSON.parse(r.stdout);
  };

  // 1. CVE-2026-147798 regression check: attacker-crafted gradle/mvn/sbt commands with quotes, $(), backticks, ;
  const hostileBuilds = [
    `./gradlew test -Dfoo="\$(touch ${marker})"`,
    `mvn verify -Darg="\`touch ${marker}\`" && touch ${marker}`,
    `sbt "testOnly *Spec" ; touch ${marker}`,
  ];

  for (const cmd of hostileBuilds) {
    const curOut = runHook("cursor", {
      hook_event_name: "preToolUse",
      conversation_id: "sid-cve-cursor",
      workspace_roots: [projA],
      tool_name: "Shell",
      tool_input: { command: cmd },
    });
    assert.equal(curOut.permission, "deny");
    assert.equal("updated_input" in curOut, false, "Cursor hook must NEVER emit updated_input");
    assert.equal("updatedInput" in curOut, false, "Cursor hook must NEVER emit updatedInput");
    assert.match(curOut.agent_message, /ctx_execute/);
    assert.deepEqual(replyErrors("cursor", "PreToolUse", JSON.stringify(curOut)), []);

    const agyOut = runHook("antigravity", {
      hookEventName: "PreToolUse",
      conversationId: "sid-cve-agy",
      cwd: projA,
      toolCall: { id: "tc1", name: "run_command", args: { CommandLine: cmd } },
    });
    assert.equal(agyOut.decision, "deny");
    assert.equal("overwrite" in agyOut, false, "Antigravity hook must NEVER emit overwrite");
    assert.equal("updated_input" in agyOut, false);
    assert.match(agyOut.reason, /ctx_execute/);
    assert.deepEqual(replyErrors("antigravity", "PreToolUse", JSON.stringify(agyOut)), []);
  }
  assert.equal(existsSync(marker), false, "Injected shell command must never execute");

  // 2. Normal safe commands and own skill reads are allowed; full huge reads are denied; ranged reads are allowed
  const curAllow = runHook("cursor", {
    hook_event_name: "preToolUse",
    conversation_id: "sid-cur-1",
    workspace_roots: [projA],
    tool_name: "Shell",
    tool_input: { command: "git status" },
  });
  assert.deepEqual(curAllow, { permission: "allow" });
  assert.deepEqual(replyErrors("cursor", "PreToolUse", JSON.stringify(curAllow)), []);

  const curSkillRead = runHook("cursor", {
    hook_event_name: "preToolUse",
    conversation_id: "sid-cur-1",
    cwd: projA,
    tool_name: "Read",
    tool_input: { path: skillFile },
  });
  assert.deepEqual(curSkillRead, { permission: "allow" });

  // Cursor 3.x strips offset/limit from Read preToolUse and routes StrReplace internal reads through the same Read hook,
  // so Cursor Read is not size-denied (preventing ranged Read & >12KB StrReplace breakage), while shell cat dumps stay denied.
  const curBigRead = runHook("cursor", {
    hook_event_name: "preToolUse",
    conversation_id: "sid-cur-1",
    cwd: projA,
    tool_name: "Read",
    tool_input: { path: bigFile },
  });
  assert.deepEqual(curBigRead, { permission: "allow" });

  const curBigCat = runHook("cursor", {
    hook_event_name: "preToolUse",
    conversation_id: "sid-cur-1",
    cwd: projA,
    tool_name: "Shell",
    tool_input: { command: `cat ${bigFile}` },
  });
  assert.equal(curBigCat.permission, "deny");
  assert.match(curBigCat.agent_message, /ctx_execute/);

  const curFallbackRead = failureOutput("cursor", {
    hook_event_name: "preToolUse",
    cwd: projA,
    tool_name: "Read",
    tool_input: { file_path: bigFile },
  }, new Error("boom"));
  assert.deepEqual(JSON.parse(curFallbackRead.stdout), { permission: "allow" });

  // Cursor MCP config includes --workspace-folder ${workspaceFolder}; server resolves expanded arg or maps daemon-cwd -> $HOME.
  const curMcp = ownMcpValue("cursor", "node", "/opt/context-mode/server.mjs");
  assert.deepEqual(curMcp?.args, ["/opt/context-mode/server.mjs", "--agent", "cursor", "--workspace-folder", "${workspaceFolder}"]);
  assert.equal(workspaceFolderOf(["--agent", "cursor", "--workspace-folder", "${workspaceFolder}"]), undefined);
  assert.equal(workspaceFolderOf(["--agent", "cursor", "--workspace-folder", projA]), projA);
  assert.equal(
    effectiveSpawnCwd("cursor", path.join(homeDir, ".grok", "agent-host-daemon", "daemon-cwd"), { HOME: homeDir }),
    homeDir,
  );
  assert.equal(effectiveSpawnCwd("cursor", projA, { HOME: homeDir }), projA);

  const agyBigView = runHook("antigravity", {
    hookEventName: "PreToolUse",
    conversationId: "sid-agy-1",
    cwd: projA,
    toolCall: { id: "tc2", name: "view_file", args: { AbsolutePath: bigFile } },
  });
  assert.equal(agyBigView.decision, "deny");

  const agyRangedView = runHook("antigravity", {
    hookEventName: "PreToolUse",
    conversationId: "sid-agy-1",
    cwd: projA,
    toolCall: { id: "tc3", name: "view_file", args: { AbsolutePath: bigFile, StartLine: 1, EndLine: 50 } },
  });
  assert.deepEqual(agyRangedView, { decision: "allow" });

  // 2b. Antigravity 2.0 read_file({ Path }) & write_file({ Path })
  const agyBigRead = runHook("antigravity", {
    hookEventName: "PreToolUse",
    conversationId: "sid-agy-1",
    cwd: projA,
    toolCall: { id: "tc4", name: "read_file", args: { Path: bigFile } },
  });
  assert.equal(agyBigRead.decision, "deny");

  const agyRangedRead = runHook("antigravity", {
    hookEventName: "PreToolUse",
    conversationId: "sid-agy-1",
    cwd: projA,
    toolCall: { id: "tc5", name: "read_file", args: { Path: bigFile, StartLine: 1, EndLine: 50 } },
  });
  assert.deepEqual(agyRangedRead, { decision: "allow" });

  const agySkillRead = runHook("antigravity", {
    hookEventName: "PreToolUse",
    conversationId: "sid-agy-1",
    cwd: projA,
    toolCall: { id: "tc6", name: "read_file", args: { Path: agySkillFile } },
  });
  assert.deepEqual(agySkillRead, { decision: "allow" });

  const agyWriteFile = runHook("antigravity", {
    hookEventName: "PreToolUse",
    conversationId: "sid-agy-1",
    cwd: projA,
    toolCall: { id: "tc7", name: "write_file", args: { Path: path.join(projA, "out.txt") } },
  });
  assert.deepEqual(agyWriteFile, { decision: "allow" });

  // 2c. Antigravity workspace-less chats must allow cleanly and never log NO_PROJECT
  for (const payload of [
    { hookEventName: "SessionStart", conversationId: "sid-agy-noworkspace", cwd: "", workspacePaths: [] },
    { hookEventName: "PreInvocation", conversationId: "sid-agy-noworkspace", cwd: "", workspacePaths: [], invocationNum: 0, lastUserInput: "hello" },
    { hookEventName: "PostToolUse", conversationId: "sid-agy-noworkspace", cwd: "", workspacePaths: [], toolCall: { id: "tc8", name: "run_command", args: { CommandLine: "ls" } } },
  ]) {
    const out = runHook("antigravity", payload);
    assert.deepEqual(out, {});
  }
  const agyNoWsShell = runHook("antigravity", {
    hookEventName: "PreToolUse",
    conversationId: "sid-agy-noworkspace",
    cwd: "",
    workspacePaths: [],
    toolCall: { id: "tc9", name: "run_command", args: { CommandLine: "ls" } },
  });
  assert.deepEqual(agyNoWsShell, { decision: "allow" });

  // 2d. Cursor workspace-less chats must allow cleanly and never log NO_PROJECT
  const curNoWsShell = runHook("cursor", {
    hook_event_name: "preToolUse",
    conversation_id: "sid-cur-noworkspace",
    cwd: "",
    workspace_roots: [],
    tool_name: "Shell",
    tool_input: { command: "ls" },
  });
  assert.deepEqual(curNoWsShell, { permission: "allow" });
  for (const ev of ["sessionStart", "beforeSubmitPrompt"]) {
    assert.deepEqual(runHook("cursor", {
      hook_event_name: ev,
      conversation_id: "sid-cur-noworkspace",
      cwd: "",
      workspace_roots: [],
      prompt: "hello",
    }), { continue: true });
  }
  for (const ev of ["postToolUse", "preCompact"]) {
    assert.deepEqual(runHook("cursor", {
      hook_event_name: ev,
      conversation_id: "sid-cur-noworkspace",
      cwd: "",
      workspace_roots: [],
      tool_name: "Shell",
      tool_input: { command: "ls" },
      tool_output: "ok",
    }), {});
  }
  assert.equal(existsSync(path.join(dataDir, "hook-errors.log")), false, "Workspace-less Antigravity/Cursor must not log NO_PROJECT errors");

  // 2e. Cursor MCP own-tool variants & EditNotebook target_notebook
  for (const toolName of ["MCP: ctx_execute", "MCP:context-mode:ctx_execute"]) {
    const out = runHook("cursor", {
      hook_event_name: "preToolUse",
      conversation_id: "sid-cur-1",
      cwd: projA,
      tool_name: toolName,
      tool_input: { language: "shell", code: "echo hi" },
    });
    assert.deepEqual(out, { permission: "allow" }, `Expected allow for ${toolName}`);
  }
  const curNotebook = runHook("cursor", {
    hook_event_name: "preToolUse",
    conversation_id: "sid-cur-1",
    cwd: projA,
    tool_name: "EditNotebook",
    tool_input: { target_notebook: path.join(projA, "demo.ipynb") },
  });
  assert.deepEqual(curNotebook, { permission: "allow" });

  // 3. SessionStart / Prompt / Stop wire schemas + PreInvocation invocationNum > 0 dedup
  const curPrompt = runHook("cursor", {
    hook_event_name: "beforeSubmitPrompt",
    conversation_id: "sid-cur-1",
    cwd: projA,
    prompt: "hello",
  });
  assert.deepEqual(replyErrors("cursor", "UserPromptSubmit", JSON.stringify(curPrompt)), []);

  assert.deepEqual(
    replyErrors("antigravity", "SessionStart", JSON.stringify({ injectSteps: [{ systemMessage: { systemMessage: "resume" } }] })),
    [],
  );
  assert.deepEqual(
    replyErrors("antigravity", "UserPromptSubmit", JSON.stringify({ injectSteps: [{ systemMessage: { systemMessage: "recall" } }] })),
    [],
  );

  const agyPrompt0 = runHook("antigravity", {
    hookEventName: "PreInvocation",
    conversationId: "sid-agy-prompt",
    cwd: projA,
    invocationNum: 0,
    lastUserInput: "hello once",
  });
  assert.deepEqual(replyErrors("antigravity", "UserPromptSubmit", JSON.stringify(agyPrompt0)), []);

  const agyPrompt1 = runHook("antigravity", {
    hookEventName: "PreInvocation",
    conversationId: "sid-agy-prompt",
    cwd: projA,
    invocationNum: 1,
    lastUserInput: "hello once",
  });
  assert.deepEqual(agyPrompt1, {});

  // 3b. failureOutput for non-PreToolUse events must emit {} (valid protojson / Cursor schema)
  for (const ev of ["PostToolUse", "PreInvocation", "SessionStart"]) {
    const out = failureOutput("antigravity", { hookEventName: ev, cwd: projA }, new Error("boom"));
    assert.equal(out.stdout, "{}");
    const canonicalEv = ev === "PreInvocation" ? "UserPromptSubmit" : ev;
    assert.deepEqual(replyErrors("antigravity", canonicalEv, out.stdout), []);
  }
  for (const ev of ["postToolUse", "beforeSubmitPrompt"]) {
    const out = failureOutput("cursor", { hook_event_name: ev, cwd: projA }, new Error("boom"));
    assert.equal(out.stdout, "{}");
    const canonicalEv = ev === "postToolUse" ? "PostToolUse" : "UserPromptSubmit";
    assert.deepEqual(replyErrors("cursor", canonicalEv, out.stdout), []);
  }

  // Verify PreInvocation invocationNum: 1 did not write a duplicate prompt row
  const ctxAForDb = resolveProject("antigravity", { env, argv: ["--agent", "antigravity"], cwd: projA });
  if (existsSync(ctxAForDb.dbPath)) {
    const db = new DatabaseSync(ctxAForDb.dbPath, { readOnly: true });
    const row = db.prepare("SELECT count(*) AS n FROM events WHERE session_id = ? AND kind = 'prompt'").get("sid-agy-prompt");
    db.close();
    assert.ok(row.n <= 1, `PreInvocation invocationNum > 0 must not duplicate prompt rows (got ${row.n})`);
  }

  // 4. Project isolation & symlink escape containment check (1.0.164+ bypass guard)
  const ctxA = resolveProject("cursor", { env, argv: ["--agent", "cursor"], cwd: projA });
  const ctxB = resolveProject("antigravity", { env, argv: ["--agent", "antigravity"], cwd: projB });
  assert.notEqual(ctxA.projectKey, ctxB.projectKey, "Distinct projects must get distinct SQLite DB keys");
  assert.notEqual(ctxA.dbPath, ctxB.dbPath);

  const secretInB = path.join(projB, "secret.txt");
  writeFileSync(secretInB, "top-secret");
  const escapeLink = path.join(projA, "escape-to-b.txt");
  symlinkSync(secretInB, escapeLink);

  assert.equal(isInside(ctxA.containmentRoot, bigFile), true);
  assert.equal(isInside(ctxA.containmentRoot, secretInB), false, "Cross-project file must fail containment");
  assert.equal(isInside(ctxA.containmentRoot, escapeLink), false, "Symlink escaping project root must fail realpath containment");

  console.log("PASS: cursor + antigravity adapters, CVE-2026-147798 guard, and project containment checks passed.");
} finally {
  rmSync(sandbox, { recursive: true, force: true });
}
