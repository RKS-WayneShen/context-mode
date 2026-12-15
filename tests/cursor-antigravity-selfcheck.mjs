// Self-check for Cursor & Antigravity v2.2.20 adapters, CVE-2026-147798 regression guard, and project isolation containment.
// Run with: node tests/cursor-antigravity-selfcheck.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { replyErrors } from "../src/core/ops/hook-shape.ts";
import { isInside } from "../src/core/project/contain.ts";
import { resolveProject } from "../src/core/project/resolve.ts";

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
  writeFileSync(bigFile, bigContent);
  writeFileSync(skillFile, bigContent);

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

  const curBigRead = runHook("cursor", {
    hook_event_name: "preToolUse",
    conversation_id: "sid-cur-1",
    cwd: projA,
    tool_name: "Read",
    tool_input: { path: bigFile },
  });
  assert.equal(curBigRead.permission, "deny");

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

  // 3. SessionStart / Prompt / Stop wire schemas
  const curPrompt = runHook("cursor", {
    hook_event_name: "beforeSubmitPrompt",
    conversation_id: "sid-cur-1",
    cwd: projA,
    prompt: "hello",
  });
  assert.deepEqual(replyErrors("cursor", "UserPromptSubmit", JSON.stringify(curPrompt)), []);

  const agyPrompt = runHook("antigravity", {
    hookEventName: "PreInvocation",
    conversationId: "sid-agy-1",
    cwd: projA,
    lastUserInput: "hello",
  });
  assert.deepEqual(replyErrors("antigravity", "UserPromptSubmit", JSON.stringify(agyPrompt)), []);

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
