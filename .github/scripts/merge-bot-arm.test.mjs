// merge-bot-arm.sh against a stand-in `gh` that keeps PR #7 as a JSON file and
// rewrites it the way GitHub does. The failure that matters is a PR left with
// auto-merge OFF: the script switches a person's arming off before it arms as
// the App, so every exit after that point must leave the PR armed or go red.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT = join(
  dirname(fileURLToPath(import.meta.url)),
  "merge-bot-arm.sh",
);
const BOT = "merge-bot[bot]";

const scratched = [];
process.on("exit", () => {
  for (const dir of scratched) rmSync(dir, { recursive: true, force: true });
});

// A stub because GitHub's merge API needs a live repository and a write-scoped
// App token. It refuses every call the script is not expected to make.
const GH_STUB = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const here = __dirname;
const worldFile = path.join(here, "world.json");
const world = JSON.parse(fs.readFileSync(worldFile, "utf8"));
const args = process.argv.slice(2);
fs.appendFileSync(path.join(here, "calls.jsonl"), JSON.stringify(args) + "\\n");
const save = () => fs.writeFileSync(worldFile, JSON.stringify(world));
const die = (msg) => {
  process.stderr.write(msg + "\\n");
  process.exit(1);
};
const REPO_FIELDS = "mergeCommitAllowed,squashMergeAllowed,rebaseMergeAllowed";
const is = (...want) =>
  args.length === want.length && want.every((w, i) => args[i] === w);

if (args[0] === "api" && args.length === 2) {
  const p = args[1];
  if (p === "repos/o/r/pulls/7") {
    console.log(JSON.stringify(world.pr));
  } else if (p.startsWith("repos/o/r/collaborators/") && p.endsWith("/permission")) {
    console.log(JSON.stringify({ permission: world.permissions[p.split("/")[4]] }));
  } else {
    die("fake gh: unmodelled path " + p);
  }
} else if (is("repo", "view", "o/r", "--json", REPO_FIELDS)) {
  console.log(JSON.stringify(world.repo));
} else if (is("pr", "view", "7", "--json", "isInMergeQueue", "--jq", ".isInMergeQueue")) {
  console.log(world.pr.queued ? "true" : "false");
} else if (is("pr", "merge", "7", "--disable-auto")) {
  if (world.refuse === "disable") die("fake gh: Resource not accessible by integration");
  world.pr.auto_merge = null;
  save();
} else if (
  args.slice(0, 4).join(" ") === "pr merge 7 --auto" &&
  ["--merge", "--squash", "--rebase"].includes(args[4])
) {
  if (world.refuse === "arm") die("fake gh: Resource not accessible by integration");
  if (world.clean) {
    Object.assign(world.pr, { state: "closed", merged: true });
  } else if (world.queue) {
    Object.assign(world.pr, { auto_merge: null, queued: true });
  } else {
    world.pr.auto_merge = {
      enabled_by: { login: "${BOT}" },
      merge_method: args[4].slice(2),
    };
  }
  save();
} else {
  die("fake gh: unmodelled call " + JSON.stringify(args));
}
`;

const allowed = ({ merge = false, squash = false, rebase = false } = {}) => ({
  mergeCommitAllowed: merge,
  squashMergeAllowed: squash,
  rebaseMergeAllowed: rebase,
});

const armed = (login, method = "squash", title = null, message = null) => ({
  enabled_by: { login },
  merge_method: method,
  commit_title: title,
  commit_message: message,
});

/** Run the script against fake PR #7. Returns the result, `gh pr merge` args, and the PR. */
const run = (
  action,
  {
    autoMerge = null,
    state = "open",
    refuse = null,
    clean = false,
    queue = false,
    queued = false,
    repo = allowed({ merge: true, squash: true, rebase: true }),
    sender = "owner",
  } = {},
) => {
  const dir = mkdtempSync(join(tmpdir(), "merge-bot-arm-"));
  scratched.push(dir);
  const world = {
    pr: { state, merged: false, auto_merge: autoMerge, queued },
    repo,
    permissions: {
      owner: "admin",
      writer: "write",
      triager: "read",
      outsider: "none",
    },
    refuse,
    clean,
    queue,
  };
  writeFileSync(join(dir, "world.json"), JSON.stringify(world));
  writeFileSync(join(dir, "gh"), GH_STUB);
  chmodSync(join(dir, "gh"), 0o755);
  const res = spawnSync("bash", [SCRIPT], {
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: `${dir}:${process.env.PATH}`,
      GH_TOKEN: "x",
      GH_REPO: "o/r",
      PR_NUMBER: "7",
      BOT_LOGIN: BOT,
      EVENT_ACTION: action,
      SENDER: sender,
    },
  });
  const calls = readFileSync(join(dir, "calls.jsonl"), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
  const merges = calls
    .filter((c) => c[0] === "pr" && c[1] === "merge")
    .map((c) => c.slice(3));
  const pr = JSON.parse(readFileSync(join(dir, "world.json"), "utf8")).pr;
  return { res, merges, pr };
};

const output = ({ res }) => `${res.stdout}${res.stderr}`;

for (const [title, message, extra] of [
  ["feat: x (#7)", "body", ["--subject", "feat: x (#7)", "--body", "body"]],
  ["feat: x (#7)", null, ["--subject", "feat: x (#7)"]],
  [null, "body", ["--body", "body"]],
  // A cleared body is a choice, and differs from GitHub's default body.
  ["feat: x (#7)", "", ["--subject", "feat: x (#7)", "--body", ""]],
  [null, null, []],
]) {
  test(`a person's arming is taken over with their choices (title ${JSON.stringify(title)}, body ${JSON.stringify(message)})`, () => {
    const out = run("auto_merge_enabled", {
      autoMerge: armed("alice", "squash", title, message),
    });
    assert.equal(out.res.status, 0, output(out));
    assert.deepEqual(out.merges, [
      ["--disable-auto"],
      ["--auto", "--squash", ...extra],
    ]);
    assert.equal(out.pr.auto_merge.enabled_by.login, BOT);
  });
}

for (const [name, action, autoMerge, state] of [
  // The App's own arming is left alone, or the two events would loop.
  [
    "the App's own arming (auto_merge_enabled)",
    "auto_merge_enabled",
    armed(BOT),
    "open",
  ],
  ["the App's own arming (labeled)", "labeled", armed(BOT), "open"],
  [
    "an arming a person switched off before the job started",
    "auto_merge_enabled",
    null,
    "open",
  ],
  [
    "a PR that closed before the job started",
    "auto_merge_enabled",
    armed("alice"),
    "closed",
  ],
]) {
  test(`nothing to arm touches nothing: ${name}`, () => {
    const out = run(action, { autoMerge, state });
    assert.equal(out.res.status, 0, output(out));
    assert.deepEqual(out.merges, []);
    assert.deepEqual(out.pr.auto_merge, autoMerge);
  });
}

for (const [repo, flag] of [
  [allowed({ merge: true, squash: true, rebase: true }), "--merge"],
  [allowed({ squash: true, rebase: true }), "--squash"],
  [allowed({ rebase: true }), "--rebase"],
]) {
  test(`the label arms an unarmed PR with ${flag} when the repo allows it`, () => {
    const out = run("labeled", { repo, sender: "writer" });
    assert.equal(out.res.status, 0, output(out));
    assert.deepEqual(out.merges, [["--auto", flag]]);
    assert.equal(out.pr.auto_merge.enabled_by.login, BOT);
  });
}

for (const [name, repo] of [
  ["no method is allowed", allowed()],
  ["the repo settings are unreadable", {}],
]) {
  test(`the label arms nothing when ${name}`, () => {
    const out = run("labeled", { repo });
    assert.notEqual(out.res.status, 0);
    assert.deepEqual(out.merges, []);
    assert.equal(out.pr.auto_merge, null);
    assert.match(out.res.stderr, /the repository allows no merge method/);
  });
}

for (const [sender, access] of [
  ["triager", "read"],
  ["outsider", "none"],
]) {
  test(`a label from a sender with '${access}' access arms nothing`, () => {
    const out = run("labeled", { sender });
    assert.equal(out.res.status, 1);
    assert.deepEqual(out.merges, []);
    assert.equal(out.pr.auto_merge, null);
    assert.ok(
      out.res.stdout.includes(`${sender} has '${access}' access`),
      output(out),
    );
  });
}

test("any label sender may hand over what a person already armed", () => {
  const out = run("labeled", {
    autoMerge: armed("alice", "rebase"),
    sender: "triager",
  });
  assert.equal(out.res.status, 0, output(out));
  assert.deepEqual(out.merges, [["--disable-auto"], ["--auto", "--rebase"]]);
});

test("a PR that merges at once counts as landed", () => {
  const out = run("labeled", { clean: true });
  assert.equal(out.res.status, 0, output(out));
  assert.deepEqual(out.merges, [["--auto", "--merge"]]);
  assert.equal(out.pr.merged, true);
});

test("a refused disable leaves the person's arming in place", () => {
  const before = armed("alice");
  const out = run("auto_merge_enabled", {
    autoMerge: before,
    refuse: "disable",
  });
  assert.equal(out.res.status, 1);
  assert.deepEqual(out.merges, [["--disable-auto"]]);
  assert.deepEqual(out.pr.auto_merge, before);
});

test("a refused re-arm goes red and says auto-merge is off", () => {
  const out = run("auto_merge_enabled", {
    autoMerge: armed("alice"),
    refuse: "arm",
  });
  assert.equal(out.res.status, 1);
  assert.deepEqual(out.merges, [["--disable-auto"], ["--auto", "--squash"]]);
  assert.equal(out.pr.auto_merge, null);
  assert.ok(
    out.res.stdout.includes("alice had armed its auto-merge, which is now OFF"),
    output(out),
  );
});

test("a refused arm from scratch does not claim auto-merge was switched off", () => {
  const out = run("labeled", { refuse: "arm" });
  assert.equal(out.res.status, 1);
  assert.deepEqual(out.merges, [["--auto", "--merge"]]);
  assert.ok(!out.res.stdout.includes("now OFF"), output(out));
});

test("a PR the merge queue takes in counts as landing", () => {
  const out = run("labeled", { queue: true });
  assert.equal(out.res.status, 0, output(out));
  assert.deepEqual(out.merges, [["--auto", "--merge"]]);
  assert.equal(out.pr.auto_merge, null);
  assert.ok(out.res.stdout.includes("is in the merge queue"), output(out));
});

test("a queue entry from before the run does not count when the arm is refused", () => {
  const out = run("labeled", { queued: true, refuse: "arm" });
  assert.equal(out.res.status, 1, output(out));
  assert.deepEqual(out.merges, [["--auto", "--merge"]]);
  assert.ok(!out.res.stdout.includes("is in the merge queue"), output(out));
});
