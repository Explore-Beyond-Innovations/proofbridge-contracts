#!/usr/bin/env node
// Fails unless Slither's high and medium findings in src/ are exactly slither-baseline.json, matched by check and
// function with a count: one more, one fewer or one gone all fail, so the list has no slack to hide a new one.
// Also fails when a function's re-entry guard differs from reentrancy-guards.json, and on any slither-disable in src/.
// Slither 0.11.6 drops a few findings on some runs (about 1 run in 6 here), so it takes several reports and unions them.
// Run from evm after the two commands in the EVM Static Analysis job.
import fs from "fs";
import path from "path";

const reports = process.argv.slice(2);
if (!reports.length) reports.push("slither.json");
// The retired UltraHonk verifier: Slither 0.11.6 crashes on it, and no live contract uses it.
const SKIPPED = new Set(["src/Verifier.sol"]);
const fail = (msg) => {
  console.error(`slither-gate: ${msg}`);
  process.exitCode = 1;
};
const ours = (file) => file?.startsWith("src/");

const built = new Set();
const guarded = new Set();
for (const f of fs.readdirSync("out/build-info")) {
  const { input, output } = JSON.parse(fs.readFileSync(path.join("out/build-info", f), "utf8"));
  for (const s of Object.keys(input.sources)) built.add(s);
  for (const [file, { ast }] of Object.entries(output?.sources ?? {})) {
    if (!ours(file)) continue;
    for (const c of ast.nodes.filter((n) => n.nodeType === "ContractDefinition")) {
      for (const fn of c.nodes.filter((n) => n.nodeType === "FunctionDefinition")) {
        if (fn.modifiers.some((m) => m.modifierName.name === "nonReentrant")) guarded.add(`${c.name}.${fn.name}`);
      }
    }
  }
}
for (const f of fs.readdirSync("src", { recursive: true })) {
  const src = path.posix.join("src", f);
  if (!src.endsWith(".sol")) continue;
  if (!SKIPPED.has(src) && !built.has(src)) fail(`${src} was not analysed`);
  // A disable comment drops a finding before it reaches the baseline, with no reason on record.
  if (fs.readFileSync(src, "utf8").includes("slither-disable")) fail(`${src}: slither-disable; accept it in the baseline`);
}

// Slither reports the same with or without a function's guard, so the guards are pinned here.
const guards = new Set(JSON.parse(fs.readFileSync("test/reentrancy-guards.json", "utf8")));
for (const g of guards) if (!guarded.has(g)) fail(`${g} lost nonReentrant, or is gone: restore it or remove it from the list`);
for (const g of guarded) if (!guards.has(g)) fail(`${g} is nonReentrant and not in reentrancy-guards.json: add it`);

const detectors = new Map();
for (const report of reports) {
  const { success, error, results } = JSON.parse(fs.readFileSync(report, "utf8"));
  if (!success) {
    console.error(`slither-gate: slither failed: ${error}`);
    process.exit(2);
  }
  for (const r of results.detectors ?? []) detectors.set(r.id, r);
}

const nameOf = (e) => {
  const parent = e.type_specific_fields?.parent;
  return parent && parent.type !== "file" ? `${nameOf(parent)}.${e.name}` : e.name;
};
const found = new Map();
for (const r of detectors.values()) {
  if (r.impact !== "High" && r.impact !== "Medium") continue;
  // Paths are filtered here, not by --filter-paths, which drops a src/ finding that also names a library.
  const own = r.elements.find((e) => ours(e.source_mapping?.filename_relative));
  if (!own) continue;
  const key = `${r.check} ${nameOf(own)}`;
  found.set(key, [...(found.get(key) ?? []), `${r.impact}: ${r.description.trim()}`]);
}

const baseline = JSON.parse(fs.readFileSync("test/slither-baseline.json", "utf8"));
const allowed = new Map(baseline.map((b) => [b.finding, b]));
if (allowed.size !== baseline.length) fail("a finding is listed twice");
for (const b of baseline) if (!b.why) fail(`${b.finding} has no reason`);
for (const [key, hits] of found) {
  const max = allowed.get(key)?.count ?? 0;
  if (hits.length > max) fail(`${key}: ${hits.length} found, ${max} accepted\n${hits.join("\n")}`);
  if (hits.length < max) fail(`${key}: ${hits.length} found, ${max} accepted: lower the count`);
}
for (const key of allowed.keys()) if (!found.has(key)) fail(`no longer reported, remove it: ${key}`);
if (!process.exitCode) console.log(`slither-gate: ${found.size} accepted findings, ${guards.size} guards, nothing new`);
