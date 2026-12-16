#!/usr/bin/env node
// Fails on any high or medium Slither finding that isn't in slither-baseline.json. Findings are matched by check and
// function, with a count, so moving a line changes nothing but a second finding in the same function still fails.
// Run from evm after the two commands in the EVM Static Analysis job.
import fs from "fs";
import path from "path";

const [report = "slither.json"] = process.argv.slice(2);
// The retired UltraHonk verifier: Slither 0.11.6 crashes on it, and no live contract uses it.
const SKIPPED = new Set(["src/Verifier.sol"]);
const fail = (msg) => {
  console.error(`slither-gate: ${msg}`);
  process.exitCode = 1;
};

const built = new Set();
for (const f of fs.readdirSync("out/build-info")) {
  const { input } = JSON.parse(fs.readFileSync(path.join("out/build-info", f), "utf8"));
  for (const s of Object.keys(input.sources)) built.add(s);
}
for (const f of fs.readdirSync("src", { recursive: true })) {
  const src = path.posix.join("src", f);
  if (src.endsWith(".sol") && !SKIPPED.has(src) && !built.has(src)) fail(`${src} was not analysed`);
}

const { success, error, results } = JSON.parse(fs.readFileSync(report, "utf8"));
if (!success) {
  console.error(`slither-gate: slither failed: ${error}`);
  process.exit(2);
}

const nameOf = (e) => {
  const parent = e.type_specific_fields?.parent;
  return parent && parent.type !== "file" ? `${nameOf(parent)}.${e.name}` : e.name;
};
const found = new Map();
for (const r of results.detectors ?? []) {
  if (r.impact !== "High" && r.impact !== "Medium") continue;
  const key = `${r.check} ${nameOf(r.elements[0])}`;
  found.set(key, [...(found.get(key) ?? []), `${r.impact}: ${r.description.trim()}`]);
}

const baseline = JSON.parse(fs.readFileSync("test/slither-baseline.json", "utf8"));
const allowed = new Map(baseline.map((b) => [b.finding, b]));
for (const b of baseline) if (!b.why) fail(`${b.finding} has no reason`);
for (const [key, hits] of found) {
  const max = allowed.get(key)?.count ?? 0;
  if (hits.length > max) fail(`${key}: ${hits.length} found, ${max} accepted\n${hits.join("\n")}`);
}
for (const key of allowed.keys()) if (!found.has(key)) console.log(`slither-gate: no longer reported, remove it: ${key}`);
if (!process.exitCode) console.log(`slither-gate: ${found.size} accepted findings, nothing new`);
