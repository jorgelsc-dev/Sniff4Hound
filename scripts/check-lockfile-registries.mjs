#!/usr/bin/env node
// Fails when an npm lockfile resolves a package from a non-official registry.
//
// Every package-lock.json tracked in the repository (or the paths given as
// arguments) must resolve from https://registry.npmjs.org/: a lockfile
// generated behind a mirror (e.g. registry.npmmirror.com) still pins every
// tarball to that mirror and ties `npm ci` to it.

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ALLOWED_PREFIX = "https://registry.npmjs.org/";
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function trackedLockfiles() {
  const out = execFileSync("git", ["ls-files", "-z", "--", "*package-lock.json"], { cwd: ROOT });
  return out.toString().split("\0").filter(Boolean).map((name) => path.join(ROOT, name));
}

export function badEntries(data) {
  const bad = [];
  for (const [name, entry] of Object.entries(data.packages || {})) {
    const resolved = entry && typeof entry === "object" ? entry.resolved : null;
    if (!resolved || resolved.startsWith("file:")) continue;
    if (!resolved.startsWith(ALLOWED_PREFIX)) bad.push([name || "<root>", resolved]);
  }
  return bad;
}

function host(url) {
  try {
    return new URL(url).host || url;
  } catch {
    return url;
  }
}

const args = process.argv.slice(2);
const lockfiles = args.length ? args.map((arg) => path.resolve(arg)) : trackedLockfiles();
if (!lockfiles.length) {
  console.log("No package-lock.json files found.");
  process.exit(0);
}
let failed = false;
for (const lockfile of lockfiles) {
  const bad = badEntries(JSON.parse(readFileSync(lockfile, "utf8")));
  const label = path.relative(ROOT, lockfile);
  if (!bad.length) {
    console.log(`ok   ${label}`);
    continue;
  }
  failed = true;
  const hosts = [...new Set(bad.map(([, url]) => host(url)))].sort();
  console.log(`FAIL ${label}: ${bad.length} entries outside ${ALLOWED_PREFIX} (hosts: ${hosts.join(", ")})`);
  for (const [name, url] of bad.slice(0, 10)) console.log(`     ${name}: ${url}`);
  if (bad.length > 10) console.log(`     ... and ${bad.length - 10} more`);
}
if (failed) {
  console.log("Regenerate the lockfile against the official registry (the directory's .npmrc must set registry=https://registry.npmjs.org/).");
  process.exit(1);
}
