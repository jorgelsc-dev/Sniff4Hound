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
  const out = execFileSync("git", ["ls-files", "-z", "--", "*package-lock.json", "*npm-shrinkwrap.json"], { cwd: ROOT });
  return out.toString().split("\0").filter(Boolean).map((name) => path.join(ROOT, name));
}

// Fails closed: only lockfileVersion 2/3 (the `packages` map) is understood,
// and a package entry that should have come from a registry but names no
// `resolved` URL is reported rather than skipped.
export function badEntries(data) {
  if (![2, 3].includes(data && data.lockfileVersion) || !data.packages || typeof data.packages !== "object") {
    return [["<lockfile>", `unsupported lockfileVersion ${data && data.lockfileVersion} (need 2 or 3 with "packages")`]];
  }
  const bad = [];
  for (const [name, entry] of Object.entries(data.packages)) {
    if (name === "") continue; // the root project itself
    if (!entry || typeof entry !== "object") {
      bad.push([name, "malformed entry"]);
      continue;
    }
    if (entry.link || entry.inBundle) continue; // workspace links and bundled deps have no tarball
    const resolved = entry.resolved;
    if (!name.includes("node_modules/")) continue; // local workspace folders
    if (!resolved) {
      bad.push([name, "no resolved URL"]);
      continue;
    }
    if (!resolved.startsWith(ALLOWED_PREFIX)) bad.push([name, resolved]);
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
