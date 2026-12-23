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
const SCHEME = /^[a-z][a-z0-9+.-]*:/i;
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
    const resolved = entry.resolved;
    if (resolved !== undefined && typeof resolved !== "string") {
      bad.push([name, "malformed resolved"]);
      continue;
    }
    // A `resolved` value is always checked, whatever flags the entry carries:
    // registry URLs must use the official registry, and link targets must be
    // relative paths inside the repository, never a URL.
    if (resolved && SCHEME.test(resolved)) {
      if (entry.link || !resolved.startsWith(ALLOWED_PREFIX)) bad.push([name, resolved]);
      continue;
    }
    if (entry.link) continue; // workspace link to a local folder
    if (!name.includes("node_modules/")) continue; // local workspace folders
    if (resolved) {
      bad.push([name, resolved]); // a non-URL resolved under node_modules
      continue;
    }
    // Only a dependency bundled inside another package may lack a tarball URL.
    if (entry.inBundle && name.split("node_modules/").length > 2) continue;
    bad.push([name, "no resolved URL"]);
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
