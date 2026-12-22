"use strict";

// Where the local Rust runtime lives and how to trust and authenticate to it.
// Pure functions only (no Electron), so `node --test` covers them.

const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");

const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 45678;
const DATA_DIR = "/var/lib/sniff4hound";
const DEFAULTS_FILE = "/etc/default/sniff4hound";
const CODE_PATTERN = /^[A-Za-z0-9]{8}$/;

// KEY=VALUE lines as written for systemd's EnvironmentFile (quotes optional).
function parseEnvFile(text) {
  const out = {};
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const match = /^(?:export\s+)?([A-Z0-9_]+)=(.*)$/.exec(line);
    if (!match) continue;
    out[match[1]] = match[2].trim().replace(/^(['"])(.*)\1$/, "$2");
  }
  return out;
}

function readText(path) {
  try {
    return fs.readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

// Desktop settings: environment first, then /etc/default/sniff4hound.
function resolveSettings(env = process.env, defaultsText = readText(DEFAULTS_FILE)) {
  const file = parseEnvFile(defaultsText);
  const pick = (name) => String(env[name] || file[name] || "").trim();
  let host = pick("SNIFF4HOUND_HOST") || DEFAULT_HOST;
  // A wildcard bind is still reached over loopback from this machine.
  if (host === "0.0.0.0" || host === "::" || host === "localhost") host = DEFAULT_HOST;
  if (!net.isIP(host)) host = DEFAULT_HOST;
  const parsed = Number.parseInt(pick("SNIFF4HOUND_PORT"), 10);
  const port = Number.isInteger(parsed) && parsed > 0 && parsed < 65536 ? parsed : DEFAULT_PORT;
  const dataDir = pick("SNIFF4HOUND_DATA_DIR") || DATA_DIR;
  const shownHost = net.isIPv6(host) ? `[${host}]` : host;
  return {
    host,
    port,
    origin: `https://${shownHost}:${port}`,
    caPath: `${dataDir}/tls/ca.pem`,
    codePath: `${dataDir}/security-code`,
  };
}

function isRuntimeUrl(value, origin) {
  try {
    const url = new URL(String(value));
    return url.origin === origin && !url.username && !url.password;
  } catch {
    return false;
  }
}

function loadCa(caPath) {
  const pem = readText(caPath);
  if (!pem) return null;
  try {
    const ca = new crypto.X509Certificate(pem);
    return ca.ca ? ca : null;
  } catch {
    return null;
  }
}

// Accepts the runtime's leaf only if the pinned local CA signed it, it is in
// its validity window and it names the host the window connects to.
function verifyLeaf(leafPem, ca, host, now = Date.now()) {
  if (!ca || !leafPem) return false;
  let leaf;
  try {
    leaf = new crypto.X509Certificate(leafPem);
  } catch {
    return false;
  }
  if (!leaf.checkIssued(ca) || !leaf.verify(ca.publicKey)) return false;
  if (now < Date.parse(leaf.validFrom) || now > Date.parse(leaf.validTo)) return false;
  const bare = String(host).replace(/^\[|\]$/g, "");
  return net.isIP(bare) ? leaf.checkIP(bare) !== undefined : leaf.checkHost(bare) !== undefined;
}

function readSecurityCode(codePath) {
  const text = readText(codePath);
  const code = text ? text.trim() : "";
  return CODE_PATTERN.test(code) ? code : null;
}

module.exports = {
  DEFAULT_PORT,
  isRuntimeUrl,
  loadCa,
  parseEnvFile,
  readSecurityCode,
  resolveSettings,
  verifyLeaf,
};
