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
// The service's control socket (RuntimeDirectory=sniff4hound). It answers
// operators by uid, read from /etc/group on each connection, so it works
// right after install.sh adds the user, before they log in again.
const LOCAL_SOCKET = "/run/sniff4hound/local.sock";
const LOCAL_TIMEOUT_MS = 3000;
const MAX_REPLY_BYTES = 64 * 1024;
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
    socketPath: pick("SNIFF4HOUND_LOCAL_SOCKET") || LOCAL_SOCKET,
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

// One command to the local socket; resolves with its JSON reply, or null
// when the socket is missing, slow or answers garbage.
function requestLocal(socketPath, command, timeoutMs = LOCAL_TIMEOUT_MS) {
  return new Promise((resolve) => {
    let done = false;
    let text = "";
    const finish = (value) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(value);
    };
    const socket = net.createConnection({ path: socketPath });
    socket.setEncoding("utf8");
    socket.setTimeout(timeoutMs, () => finish(null));
    socket.on("connect", () => socket.write(`${command}\n`));
    socket.on("data", (chunk) => {
      text += chunk;
      if (text.length > MAX_REPLY_BYTES) finish(null);
    });
    socket.on("error", () => finish(null));
    socket.on("end", () => {
      try {
        const reply = JSON.parse(text.trim());
        finish(reply && typeof reply === "object" ? reply : null);
      } catch {
        finish(null);
      }
    });
  });
}

// The code to send for this desktop user: from the socket, else from the
// group-readable file. `problem` is "forbidden" when the service refused
// this user, so the shell can say how to fix it.
async function obtainSecurityCode(settings) {
  const reply = await requestLocal(settings.socketPath, "code");
  if (reply && reply.status === "ok") {
    if (reply.require_auth === false) return { code: null, problem: "" };
    if (CODE_PATTERN.test(String(reply.code || ""))) return { code: reply.code, problem: "" };
  }
  const fromFile = readSecurityCode(settings.codePath);
  if (fromFile) return { code: fromFile, problem: "" };
  return { code: null, problem: reply && reply.code === "forbidden" ? "forbidden" : "unavailable" };
}

module.exports = {
  DEFAULT_PORT,
  isRuntimeUrl,
  loadCa,
  obtainSecurityCode,
  parseEnvFile,
  readSecurityCode,
  requestLocal,
  resolveSettings,
  verifyLeaf,
};
