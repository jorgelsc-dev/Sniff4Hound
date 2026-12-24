"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const runtime = require("../lib/runtime");

test("parses /etc/default style files", () => {
  const env = runtime.parseEnvFile('# c\nSNIFF4HOUND_PORT=45999\nexport SNIFF4HOUND_HOST="127.0.0.1"\nbad line\n');
  assert.deepEqual(env, { SNIFF4HOUND_PORT: "45999", SNIFF4HOUND_HOST: "127.0.0.1" });
});

test("settings fall back to loopback and the default port", () => {
  const s = runtime.resolveSettings({}, "SNIFF4HOUND_HOST=0.0.0.0\nSNIFF4HOUND_PORT=99999\n");
  assert.equal(s.origin, "https://127.0.0.1:45678");
  assert.equal(s.caPath, "/var/lib/sniff4hound/tls/ca.pem");
  const v6 = runtime.resolveSettings({ SNIFF4HOUND_HOST: "::1", SNIFF4HOUND_PORT: "8443" }, "");
  assert.equal(v6.origin, "https://[::1]:8443");
});

test("only the exact runtime origin counts", () => {
  const origin = "https://127.0.0.1:45678";
  assert.ok(runtime.isRuntimeUrl("https://127.0.0.1:45678/#/soc", origin));
  assert.ok(!runtime.isRuntimeUrl("https://127.0.0.1:45679/", origin));
  assert.ok(!runtime.isRuntimeUrl("http://127.0.0.1:45678/", origin));
  assert.ok(!runtime.isRuntimeUrl("https://user:pw@127.0.0.1:45678/", origin));
  assert.ok(!runtime.isRuntimeUrl("not a url", origin));
});

test("security code must have the runtime's format", () => {
  const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "s4h-shell-"));
  const file = path.join(dir, "code");
  fs.writeFileSync(file, "Ab3dEf7h\n");
  assert.equal(runtime.readSecurityCode(file), "Ab3dEf7h");
  fs.writeFileSync(file, "x; rm -rf\n");
  assert.equal(runtime.readSecurityCode(file), null);
  assert.equal(runtime.readSecurityCode(path.join(dir, "missing")), null);
  fs.rmSync(dir, { recursive: true });
});

test("offline page CSP hash matches its inline script", () => {
  const html = fs.readFileSync(path.join(__dirname, "..", "offline.html"), "utf8");
  // offline.html is our own file with exactly one inline script; plain
  // string offsets, not an HTML parser, are enough to hash its body.
  const open = "<script>";
  const start = html.indexOf(open) + open.length;
  const script = html.slice(start, html.indexOf("</script>", start));
  assert.ok(start > open.length - 1 && script.length > 0);
  const digest = crypto.createHash("sha256").update(script).digest("base64");
  assert.ok(html.includes(`'sha256-${digest}'`));
});

// Real certificates from the Rust runtime, when a fixture dir is provided.
const fixture = process.env.SNIFF4HOUND_SHELL_TLS_FIXTURE;
test("pins the runtime CA", { skip: !fixture }, () => {
  const ca = runtime.loadCa(path.join(fixture, "ca.pem"));
  const leaf = fs.readFileSync(path.join(fixture, "leaf.pem"), "utf8");
  assert.ok(ca);
  assert.ok(runtime.verifyLeaf(leaf, ca, "127.0.0.1"));
  assert.ok(runtime.verifyLeaf(leaf, ca, "localhost"));
  assert.ok(!runtime.verifyLeaf(leaf, ca, "example.com"));
  assert.ok(!runtime.verifyLeaf(leaf, null, "127.0.0.1"));
});

function fakeSocket(dir, reply) {
  const net = require("node:net");
  const socketPath = path.join(dir, "local.sock");
  const seen = [];
  const server = net.createServer((conn) => {
    conn.setEncoding("utf8");
    conn.once("data", (line) => {
      seen.push(line);
      conn.end(`${JSON.stringify(reply)}\n`);
    });
  });
  return new Promise((resolve) => server.listen(socketPath, () => resolve({ server, socketPath, seen })));
}

test("asks the local socket for the code before the file", async () => {
  const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "s4h-sock-"));
  const { server, socketPath, seen } = await fakeSocket(dir, { status: "ok", require_auth: true, code: "Zz9yXw8v" });
  try {
    const result = await runtime.obtainSecurityCode({ socketPath, codePath: path.join(dir, "missing") });
    assert.deepEqual(result, { code: "Zz9yXw8v", problem: "" });
    assert.deepEqual(seen, ["code\n"]);
  } finally {
    server.close();
  }
});

test("a refused user is told why; a missing socket falls back to the file", async () => {
  const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "s4h-sock-"));
  const { server, socketPath } = await fakeSocket(dir, { status: "error", code: "forbidden", message: "no" });
  try {
    const refused = await runtime.obtainSecurityCode({ socketPath, codePath: path.join(dir, "missing") });
    assert.deepEqual(refused, { code: null, problem: "forbidden" });
  } finally {
    server.close();
  }
  const file = path.join(dir, "security-code");
  fs.writeFileSync(file, "Ab3dEf7h\n");
  const fromFile = await runtime.obtainSecurityCode({ socketPath: path.join(dir, "nope.sock"), codePath: file });
  assert.deepEqual(fromFile, { code: "Ab3dEf7h", problem: "" });
  const none = await runtime.obtainSecurityCode({ socketPath: path.join(dir, "nope.sock"), codePath: path.join(dir, "x") });
  assert.deepEqual(none, { code: null, problem: "unavailable" });
  assert.equal(runtime.resolveSettings({}, "").socketPath, "/run/sniff4hound/local.sock");
});
