"use strict";

// Sniff4Hound desktop shell. It runs as the operator, never as root: the
// capture runtime is the `sniff4hound` systemd service (Rust, wsbuilder),
// and this shell only
//   - puts an icon in the tray/menu with service controls,
//   - opens one locked-down window on the runtime's HTTPS console,
//   - trusts exactly the runtime's local CA (pinned from disk) for that origin,
//   - adds the security code to the runtime's requests, asked from the
//     service's local socket (/run/sniff4hound/local.sock, operators of the
//     `sniff4hound` group), so the console never asks for it here. The
//     group-readable /var/lib/sniff4hound/security-code is the fallback.

const path = require("node:path");
const fs = require("node:fs");
const { execFile } = require("node:child_process");
const { app, BrowserWindow, Menu, Tray, Notification, ipcMain, net, session, shell } = require("electron");
const runtime = require("./lib/runtime");

const SERVICE = "sniff4hound.service";
const ICON = path.join(__dirname, "assets", "icon.png");
const OFFLINE_PAGE = path.join(__dirname, "offline.html");
const HEALTH_INTERVAL_MS = 5000;

const settings = runtime.resolveSettings();
let mainWindow = null;
let tray = null;
let securityCode = null;
let codeProblem = "";
let warnedProblem = "";
let pinnedCa = null;
let serviceState = "desconocido";
let quitting = false;

const debugPort = String(process.env.SNIFF4HOUND_DESKTOP_DEBUG_PORT || "").trim();
if (debugPort && !["0", "false", "off", "no"].includes(debugPort.toLowerCase())) {
  app.commandLine.appendSwitch("remote-debugging-port", debugPort);
  app.commandLine.appendSwitch("remote-debugging-address", "127.0.0.1");
}

function refreshCa() {
  pinnedCa = runtime.loadCa(settings.caPath);
}

async function refreshTrust() {
  refreshCa();
  const result = await runtime.obtainSecurityCode(settings);
  securityCode = result.code;
  codeProblem = result.problem;
}

function notify(body) {
  if (Notification.isSupported()) new Notification({ title: "Sniff4Hound", body, icon: ICON }).show();
}

function systemctl(args) {
  return new Promise((resolve) => {
    execFile("systemctl", args, { timeout: 60000 }, (error, stdout, stderr) => {
      resolve({ ok: !error, out: String(stdout || "").trim(), err: String(stderr || "").trim() });
    });
  });
}

async function controlService(action) {
  // The package's polkit rule lets the `sniff4hound` group manage this one
  // unit; anyone else gets the desktop's normal authentication prompt.
  const result = await systemctl([action, SERVICE]);
  if (!result.ok) notify(`No se pudo ${action === "stop" ? "detener" : "iniciar"} el servicio: ${result.err || "error"}`);
  await updateServiceState();
  if (action !== "stop") setTimeout(() => showConsole(), 1500);
}

async function updateServiceState() {
  const result = await systemctl(["is-active", SERVICE]);
  const next = result.out || "inactive";
  if (next !== serviceState) {
    const started = next === "active" && serviceState !== "active";
    serviceState = next;
    buildTrayMenu();
    // A restart brings a new code.
    if (started) await syncSecurityCode();
  }
  return serviceState;
}

function showWindow() {
  if (!mainWindow) createWindow();
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
}

async function showConsole() {
  await refreshTrust();
  showWindow();
  const state = await updateServiceState();
  // The health probe goes through the same pinned-CA session as the window.
  const problem = !pinnedCa
    ? "ca"
    : !(await runtimeHealthy())
      ? (state === "active" ? "connect" : "service")
      : "";
  if (problem) {
    mainWindow.loadFile(OFFLINE_PAGE, { query: { reason: problem, origin: settings.origin } });
    return;
  }
  if (!securityCode && codeProblem === "forbidden" && warnedProblem !== codeProblem) {
    // The console still works: it asks for the code itself.
    warnedProblem = codeProblem;
    notify("Tu usuario no está en el grupo sniff4hound, así que la consola pedirá el código. Añádelo con: sudo usermod -aG sniff4hound $USER");
  }
  mainWindow.loadURL(`${settings.origin}/`).catch(() => {
    mainWindow.loadFile(OFFLINE_PAGE, { query: { reason: "connect", origin: settings.origin } });
  });
}

async function runtimeHealthy() {
  try {
    const response = await net.fetch(`${settings.origin}/api/health`, { cache: "no-store" });
    return response.ok;
  } catch {
    return false;
  }
}

function buildTrayMenu() {
  if (!tray) return;
  const active = serviceState === "active";
  tray.setToolTip(`Sniff4Hound — servicio ${active ? "activo" : serviceState}`);
  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: "Abrir Sniff4Hound", click: () => showConsole() },
      { type: "separator" },
      { label: `Servicio: ${active ? "activo" : serviceState}`, enabled: false },
      { label: "Iniciar servicio", enabled: !active, click: () => controlService("start") },
      { label: "Reiniciar servicio", enabled: active, click: () => controlService("restart") },
      { label: "Detener servicio", enabled: active, click: () => controlService("stop") },
      { type: "separator" },
      { label: "Documentación", click: () => shell.openExternal("https://sniff4hound.jorgelsc.dev/docs/") },
      { label: "Salir", click: () => { quitting = true; app.quit(); } },
    ]),
  );
}

function isOfflinePage(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "file:" && path.resolve(decodeURIComponent(parsed.pathname)) === OFFLINE_PAGE;
  } catch {
    return false;
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 960,
    minHeight: 600,
    title: "Sniff4Hound",
    icon: ICON,
    show: false,
    autoHideMenuBar: true,
    backgroundColor: "#0b1220",
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
      spellcheck: false,
    },
  });
  mainWindow.once("ready-to-show", () => mainWindow.show());
  // Closing the window keeps the tray; "Salir" quits.
  mainWindow.on("close", (event) => {
    if (!quitting && tray) {
      event.preventDefault();
      mainWindow.hide();
    }
  });
  mainWindow.on("closed", () => { mainWindow = null; });

  const contents = mainWindow.webContents;
  contents.on("will-navigate", (event, url) => {
    if (!runtime.isRuntimeUrl(url, settings.origin) && !isOfflinePage(url)) event.preventDefault();
  });
  contents.on("will-redirect", (event, url) => {
    if (!runtime.isRuntimeUrl(url, settings.origin)) event.preventDefault();
  });
  contents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\//i.test(url) && !runtime.isRuntimeUrl(url, settings.origin)) shell.openExternal(url);
    return { action: "deny" };
  });
  contents.on("will-attach-webview", (event) => event.preventDefault());
}

function installSessionPolicy() {
  const ses = session.defaultSession;
  // Pin the runtime origin to its local CA; everything else keeps Chromium's
  // normal verification.
  ses.setCertificateVerifyProc((request, callback) => {
    const isRuntimeHost = request.hostname === settings.host.replace(/^\[|\]$/g, "") ||
      (request.hostname === "localhost" && settings.host === "127.0.0.1");
    if (!isRuntimeHost) return callback(-3);
    if (!pinnedCa) refreshCa();
    callback(runtime.verifyLeaf(request.certificate.data, pinnedCa, request.hostname) ? 0 : -2);
  });
  ses.webRequest.onBeforeSendHeaders((details, callback) => {
    const headers = details.requestHeaders;
    if (securityCode && runtime.isRuntimeUrl(details.url, settings.origin) &&
        !headers.Authorization && !headers.authorization) {
      headers.Authorization = `Bearer ${securityCode}`;
    }
    callback({ requestHeaders: headers });
  });
  ses.setPermissionRequestHandler((_wc, permission, callback) => {
    callback(permission === "clipboard-sanitized-write" || permission === "notifications");
  });
  ses.setPermissionCheckHandler((_wc, permission) => permission === "clipboard-sanitized-write");
}

// Picks up a new code and reloads an open console that used the old one
// (or none).
async function syncSecurityCode() {
  const before = securityCode;
  await refreshTrust();
  if (securityCode && before !== securityCode && mainWindow && !isOfflinePage(mainWindow.webContents.getURL())) {
    mainWindow.webContents.reload();
  }
}

function watchSecurityCode() {
  // The runtime writes a new code on every start; stat() works even when
  // this user cannot read the file.
  try {
    fs.watchFile(settings.codePath, { interval: 2000 }, () => { syncSecurityCode(); });
  } catch {
    // Missing directory: the offline page explains it.
  }
}

ipcMain.handle("shell:action", (event, action) => {
  if (!mainWindow || event.sender !== mainWindow.webContents || !isOfflinePage(event.senderFrame.url)) return false;
  if (action === "retry") showConsole();
  else if (action === "start") controlService("start");
  else return false;
  return true;
});

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", () => showConsole());
  app.whenReady().then(async () => {
    Menu.setApplicationMenu(null);
    installSessionPolicy();
    await refreshTrust();
    watchSecurityCode();
    try {
      tray = new Tray(ICON);
      tray.on("click", () => showConsole());
    } catch {
      tray = null; // No tray on this desktop: the window behaves normally.
    }
    buildTrayMenu();
    setInterval(updateServiceState, HEALTH_INTERVAL_MS).unref();
    if (!process.argv.includes("--tray")) showConsole();
    else updateServiceState();
  });
  app.on("before-quit", () => { quitting = true; });
  app.on("window-all-closed", () => {
    if (!tray) app.quit();
  });
}
