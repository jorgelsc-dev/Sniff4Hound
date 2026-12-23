"use strict";

// Only the packaged offline page uses this; main.js rejects calls from any
// other document, and the runtime console never needs it.
const { contextBridge, ipcRenderer } = require("electron");

// The runtime console (https:) gets no bridge at all.
if (location.protocol === "file:") {
  contextBridge.exposeInMainWorld("sniff4houndShell", {
    retry: () => ipcRenderer.invoke("shell:action", "retry"),
    startService: () => ipcRenderer.invoke("shell:action", "start"),
  });
}
