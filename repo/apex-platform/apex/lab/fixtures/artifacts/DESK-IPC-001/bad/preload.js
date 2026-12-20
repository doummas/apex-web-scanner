contextBridge.exposeInMainWorld('api', { ipcRenderer });
const f = (channel, ...a) => ipcRenderer.invoke(channel, ...a);
