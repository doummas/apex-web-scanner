contextBridge.exposeInMainWorld('api', { save: (d) => ipcRenderer.invoke('save-doc', d) });
