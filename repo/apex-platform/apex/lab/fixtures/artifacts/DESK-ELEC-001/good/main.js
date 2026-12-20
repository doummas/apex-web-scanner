const w = new BrowserWindow({webPreferences: {nodeIntegration: false, contextIsolation: true, sandbox: true, preload: p}});
w.loadURL('https://app.example.net/');
function open(u){ if (!u.startsWith('https://')) return; shell.openExternal(u); }
