const w = new BrowserWindow({webPreferences: {nodeIntegration: true, contextIsolation: false, webSecurity: false}});
w.loadURL('http://remote.example.net/');
function open(u){ shell.openExternal(u); }
