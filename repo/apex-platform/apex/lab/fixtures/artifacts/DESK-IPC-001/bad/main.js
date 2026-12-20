ipcMain.handle('run', (event, cmd) => {
  return child_process.exec(cmd);
});
