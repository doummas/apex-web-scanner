ipcMain.handle('save-doc', (event, d) => {
  if (new URL(event.senderFrame.url).origin !== APP) return;
  return fs.writeFile(P, d);
});
