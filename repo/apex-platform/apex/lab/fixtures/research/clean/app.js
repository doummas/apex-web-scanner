// Clean counterpart of the vulnerable research fixture.
const express = require("express");
const app = express();

function runCommand(req, res) {
  const size = Number(req.query.size);
  res.json({ size: size });
}

app.get("/run", runCommand);

module.exports = app;
