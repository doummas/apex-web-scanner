// INTENTIONALLY VULNERABLE research fixture. Local laboratory use only.
const express = require("express");
const { exec } = require("child_process");
const app = express();

function runCommand(req, res) {
  const command = req.query.cmd;
  exec("convert " + command, (err, stdout) => res.send(stdout));
}

app.get("/run", runCommand);

module.exports = app;
