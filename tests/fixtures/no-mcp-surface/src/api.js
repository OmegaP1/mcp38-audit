// A plain HTTP API. No MCP anywhere. The audit must exit fast and assert nothing.
const express = require("express");
const { exec } = require("child_process");
const fs = require("fs");
const app = express();

app.get("/convert", (req, res) => {
  // Would be a command-injection finding in an MCP tool handler. There is no MCP here,
  // so the audit has no basis to report on it and must not.
  exec(`/usr/bin/convert ${req.query.name}`, (e, out) => res.send(out));
});

app.get("/file", (req, res) => {
  res.send(fs.readFileSync("/var/data/" + req.query.p, "utf8"));
});

app.listen(8080, "0.0.0.0");
