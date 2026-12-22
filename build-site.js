"use strict";

const fs = require("node:fs");
const path = require("node:path");

const outputDirectory = path.join(__dirname, "dist");
const websiteFiles = ["index.html", "styles.css", "theme.css", "app.js", "engine.js"];

fs.rmSync(outputDirectory, { recursive: true, force: true });
fs.mkdirSync(outputDirectory, { recursive: true });

for (const file of websiteFiles) {
  fs.copyFileSync(path.join(__dirname, file), path.join(outputDirectory, file));
}
