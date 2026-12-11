// Fails when Solidity coverage drops below the threshold (default 95%).
const fs = require("fs");
const path = require("path");

const min = Number(process.env.COVERAGE_MIN || 95);
const summary = JSON.parse(
  fs.readFileSync(path.join(__dirname, "..", "coverage", "coverage-summary.json"), "utf8"),
);
let ok = true;
for (const key of ["lines", "branches", "functions", "statements"]) {
  const pct = summary.total[key].pct;
  console.log(`${key}: ${pct}%`);
  if (pct < min) ok = false;
}
if (!ok) {
  console.error(`Coverage below ${min}%`);
  process.exit(1);
}
