#!/usr/bin/env node
import { auditUrl } from "./audit.js";

const args = process.argv.slice(2);
const target = args.find((a) => !a.startsWith("--"));
if (!target) {
  console.error("Usage: site-audit <https://example.com> [--format json|table|markdown] [--min-score 80]");
  process.exit(1);
}

const fmtIdx = args.indexOf("--format");
const format = fmtIdx !== -1 ? args[fmtIdx + 1] : "json";
const minIdx = args.indexOf("--min-score");
const minScore = minIdx !== -1 ? Number(args[minIdx + 1]) : 0;

const report = await auditUrl(target);

if (format === "markdown") {
  console.log(`## Security Audit: ${report.target}`);
  console.log(`**Score:** ${report.score}/100 (**${report.grade}**) | **HTTP:** ${report.statusCode} | **SSL Days:** ${report.sslDaysRemaining ?? "N/A"}\n`);
  console.log("| Check | Status | Points | Value |");
  console.log("| :--- | :--- | :--- | :--- |");
  for (const c of report.checks) {
    console.log(`| ${c.key} | ${c.ok ? "PASS" : "FAIL"} | ${c.points}/${c.maxPoints} | ${c.value} |`);
  }
} else if (format === "table") {
  console.log(`\nTarget: ${report.target} | Score: ${report.score}/100 (${report.grade}) | SSL: ${report.sslDaysRemaining ?? "N/A"}d\n`);
  console.table(report.checks.map((c) => ({ Check: c.key, OK: c.ok, Score: `${c.points}/${c.maxPoints}`, Value: c.value })));
} else {
  console.log(JSON.stringify(report, null, 2));
}

if (Number.isFinite(minScore) && minScore > 0 && report.score < minScore) {
  console.error(`Security gate failed: ${report.score} < --min-score ${minScore}`);
  process.exit(2);
}
