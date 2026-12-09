#!/usr/bin/env node
import { auditUrl } from "./audit.js";

const target = process.argv[2];
if (!target) {
  console.error("Usage: site-audit <https://example.com>");
  process.exit(1);
}

const report = await auditUrl(target);
console.log(JSON.stringify(report, null, 2));
