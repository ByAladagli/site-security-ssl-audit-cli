import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { evaluateHeaders, auditUrl } from "../dist/audit.js";

test("evaluateHeaders scores hardened configuration at 100 (A+)", () => {
  const res = evaluateHeaders(
    {
      "strict-transport-security": "max-age=31536000; includeSubDomains",
      "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "referrer-policy": "strict-origin-when-cross-origin",
      "permissions-policy": "camera=(), microphone=()",
    },
    true,
    85,
  );
  assert.equal(res.score, 100);
  assert.equal(res.grade, "A+");
});

test("evaluateHeaders penalizes missing headers and X-Powered-By leak", () => {
  const res = evaluateHeaders({ "x-powered-by": "Express" }, false, null);
  // 5 (cookie_flags when none set) + 5 (cors_policy when not wildcard+creds) = 10
  assert.equal(res.score, 10);
  assert.equal(res.grade, "D");

  const badCorsAndCookie = evaluateHeaders(
    {
      "access-control-allow-origin": "*",
      "access-control-allow-credentials": "true",
      "set-cookie": "sid=abc; Path=/",
    },
    true,
    80,
  );
  const cookieCheck = badCorsAndCookie.checks.find((c) => c.key === "cookie_flags");
  const corsCheck = badCorsAndCookie.checks.find((c) => c.key === "cors_policy");
  assert.equal(cookieCheck?.ok, false);
  assert.equal(corsCheck?.ok, false);
});

test("auditUrl scans a live local HTTP server accurately", async () => {
  const srv = createServer((_req, res) => {
    res.writeHead(200, {
      "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "strict-origin",
      "Permissions-Policy": "camera=()",
    });
    res.end("ok");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const addr = srv.address() as { port: number };
  try {
    const report = await auditUrl(`http://127.0.0.1:${addr.port}`);
    assert.equal(report.statusCode, 200);
    // 15 (csp) + 10 (clickjacking) + 10 (nosniff) + 10 (referrer) + 10 (permissions/no leak) + 5 (cookie) + 5 (cors) = 65
    assert.equal(report.score, 65);
    assert.equal(report.grade, "C");
  } finally {
    await new Promise<void>((r) => srv.close(() => r()));
  }
});
