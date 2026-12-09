import * as tls from "node:tls";

export interface SecurityCheckItem {
  key: string;
  ok: boolean;
  points: number;
  maxPoints: number;
  value: string;
}

export interface AuditReport {
  target: string;
  statusCode: number;
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D";
  sslDaysRemaining: number | null;
  sslIssuer: string | null;
  hasSecurityTxt: boolean;
  httpRedirectsToHttps: boolean | null;
  checks: SecurityCheckItem[];
}

export function evaluateHeaders(
  headers: Record<string, string | undefined>,
  isHttps: boolean,
  sslDaysRemaining: number | null,
  extras?: { setCookieHeader?: string; hasSecurityTxt?: boolean },
): {
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D";
  checks: SecurityCheckItem[];
} {
  const h = (name: string) => headers[name.toLowerCase()];
  const csp = h("content-security-policy") ?? "";
  const hsts = h("strict-transport-security") ?? "";
  const xfo = h("x-frame-options") ?? "";
  const xcto = h("x-content-type-options") ?? "";
  const refPol = h("referrer-policy") ?? "";
  const permPol = h("permissions-policy") ?? "";
  const poweredBy = h("x-powered-by") ?? "";
  const acao = h("access-control-allow-origin") ?? "";
  const acac = h("access-control-allow-credentials") ?? "";
  const setCookie = extras?.setCookieHeader ?? h("set-cookie") ?? "";

  const corsBad = acao.trim() === "*" && acac.trim().toLowerCase() === "true";
  const cookieOk =
    !setCookie ||
    (/httponly/i.test(setCookie) && /samesite=/i.test(setCookie) && (!isHttps || /secure/i.test(setCookie)));

  const checks: SecurityCheckItem[] = [
    {
      key: "https_tls",
      ok: isHttps && (sslDaysRemaining === null || sslDaysRemaining > 7),
      points: isHttps && (sslDaysRemaining === null || sslDaysRemaining > 7) ? 20 : 0,
      maxPoints: 20,
      value: isHttps ? (sslDaysRemaining !== null ? `TLS (${sslDaysRemaining}d)` : "HTTPS") : "HTTP only",
    },
    {
      key: "hsts",
      ok: /max-age=\d+/i.test(hsts),
      points: /max-age=\d+/i.test(hsts) ? 15 : 0,
      maxPoints: 15,
      value: hsts || "Missing",
    },
    {
      key: "csp",
      ok: csp.length >= 12 && !/default-src\s+\*/i.test(csp),
      points: csp.length >= 12 && !/default-src\s+\*/i.test(csp) ? 15 : 0,
      maxPoints: 15,
      value: csp ? `${csp.slice(0, 48)}...` : "Missing",
    },
    {
      key: "clickjacking",
      ok: /^(DENY|SAMEORIGIN)$/i.test(xfo.trim()) || /frame-ancestors/i.test(csp),
      points: /^(DENY|SAMEORIGIN)$/i.test(xfo.trim()) || /frame-ancestors/i.test(csp) ? 10 : 0,
      maxPoints: 10,
      value: xfo || (/frame-ancestors/i.test(csp) ? "CSP frame-ancestors" : "Missing"),
    },
    {
      key: "nosniff",
      ok: xcto.trim().toLowerCase() === "nosniff",
      points: xcto.trim().toLowerCase() === "nosniff" ? 10 : 0,
      maxPoints: 10,
      value: xcto || "Missing",
    },
    {
      key: "referrer_policy",
      ok: refPol.length > 0,
      points: refPol.length > 0 ? 10 : 0,
      maxPoints: 10,
      value: refPol || "Missing",
    },
    {
      key: "permissions_and_leak",
      ok: permPol.length > 0 && poweredBy === "",
      points: permPol.length > 0 && poweredBy === "" ? 10 : poweredBy === "" ? 5 : 0,
      maxPoints: 10,
      value: poweredBy ? `Leaks X-Powered-By: ${poweredBy}` : permPol || "No leak",
    },
    {
      key: "cookie_flags",
      ok: cookieOk,
      points: cookieOk ? 5 : 0,
      maxPoints: 5,
      value: setCookie ? (cookieOk ? "HttpOnly/SameSite/Secure OK" : "Weak Set-Cookie flags") : "No cookies set",
    },
    {
      key: "cors_policy",
      ok: !corsBad,
      points: !corsBad ? 5 : 0,
      maxPoints: 5,
      value: corsBad ? "Wildcard * with Credentials" : acao || "Restricted",
    },
  ];

  const score = checks.reduce((s, c) => s + c.points, 0);
  const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : "D";
  return { score, grade, checks };
}

export async function inspectTlsCertificate(hostname: string, port = 443): Promise<{ daysRemaining: number | null; issuer: string | null }> {
  return new Promise((resolve) => {
    const socket = tls.connect({ host: hostname, port, servername: hostname, timeout: 5000 }, () => {
      const cert = socket.getPeerCertificate();
      socket.end();
      if (!cert || !cert.valid_to) return resolve({ daysRemaining: null, issuer: null });
      const exp = new Date(cert.valid_to).getTime();
      const days = Math.floor((exp - Date.now()) / (1000 * 60 * 60 * 24));
      const issuer = typeof cert.issuer?.O === "string" ? cert.issuer.O : typeof cert.issuer?.CN === "string" ? cert.issuer.CN : null;
      resolve({ daysRemaining: days, issuer });
    });
    socket.on("error", () => resolve({ daysRemaining: null, issuer: null }));
    socket.on("timeout", () => {
      socket.destroy();
      resolve({ daysRemaining: null, issuer: null });
    });
  });
}

export async function auditUrl(rawUrl: string): Promise<AuditReport> {
  const url = new URL(rawUrl.startsWith("http") ? rawUrl : `https://${rawUrl}`);
  const isHttps = url.protocol === "https:";
  const res = await fetch(url.href, { method: "GET", redirect: "follow", signal: AbortSignal.timeout(10000) });

  const hdrMap: Record<string, string | undefined> = {};
  res.headers.forEach((v, k) => {
    hdrMap[k.toLowerCase()] = v;
  });

  const tlsInfo = isHttps
    ? await inspectTlsCertificate(url.hostname, url.port ? Number(url.port) : 443)
    : { daysRemaining: null, issuer: null };

  let hasSecurityTxt = false;
  try {
    const secRes = await fetch(`${url.origin}/.well-known/security.txt`, { method: "GET", signal: AbortSignal.timeout(4000) });
    hasSecurityTxt = secRes.ok && (await secRes.text()).toLowerCase().includes("contact:");
  } catch {}

  let httpRedirectsToHttps: boolean | null = null;
  if (isHttps) {
    try {
      const httpRes = await fetch(`http://${url.host}${url.pathname}`, { method: "HEAD", redirect: "manual", signal: AbortSignal.timeout(4000) });
      const loc = httpRes.headers.get("location") ?? "";
      httpRedirectsToHttps = httpRes.status >= 300 && httpRes.status < 400 && loc.startsWith("https://");
    } catch {
      httpRedirectsToHttps = null;
    }
  }

  const evaluated = evaluateHeaders(hdrMap, isHttps, tlsInfo.daysRemaining, { hasSecurityTxt });
  return {
    target: url.href,
    statusCode: res.status,
    score: evaluated.score,
    grade: evaluated.grade,
    sslDaysRemaining: tlsInfo.daysRemaining,
    sslIssuer: tlsInfo.issuer,
    hasSecurityTxt,
    httpRedirectsToHttps,
    checks: evaluated.checks,
  };
}
