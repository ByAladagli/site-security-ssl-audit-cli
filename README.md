# Site Security & SSL Header Audit CLI (`0–100` Score + CI/CD Gate)

[![CI](https://github.com/ByAladagli/site-security-ssl-audit-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/ByAladagli/site-security-ssl-audit-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Zero-dependency TypeScript CLI & library to audit **TLS/SSL expiry, HSTS, Content-Security-Policy, X-Frame-Options, Clickjacking, Referrer-Policy, Permissions-Policy, and Server Information Leaks** — with **`--min-score` CI/CD pipeline gate** and `json | table | markdown` formatters.

---

## Live Web Tool

Try the free online version at **[mehmethilmiozkan.com/tr/guvenlik-analizi](https://mehmethilmiozkan.com/tr/guvenlik-analizi)**!

- 🛡️ **Free Security & SSL Scanner:** [mehmethilmiozkan.com/tr/guvenlik-analizi](https://mehmethilmiozkan.com/tr/guvenlik-analizi)
- ⚡ **Free Website Speed & TTFB Tool:** [mehmethilmiozkan.com/tr/hiz-testi](https://mehmethilmiozkan.com/tr/hiz-testi)
- 🔒 **Custom Software & Security Hardening:** [mehmethilmiozkan.com/tr/proje-teklifi](https://mehmethilmiozkan.com/tr/proje-teklifi)

---

## CLI Usage & CI/CD Security Gate

```bash
npm install
npm run typecheck
npm test

# Pretty table output
node dist/cli.js https://mehmethilmiozkan.com --format table

# Markdown report for PR comments
node dist/cli.js https://mehmethilmiozkan.com --format markdown

# Fail CI build if score drops below 90
node dist/cli.js https://mehmethilmiozkan.com --min-score 90
```

---

## Sitenin SSL sertifikasını ve güvenlik ayarlarını kontrol edin

Tarayıcı sitenizi güvensiz gösteriyorsa veya SSL sertifikanızın ne zaman biteceğini merak ediyorsanız [web sitesi güvenlik kontrolünü](https://mehmethilmiozkan.com/tr/guvenlik-analizi) kullanabilirsiniz. Bu depo sertifika ve bazı tarayıcı güvenlik ayarlarını denetleyen komut satırı aracıdır; kapsamlı sızma testi değildir.
