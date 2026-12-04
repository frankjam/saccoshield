# SaccoShield

**Open, non-destructive security checks for SACCOs, microfinance institutions and small fintechs, with reports in English and Swahili.**

[![tests](https://github.com/frankjam/saccoshield/actions/workflows/ci.yml/badge.svg)](https://github.com/frankjam/saccoshield/actions/workflows/ci.yml)
![status](https://img.shields.io/badge/status-early%20prototype-orange)
![license](https://img.shields.io/badge/license-MIT-blue)

Kenya's SACCOs and small fintechs hold the savings of millions of people, and more and more of that money moves through APIs: mobile-money callbacks, core-banking integrations and member apps. Most of these organisations have one or two IT staff and cannot afford a penetration test.

SaccoShield is a free tool those teams can run themselves. It checks their own APIs for common, serious mistakes. It explains each finding in plain English and Swahili, with a fix written for a small team. It then produces a **security passport**, a one-page graded report that can be shared with boards, partners and regulators.

> **Status: v0.1, early prototype.** It covers basic web and API hygiene plus two fintech-specific checks. See the [roadmap](#roadmap).

## What it checks

| Check | What it looks for | Severity |
|---|---|---|
| HTTPS and TLS | Plain HTTP, invalid certificates, HTTP not redirected to HTTPS | High / Medium |
| Security headers | Missing HSTS and `X-Content-Type-Options` | Medium / Low |
| Version disclosure | `Server` / `X-Powered-By` headers that leak software versions | Low |
| CORS | Any website allowed to call the API, especially with credentials | High |
| Exposed files and admin endpoints | `.env`, `.git/config`, Spring Boot `actuator/env` and `heapdump`, SQL dumps, `phpinfo`, `server-status` | High / Medium |
| Public API docs | Swagger / OpenAPI pages open to the internet | Low |
| **Rate limiting** *(opt-in)* | Whether login or PIN endpoints ever slow down or refuse repeated attempts | Medium |
| **Mobile-money callback** *(opt-in)* | Whether an M-Pesa-style payment callback accepts unsigned requests from anyone, and replays | Medium |

A file only counts as exposed if its content really looks like that file, not just because the server answered HTTP 200. This avoids false alarms from single-page apps that answer every path.

## Safety first

SaccoShield is built to be safe to run against production systems you own:

- **Authorisation is required.** It refuses to run without `--i-am-authorized`. Only scan systems you own or have written permission to test.
- **Read-only by default.** The default checks only send `GET`/`HEAD` requests and read at most 64 KB per response. They never try passwords or exploit anything.
- **Gentle opt-in checks.** The rate-limit test sends at most 30 requests (15 by default) and stops at the first sign of a limit.
- **The callback test cannot move money.** It sends one M-Pesa STK callback with `ResultCode 1032` (*"cancelled by user"*), obviously fake IDs marked `SACCOSHIELD_TEST`, and no payment metadata, then repeats it once. Even a system that trusts callbacks blindly should only record a cancelled request. Use a staging environment if you have one.

## Quick start

Requires Python 3.10 or newer. No other dependencies.

```bash
git clone https://github.com/frankjam/saccoshield.git
cd saccoshield
pip install .

# Try it safely against the built-in demo API (deliberately weak settings)
python -m saccoshield.demo --vulnerable &
saccoshield scan http://127.0.0.1:8099/api/health --i-am-authorized \
    --rate-limit-path /api/login --callback-path /mpesa/callback \
    --out passport
```

Output:

```
Security passport: http://127.0.0.1:8099/api/health
Grade D  (0/100)

  [High   ] Service is not using HTTPS
  [High   ] Other websites are allowed to call this API (CORS)
  [High   ] Sensitive file or admin endpoint is publicly reachable  (/.env)
  [High   ] Sensitive file or admin endpoint is publicly reachable  (/actuator/env)
  [Medium ] No rate limiting detected  (/api/login)
  [Medium ] Payment callback accepts unauthenticated requests  (/mpesa/callback)
  [Low    ] Missing X-Content-Type-Options header
  [Low    ] Server reveals its software versions
  [Low    ] API documentation is public  (/v3/api-docs)
```

This writes `passport.md`, the bilingual report, and `passport.json`. See complete examples for the [weak demo](examples/demo-vulnerable.md) and the [hardened demo](examples/demo-hardened.md).

Scan your own system:

```bash
saccoshield scan https://api.your-sacco.co.ke/health --i-am-authorized --out passport-2026-12
```

Options: `--lang en|sw|both`, `--rate-limit-path PATH`, `--rate-limit-method POST`, `--burst N`, `--callback-path PATH`, `--timeout SECONDS`. The exit code is `1` when a high-severity problem is found, so it can run in CI.

## The security passport

Each report has:

- **a grade** (A–D) and a score out of 100;
- every finding with its evidence and a plain-language fix, in English and Swahili;
- the list of checks that passed;
- a **SHA-256 fingerprint** of the JSON results. Anyone given both files can confirm that the passport matches the results. This is not a cryptographic signature; signed passports are on the roadmap.

A good grade means the basics are in place. It is not a full security audit, and every report says so.

## Roadmap

- [x] **v0.1:** core HTTP/API checks, opt-in rate-limit and M-Pesa callback checks, bilingual passport, demo API and tests.
- [ ] Authentication checks: token expiry, JWT `alg` and weak-secret checks, OAuth redirect validation.
- [ ] More mobile-money and core-banking patterns: other callback formats, IP allowlisting and idempotency guidance.
- [ ] Secrets scanning for code repositories and mobile app builds (APK).
- [ ] Signed passports, and a simple web dashboard for monthly re-scans.
- [ ] Fix guides for common stacks used by Kenyan SACCO vendors (Spring Boot, Laravel, Django, Nginx/Apache).
- [ ] Pilots with SACCOs and fintechs, and a public catalogue of the most common weaknesses found (anonymised).

## Kwa Kiswahili

SaccoShield ni zana huru na ya bure inayosaidia SACCO, taasisi ndogo za fedha na kampuni changa za fintech kukagua usalama wa API na programu zao wenyewe. Inatafuta makosa ya kawaida, kama faili za siri zilizo wazi, CORS mbovu, ukosefu wa kikomo cha majaribio ya kuingia, na viungo vya malipo (callback) vinavyokubali maombi yasiyothibitishwa. Kisha inaeleza kila tatizo na jinsi ya kulirekebisha kwa Kiingereza na Kiswahili. Ripoti yake, **Pasipoti ya Usalama**, inaweza kushirikiwa na bodi, washirika na wadhibiti.

Tumia SaccoShield kukagua mifumo unayomiliki au uliyopewa ruhusa ya maandishi kuikagua pekee.

*Tafsiri hizi ni rasimu ya kwanza. Marekebisho kutoka kwa wazungumzaji wa Kiswahili yanakaribishwa.*

## Contributing

Issues and pull requests are welcome, especially:

- new checks for patterns you see in African fintech and SACCO systems;
- Swahili corrections and other language translations;
- fix guides for specific frameworks.

Run the tests with:

```bash
python -m unittest discover -s tests -t .
```

Found a security problem in SaccoShield itself? Please open a private security advisory on GitHub instead of a public issue.

## License

MIT © 2026 Frankline Gitonga
