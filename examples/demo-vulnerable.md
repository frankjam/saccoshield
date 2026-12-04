# Security passport: http://127.0.0.1:8099/api/health

| Grade | Score | Date | Tool |
|---|---|---|---|
| **D** | 0/100 | 2026-12-04 17:13 UTC | SaccoShield 0.1.0 |

Report fingerprint (SHA-256): `f45e4e4f5656bb0232ebddfd77b49075193ed83f5cca5f7be13bd7ef8de037bd`

## Findings to fix (9)

### 1. [High] Service is not using HTTPS

- **Evidence:** The service is reached over plain http://, so traffic can be read or changed in transit.
- **Where:** `http://127.0.0.1:8099/api/health`
- **How to fix:** Serve the API only over HTTPS (TLS). Free certificates are available from Let's Encrypt.

### 2. [High] Other websites are allowed to call this API (CORS)

- **Evidence:** An unknown website's Origin was copied into Access-Control-Allow-Origin together with Access-Control-Allow-Credentials: true, so any website can make logged-in requests as your users.
- **Where:** `http://127.0.0.1:8099/api/health`
- **How to fix:** List only your own front-end domains in Access-Control-Allow-Origin. Never copy back the request's Origin, especially with credentials.

### 3. [High] Sensitive file or admin endpoint is publicly reachable

- **Evidence:** GET /.env returned HTTP 200 with real content.
- **Where:** `/.env`
- **How to fix:** Block this path at the web server or firewall, remove the file from public folders, and change any passwords or keys it contained.

### 4. [High] Sensitive file or admin endpoint is publicly reachable

- **Evidence:** GET /actuator/env returned HTTP 200 with real content.
- **Where:** `/actuator/env`
- **How to fix:** Block this path at the web server or firewall, remove the file from public folders, and change any passwords or keys it contained.

### 5. [Medium] No rate limiting detected

- **Evidence:** 15 POST requests in a row were all answered (HTTP 401 x15); no 429 and no rate-limit headers.
- **Where:** `/api/login`
- **How to fix:** Limit how many requests one client can make (for example 5 login or PIN attempts per minute) and answer HTTP 429 when the limit is passed. This stops password and PIN guessing.

### 6. [Medium] Payment callback accepts unauthenticated requests

- **Evidence:** An unsigned test callback from an unknown source was accepted (HTTP 200), and an identical replay was accepted too (HTTP 200). A 200 alone is not proof of a flaw, because providers expect an acknowledgement, but you must confirm that your system verifies every transaction with the provider and ignores callbacks from other sources.
- **Where:** `/mpesa/callback`
- **How to fix:** Treat every callback as untrusted: put a secret token in the callback URL, accept only your provider's IP addresses, confirm each transaction with the provider (for M-Pesa, a Transaction Status or STK Query) before crediting a member, and ignore repeated transaction IDs.

### 7. [Low] Missing X-Content-Type-Options header

- **Evidence:** No X-Content-Type-Options: nosniff header.
- **Where:** `http://127.0.0.1:8099/api/health`
- **How to fix:** Add 'X-Content-Type-Options: nosniff' to every response.

### 8. [Low] Server reveals its software versions

- **Evidence:** Server: Apache/2.4.29 PHP/7.2.24
- **Where:** `http://127.0.0.1:8099/api/health`
- **How to fix:** Hide version numbers in the Server and X-Powered-By headers. Attackers use them to look up known vulnerabilities.

### 9. [Low] API documentation is public

- **Evidence:** Public API documentation at: /v3/api-docs
- **Where:** `/v3/api-docs`
- **How to fix:** If the API is not meant for the public, put its documentation behind a login or switch it off in production.

## Checks passed (0)


_These automated checks cover common, basic weaknesses only. A good grade is not a full security audit._

---

# Pasipoti ya Usalama: http://127.0.0.1:8099/api/health

| Daraja | Alama | Tarehe | Zana |
|---|---|---|---|
| **D** | 0/100 | 2026-12-04 17:13 UTC | SaccoShield 0.1.0 |

Alama ya ripoti (SHA-256): `f45e4e4f5656bb0232ebddfd77b49075193ed83f5cca5f7be13bd7ef8de037bd`

## Matatizo ya kurekebisha (9)

### 1. [Juu] Huduma haitumii HTTPS

- **Ushahidi:** The service is reached over plain http://, so traffic can be read or changed in transit.
- **Wapi:** `http://127.0.0.1:8099/api/health`
- **Jinsi ya kurekebisha:** Toa API kupitia HTTPS (TLS) pekee. Vyeti vya bure vinapatikana kutoka Let's Encrypt.

### 2. [Juu] Tovuti nyingine zinaruhusiwa kuita API hii (CORS)

- **Ushahidi:** An unknown website's Origin was copied into Access-Control-Allow-Origin together with Access-Control-Allow-Credentials: true, so any website can make logged-in requests as your users.
- **Wapi:** `http://127.0.0.1:8099/api/health`
- **Jinsi ya kurekebisha:** Orodhesha vikoa vya programu zako pekee kwenye Access-Control-Allow-Origin. Usirudishe Origin ya ombi, hasa pamoja na vitambulisho (credentials).

### 3. [Juu] Faili nyeti au kiungo cha usimamizi kinapatikana hadharani

- **Ushahidi:** GET /.env returned HTTP 200 with real content.
- **Wapi:** `/.env`
- **Jinsi ya kurekebisha:** Zuia njia hii kwenye seva ya wavuti au firewall, ondoa faili kwenye folda za umma, na ubadilishe nywila au funguo zozote zilizokuwemo.

### 4. [Juu] Faili nyeti au kiungo cha usimamizi kinapatikana hadharani

- **Ushahidi:** GET /actuator/env returned HTTP 200 with real content.
- **Wapi:** `/actuator/env`
- **Jinsi ya kurekebisha:** Zuia njia hii kwenye seva ya wavuti au firewall, ondoa faili kwenye folda za umma, na ubadilishe nywila au funguo zozote zilizokuwemo.

### 5. [Wastani] Hakuna kikomo cha maombi kilichogunduliwa

- **Ushahidi:** 15 POST requests in a row were all answered (HTTP 401 x15); no 429 and no rate-limit headers.
- **Wapi:** `/api/login`
- **Jinsi ya kurekebisha:** Weka kikomo cha maombi kwa kila mteja (kwa mfano majaribio 5 ya kuingia au ya PIN kwa dakika) na ujibu HTTP 429 kikomo kikipitwa. Hii inazuia ukisiaji wa nywila na PIN.

### 6. [Wastani] Kiungo cha malipo (callback) kinakubali maombi yasiyothibitishwa

- **Ushahidi:** An unsigned test callback from an unknown source was accepted (HTTP 200), and an identical replay was accepted too (HTTP 200). A 200 alone is not proof of a flaw, because providers expect an acknowledgement, but you must confirm that your system verifies every transaction with the provider and ignores callbacks from other sources.
- **Wapi:** `/mpesa/callback`
- **Jinsi ya kurekebisha:** Usiamini callback yoyote moja kwa moja: weka tokeni ya siri kwenye URL ya callback, kubali anwani za IP za mtoa huduma wako pekee, thibitisha kila muamala na mtoa huduma (kwa M-Pesa, Transaction Status au STK Query) kabla ya kumwekea mwanachama pesa, na upuuze nambari za muamala zinazorudiwa.

### 7. [Chini] Kichwa cha X-Content-Type-Options hakipo

- **Ushahidi:** No X-Content-Type-Options: nosniff header.
- **Wapi:** `http://127.0.0.1:8099/api/health`
- **Jinsi ya kurekebisha:** Ongeza 'X-Content-Type-Options: nosniff' kwenye kila jibu.

### 8. [Chini] Seva inafichua matoleo ya programu zake

- **Ushahidi:** Server: Apache/2.4.29 PHP/7.2.24
- **Wapi:** `http://127.0.0.1:8099/api/health`
- **Jinsi ya kurekebisha:** Ficha nambari za matoleo kwenye vichwa vya Server na X-Powered-By. Wavamizi huzitumia kutafuta udhaifu unaojulikana.

### 9. [Chini] Nyaraka za API ziko wazi kwa umma

- **Ushahidi:** Public API documentation at: /v3/api-docs
- **Wapi:** `/v3/api-docs`
- **Jinsi ya kurekebisha:** Ikiwa API si ya umma, weka nyaraka zake nyuma ya kuingia (login) au uzizime kwenye mfumo halisi (production).

## Ukaguzi uliofaulu (0)


_Ukaguzi huu wa kiotomatiki unashughulikia udhaifu wa kawaida pekee. Daraja zuri si ukaguzi kamili wa usalama._
