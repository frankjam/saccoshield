# Security passport: http://127.0.0.1:8099/api/health

| Grade | Score | Date | Tool |
|---|---|---|---|
| **B** | 75/100 | 2026-12-04 17:14 UTC | SaccoShield 0.1.0 |

Report fingerprint (SHA-256): `59b01b3845809f826e823cf5ef26108e38d4eca7e754bc30be3ab04139a47e89`

## Findings to fix (1)

### 1. [High] Service is not using HTTPS

- **Evidence:** The service is reached over plain http://, so traffic can be read or changed in transit.
- **Where:** `http://127.0.0.1:8099/api/health`
- **How to fix:** Serve the API only over HTTPS (TLS). Free certificates are available from Let's Encrypt.

## Checks passed (7)

- Missing X-Content-Type-Options header: X-Content-Type-Options: nosniff
- Server reveals its software versions: No software versions in response headers.
- Other websites are allowed to call this API (CORS): Unknown origins are not allowed.
- Sensitive file or admin endpoint is publicly reachable: None of 9 common sensitive paths are exposed.
- API documentation is public: No public API documentation found at common paths.
- No rate limiting detected: Rate limiting detected after 6 requests (HTTP 429).
- Payment callback accepts unauthenticated requests: Unauthenticated test callback was rejected (HTTP 403).

_These automated checks cover common, basic weaknesses only. A good grade is not a full security audit._

---

# Pasipoti ya Usalama: http://127.0.0.1:8099/api/health

| Daraja | Alama | Tarehe | Zana |
|---|---|---|---|
| **B** | 75/100 | 2026-12-04 17:14 UTC | SaccoShield 0.1.0 |

Alama ya ripoti (SHA-256): `59b01b3845809f826e823cf5ef26108e38d4eca7e754bc30be3ab04139a47e89`

## Matatizo ya kurekebisha (1)

### 1. [Juu] Huduma haitumii HTTPS

- **Ushahidi:** The service is reached over plain http://, so traffic can be read or changed in transit.
- **Wapi:** `http://127.0.0.1:8099/api/health`
- **Jinsi ya kurekebisha:** Toa API kupitia HTTPS (TLS) pekee. Vyeti vya bure vinapatikana kutoka Let's Encrypt.

## Ukaguzi uliofaulu (7)

- Kichwa cha X-Content-Type-Options hakipo: X-Content-Type-Options: nosniff
- Seva inafichua matoleo ya programu zake: No software versions in response headers.
- Tovuti nyingine zinaruhusiwa kuita API hii (CORS): Unknown origins are not allowed.
- Faili nyeti au kiungo cha usimamizi kinapatikana hadharani: None of 9 common sensitive paths are exposed.
- Nyaraka za API ziko wazi kwa umma: No public API documentation found at common paths.
- Hakuna kikomo cha maombi kilichogunduliwa: Rate limiting detected after 6 requests (HTTP 429).
- Kiungo cha malipo (callback) kinakubali maombi yasiyothibitishwa: Unauthenticated test callback was rejected (HTTP 403).

_Ukaguzi huu wa kiotomatiki unashughulikia udhaifu wa kawaida pekee. Daraja zuri si ukaguzi kamili wa usalama._
