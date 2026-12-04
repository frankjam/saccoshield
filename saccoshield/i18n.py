"""English and Swahili text for every finding and report label.

Swahili translations are a first draft; corrections from native speakers are very welcome.
"""

from __future__ import annotations

LANGS = ("en", "sw")

TEXT: dict[str, dict[str, dict[str, str]]] = {
    "https": {
        "en": {"title": "Service is not using HTTPS",
               "fix": "Serve the API only over HTTPS (TLS). Free certificates are available from Let's Encrypt."},
        "sw": {"title": "Huduma haitumii HTTPS",
               "fix": "Toa API kupitia HTTPS (TLS) pekee. Vyeti vya bure vinapatikana kutoka Let's Encrypt."},
    },
    "tls_cert": {
        "en": {"title": "TLS certificate is invalid or untrusted",
               "fix": "Install a valid certificate from a trusted authority and renew it before it expires."},
        "sw": {"title": "Cheti cha TLS si halali au hakiaminiki",
               "fix": "Weka cheti halali kutoka kwa mamlaka inayoaminika na ukifanye upya kabla muda wake haujaisha."},
    },
    "http_redirect": {
        "en": {"title": "Plain HTTP is served without redirecting to HTTPS",
               "fix": "Redirect every http:// request to https:// (HTTP 301) and turn on HSTS."},
        "sw": {"title": "HTTP isiyo salama inahudumiwa bila kuelekezwa kwenye HTTPS",
               "fix": "Elekeza kila ombi la http:// kwenda https:// (HTTP 301) na uwashe HSTS."},
    },
    "hsts": {
        "en": {"title": "Missing Strict-Transport-Security (HSTS) header",
               "fix": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' so browsers always use HTTPS."},
        "sw": {"title": "Kichwa cha Strict-Transport-Security (HSTS) hakipo",
               "fix": "Ongeza 'Strict-Transport-Security: max-age=31536000; includeSubDomains' ili vivinjari vitumie HTTPS kila mara."},
    },
    "nosniff": {
        "en": {"title": "Missing X-Content-Type-Options header",
               "fix": "Add 'X-Content-Type-Options: nosniff' to every response."},
        "sw": {"title": "Kichwa cha X-Content-Type-Options hakipo",
               "fix": "Ongeza 'X-Content-Type-Options: nosniff' kwenye kila jibu."},
    },
    "server_disclosure": {
        "en": {"title": "Server reveals its software versions",
               "fix": "Hide version numbers in the Server and X-Powered-By headers. Attackers use them to look up known vulnerabilities."},
        "sw": {"title": "Seva inafichua matoleo ya programu zake",
               "fix": "Ficha nambari za matoleo kwenye vichwa vya Server na X-Powered-By. Wavamizi huzitumia kutafuta udhaifu unaojulikana."},
    },
    "cors": {
        "en": {"title": "Other websites are allowed to call this API (CORS)",
               "fix": "List only your own front-end domains in Access-Control-Allow-Origin. Never copy back the request's Origin, especially with credentials."},
        "sw": {"title": "Tovuti nyingine zinaruhusiwa kuita API hii (CORS)",
               "fix": "Orodhesha vikoa vya programu zako pekee kwenye Access-Control-Allow-Origin. Usirudishe Origin ya ombi, hasa pamoja na vitambulisho (credentials)."},
    },
    "exposed_path": {
        "en": {"title": "Sensitive file or admin endpoint is publicly reachable",
               "fix": "Block this path at the web server or firewall, remove the file from public folders, and change any passwords or keys it contained."},
        "sw": {"title": "Faili nyeti au kiungo cha usimamizi kinapatikana hadharani",
               "fix": "Zuia njia hii kwenye seva ya wavuti au firewall, ondoa faili kwenye folda za umma, na ubadilishe nywila au funguo zozote zilizokuwemo."},
    },
    "api_docs": {
        "en": {"title": "API documentation is public",
               "fix": "If the API is not meant for the public, put its documentation behind a login or switch it off in production."},
        "sw": {"title": "Nyaraka za API ziko wazi kwa umma",
               "fix": "Ikiwa API si ya umma, weka nyaraka zake nyuma ya kuingia (login) au uzizime kwenye mfumo halisi (production)."},
    },
    "rate_limit": {
        "en": {"title": "No rate limiting detected",
               "fix": "Limit how many requests one client can make (for example 5 login or PIN attempts per minute) and answer HTTP 429 when the limit is passed. This stops password and PIN guessing."},
        "sw": {"title": "Hakuna kikomo cha maombi kilichogunduliwa",
               "fix": "Weka kikomo cha maombi kwa kila mteja (kwa mfano majaribio 5 ya kuingia au ya PIN kwa dakika) na ujibu HTTP 429 kikomo kikipitwa. Hii inazuia ukisiaji wa nywila na PIN."},
    },
    "callback": {
        "en": {"title": "Payment callback accepts unauthenticated requests",
               "fix": "Treat every callback as untrusted: put a secret token in the callback URL, accept only your provider's IP addresses, confirm each transaction with the provider (for M-Pesa, a Transaction Status or STK Query) before crediting a member, and ignore repeated transaction IDs."},
        "sw": {"title": "Kiungo cha malipo (callback) kinakubali maombi yasiyothibitishwa",
               "fix": "Usiamini callback yoyote moja kwa moja: weka tokeni ya siri kwenye URL ya callback, kubali anwani za IP za mtoa huduma wako pekee, thibitisha kila muamala na mtoa huduma (kwa M-Pesa, Transaction Status au STK Query) kabla ya kumwekea mwanachama pesa, na upuuze nambari za muamala zinazorudiwa."},
    },
    "unreachable": {
        "en": {"title": "Could not reach the target", "fix": "Check the URL, your network and any firewall rules, then run the scan again."},
        "sw": {"title": "Imeshindikana kufikia lengo", "fix": "Kagua URL, mtandao wako na sheria za firewall, kisha endesha ukaguzi tena."},
    },
}

LABELS: dict[str, dict[str, str]] = {
    "en": {
        "passport": "Security passport", "target": "Target", "date": "Date", "grade": "Grade", "score": "Score",
        "tool": "Tool", "fingerprint": "Report fingerprint (SHA-256)", "findings": "Findings to fix",
        "passed": "Checks passed", "fix": "How to fix", "evidence": "Evidence", "where": "Where",
        "none": "No problems found by these checks.",
        "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
        "disclaimer": "These automated checks cover common, basic weaknesses only. A good grade is not a full security audit.",
    },
    "sw": {
        "passport": "Pasipoti ya Usalama", "target": "Lengo", "date": "Tarehe", "grade": "Daraja", "score": "Alama",
        "tool": "Zana", "fingerprint": "Alama ya ripoti (SHA-256)", "findings": "Matatizo ya kurekebisha",
        "passed": "Ukaguzi uliofaulu", "fix": "Jinsi ya kurekebisha", "evidence": "Ushahidi", "where": "Wapi",
        "none": "Hakuna tatizo lililopatikana katika ukaguzi huu.",
        "high": "Juu", "medium": "Wastani", "low": "Chini", "info": "Taarifa",
        "disclaimer": "Ukaguzi huu wa kiotomatiki unashughulikia udhaifu wa kawaida pekee. Daraja zuri si ukaguzi kamili wa usalama.",
    },
}
