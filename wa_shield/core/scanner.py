"""Scam / phishing link and message scanner.

Pure rule-based analysis of text the user pastes in. The scanner
never opens the link, never contacts the sender and makes no
network calls - it only inspects the text itself.
"""

import re
from urllib.parse import urlparse

from .auditor import risk_level

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>'\"\)\]]+", re.IGNORECASE)
BARE_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|xyz|top|click|link|site|online|"
    r"live|shop|vip|buzz|icu|monster|quest|sbs|cfd|rest|gq|ml|tk|ga|cf)\b"
    r"(?:/[^\s<>'\"\)\]]*)?",
    re.IGNORECASE,
)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "s.id", "v.gd",
    "tiny.cc", "bl.ink", "short.io", "trib.al", "qr.ae", "yourls.org",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "link", "site", "online", "live", "shop",
    "vip", "buzz", "icu", "monster", "quest", "sbs", "cfd", "rest",
    "gq", "ml", "tk", "ga", "cf", "work", "fit", "loan", "win", "bid",
}

# Real WhatsApp / Meta domains. Anything that merely *looks* like
# these is a lookalike.
OFFICIAL_DOMAINS = {
    "whatsapp.com", "whatsapp.net", "wa.me", "api.whatsapp.com",
    "chat.whatsapp.com", "faq.whatsapp.com", "blog.whatsapp.com",
    "meta.com", "facebook.com", "instagram.com",
}

LOOKALIKE_PATTERNS = [
    (re.compile(r"whats[\W_]*app", re.IGNORECASE), "whatsapp"),
    (re.compile(r"whatsap[^p]", re.IGNORECASE), "whatsapp"),
    (re.compile(r"whtasapp|whataspp|whastapp|whatssapp|watsapp|whatapp",
                re.IGNORECASE), "whatsapp"),
    (re.compile(r"face[\W_]*book", re.IGNORECASE), "facebook"),
    (re.compile(r"insta[\W_]*gram", re.IGNORECASE), "instagram"),
]

FAKE_PRODUCT_RE = re.compile(
    r"whatsapp\s*(gold|pink|plus|pro|premium|blue|red|black|gb|mod|"
    r"aero|business\s*pro|202\d|new\s*version|update\s*202\d)",
    re.IGNORECASE,
)

# (pattern, points, title, detail)
MESSAGE_RULES = [
    (re.compile(r"\b(otp|one[\s-]?time\s*(password|code)|verification\s*code|"
                r"6[\s-]?digit\s*(code|pin))\b", re.IGNORECASE),
     30, "Asks for OTP / verification code",
     "WhatsApp and banks NEVER ask for your OTP or PIN. "
     "Anyone asking is trying to take over your account."),
    (re.compile(r"\b(send|share|give|tell)\b.{0,30}\b(code|pin|password|otp)\b",
                re.IGNORECASE),
     25, "Requests a secret code",
     "The message directly asks you to hand over a code, PIN or password."),
    (re.compile(r"\b(urgent|immediately|right\s*now|within\s*\d+\s*(hour|minute)|"
                r"account\s*(will\s*be\s*)?(blocked|suspended|deleted|closed)|"
                r"verify\s*now|act\s*fast|last\s*chance|expire[sd]?\s*(today|soon))\b",
                re.IGNORECASE),
     15, "Urgency / threat pressure",
     "Scam messages rush you so you act before thinking. "
     "Real companies do not threaten instant account deletion by chat."),
    (re.compile(r"\b(you\s*(have\s*)?won|winner|prize|lottery|lucky\s*draw|"
                r"free\s*(money|recharge|iphone|gift)|claim\s*your|"
                r"congratulations)\b", re.IGNORECASE),
     20, "Prize / free-money lure",
     "Unexpected prizes and free gifts are classic bait for "
     "credential theft and advance-fee scams."),
    (re.compile(r"\b(whatsapp\s*(support|team|official)|meta\s*support|"
                r"customer\s*(care|support)\s*(executive|officer)?)\b",
                re.IGNORECASE),
     15, "Impersonates official support",
     "WhatsApp support does not message users from personal numbers "
     "asking for codes, payments or link clicks."),
    (re.compile(r"\b(bank\s*account|bkash|nagad|rocket|upay|send\s*money|"
                r"payment\s*(required|pending)|refund|kyc\s*(update|verify)|"
                r"account\s*verification\s*fee)\b", re.IGNORECASE),
     15, "Money / banking request",
     "The message involves money movement or banking verification - "
     "verify through the bank's official app or branch, never a chat link."),
    (re.compile(r"\b(job\s*offer|work\s*from\s*home|earn\s*(money|daily|per\s*day)|"
                r"part[\s-]?time\s*job|investment|double\s*your\s*money|"
                r"crypto\s*(profit|investment)|trading\s*signal)\b",
                re.IGNORECASE),
     15, "Job / investment scam pattern",
     "Unsolicited high-income job and investment offers over chat "
     "are a leading scam category."),
    (re.compile(r"\b(click\s*(the\s*)?link|tap\s*here|open\s*this\s*link|"
                r"download\s*(the\s*)?(app|apk|file)|install\s*(this|the)\s*app)\b",
                re.IGNORECASE),
     10, "Pushes a link click or app install",
     "The message pressures you to open a link or install an app "
     "outside the official app store."),
    (re.compile(r"\.apk\b", re.IGNORECASE),
     25, "APK file reference",
     "Installing an APK sent over chat can install spyware or a "
     "remote-access trojan. Only install from the official store."),
]


def extract_urls(text):
    """Extract URLs and bare domains from pasted text."""
    found = []
    for match in URL_RE.findall(text or ""):
        found.append(match.rstrip(".,;:!?"))
    if not found:
        for match in BARE_DOMAIN_RE.findall(text or ""):
            found.append(match.rstrip(".,;:!?"))
    # De-duplicate, keep order
    seen = set()
    unique = []
    for url in found:
        if url.lower() not in seen:
            seen.add(url.lower())
            unique.append(url)
    return unique


def _host_of(url):
    candidate = url if "://" in url else "http://" + url
    try:
        host = urlparse(candidate).hostname or ""
    except ValueError:
        return ""
    return host.lower().strip(".")


def _registrable(host):
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def analyze_url(url):
    """Score a single URL. Returns list of finding dicts."""
    findings = []
    host = _host_of(url)
    if not host:
        return [{"title": "Unparseable link", "points": 10,
                 "detail": "The link could not be read as a normal web address."}]
    registrable = _registrable(host)
    tld = host.rsplit(".", 1)[-1]

    if registrable in OFFICIAL_DOMAINS or host in OFFICIAL_DOMAINS:
        findings.append({
            "title": "Official domain", "points": 0,
            "detail": "%s is a genuine WhatsApp/Meta domain." % host,
        })
        return findings

    if registrable in SHORTENERS:
        findings.append({
            "title": "Shortened URL hides the destination", "points": 25,
            "detail": "%s hides where the link really goes. "
                      "Never enter codes or passwords after opening one." % host,
        })

    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        findings.append({
            "title": "Raw IP address link", "points": 25,
            "detail": "Legitimate services use domain names, not bare IP addresses.",
        })

    if "xn--" in host:
        findings.append({
            "title": "Punycode (lookalike character) domain", "points": 25,
            "detail": "The domain uses encoded characters that can imitate "
                      "a real brand name visually.",
        })

    for pattern, brand in LOOKALIKE_PATTERNS:
        if pattern.search(host):
            findings.append({
                "title": "Lookalike %s domain" % brand.title(), "points": 35,
                "detail": "%s imitates %s but is NOT an official domain."
                          % (host, brand),
            })
            break

    if FAKE_PRODUCT_RE.search(url):
        findings.append({
            "title": "Fake WhatsApp variant lure", "points": 30,
            "detail": "There is no official 'WhatsApp Gold/Pink/Plus'. "
                      "These pages steal accounts or install malware.",
        })

    if tld in SUSPICIOUS_TLDS:
        findings.append({
            "title": "High-abuse domain extension (.%s)" % tld, "points": 10,
            "detail": "Cheap .%s domains are heavily used for disposable "
                      "phishing sites." % tld,
        })

    if host.count(".") >= 3:
        findings.append({
            "title": "Excessive subdomains", "points": 10,
            "detail": "Long subdomain chains are used to bury the real "
                      "domain where victims do not look.",
        })

    if "@" in url.split("://", 1)[-1].split("/", 1)[0]:
        findings.append({
            "title": "'@' trick in URL", "points": 25,
            "detail": "Everything before '@' is ignored by the browser - "
                      "the real destination is what follows it.",
        })

    if url.lower().startswith("http://"):
        findings.append({
            "title": "Not HTTPS", "points": 10,
            "detail": "The link uses plain HTTP, so anything you type "
                      "travels unencrypted.",
        })

    if re.search(r"(login|verify|secure|update|confirm|account|otp|pin)",
                 host, re.IGNORECASE):
        findings.append({
            "title": "Credential-bait words in domain", "points": 15,
            "detail": "Words like login/verify/secure in the domain itself "
                      "are a hallmark of phishing pages.",
        })

    return findings


def analyze_text(text):
    """Full scan of a pasted message and/or link.

    Returns a dict: score (0-100), level, urls, findings, verdict.
    """
    text = (text or "").strip()
    findings = []
    urls = extract_urls(text)

    for url in urls:
        for finding in analyze_url(url):
            finding = dict(finding)
            finding["source"] = url
            findings.append(finding)

    if FAKE_PRODUCT_RE.search(text) and not any(
            "Fake WhatsApp" in f["title"] for f in findings):
        findings.append({
            "title": "Fake WhatsApp variant lure", "points": 30,
            "detail": "There is no official 'WhatsApp Gold/Pink/Plus'. "
                      "These offers steal accounts or install malware.",
            "source": "message text",
        })

    for pattern, points, title, detail in MESSAGE_RULES:
        if pattern.search(text):
            findings.append({
                "title": title, "points": points,
                "detail": detail, "source": "message text",
            })

    score = min(100, sum(f["points"] for f in findings))
    level = risk_level(score)
    if score >= 75:
        verdict = ("DANGER: Do not click, do not reply, do not send any code. "
                   "Block and report the sender.")
    elif score >= 50:
        verdict = ("HIGH RISK: Treat as a scam unless you can verify the "
                   "sender through a separate, trusted channel.")
    elif score >= 25:
        verdict = ("SUSPICIOUS: Verify the sender independently before "
                   "clicking anything or sharing information.")
    elif findings:
        verdict = "LOW RISK signals only - still stay alert with unknown senders."
    else:
        verdict = ("No scam patterns detected in this text. This checks the "
                   "message content only - always confirm who you are "
                   "talking to before sending money or codes.")

    return {
        "score": score,
        "level": level,
        "urls": urls,
        "findings": findings,
        "verdict": verdict,
        "input_preview": text[:200],
    }
