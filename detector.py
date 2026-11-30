"""PhishGuard detection engine (Person 2).

Simple, explainable, rule-based scoring. Every rule adds points AND a
human-readable reason, so the UI can show *why* something was flagged.
Verdict thresholds: 0-29 Likely Safe, 30-59 Suspicious, 60-100 Potential Phishing.
"""
import re
from urllib.parse import urlparse, unquote

KEYWORDS = ["login", "signin", "verify", "account", "bank", "secure", "update",
            "confirm", "password", "wallet", "otp", "billing", "payment",
            "suspend", "unlock", "authenticate"]
BRANDS = ["paypal", "google", "amazon", "microsoft", "apple", "facebook",
          "netflix", "instagram", "paytm", "hdfc", "icici", "sbi"]
SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd", "cutt.ly", "rb.gy", "ow.ly"}
RISKY_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "zip", "icu"}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')]+", re.I)


def verdict_for(score):
    """Return (label, emoji, css-level) for a 0-100 risk score."""
    if score >= 60:
        return "Potential Phishing", "🔴", "danger"
    if score >= 30:
        return "Suspicious", "🟡", "warn"
    return "Likely Safe", "🟢", "safe"


def analyze_url(url):
    raw = url.strip()
    has_scheme = "://" in raw
    parsed = urlparse(raw if has_scheme else "http://" + raw)
    scheme = parsed.scheme.lower() if has_scheme else "not given"
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    if not host:
        return {"error": "Could not read a domain from that input. Try a full URL such as https://example.com/login"}

    hits, good = [], []  # hits = (points, reason)
    labels = host.split(".")
    is_ip = bool(IPV4.match(host)) or bool(re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", host))
    path_q = unquote(parsed.path + ("?" + parsed.query if parsed.query else ""))

    # registered domain vs. subdomains
    base = 3 if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2 else 2
    reg_domain = ".".join(labels[-base:])
    sub_labels = [] if is_ip else labels[:-base]

    # 1. IP address instead of domain
    if is_ip:
        hits.append((30, "Uses an IP address instead of a normal domain name"))
    else:
        good.append("Uses a proper domain name (not a raw IP address)")

    # 2. HTTP vs HTTPS
    if scheme == "http":
        hits.append((15, "Uses HTTP instead of HTTPS (traffic is not encrypted)"))
    elif scheme == "https":
        good.append("Uses HTTPS (note: phishing sites can use HTTPS too, so this alone proves nothing)")

    # 3. Length
    n = len(raw)
    if n > 75:
        hits.append((15, f"Very long URL ({n} characters) - often used to hide the real destination"))
    elif n > 54:
        hits.append((8, f"Fairly long URL ({n} characters)"))
    else:
        good.append(f"Short URL ({n} characters)")

    # 4. '@' symbol trick
    if "@" in raw:
        hits.append((20, "Contains '@' - browsers ignore everything before it, a known trick to disguise the real site"))

    # 5. Special characters
    specials = sum(raw.count(c) for c in "-_@%=&?#~!$*")
    if specials >= 10:
        hits.append((10, f"Excessive special characters ({specials})"))
    if host.count("-") >= 2:
        hits.append((10, "Domain contains several hyphens (e.g. secure-bank-login.com)"))
    if len(re.findall(r"%[0-9a-f]{2}", raw, re.I)) >= 3:
        hits.append((8, "Heavy URL encoding (%xx) that can hide the real address"))

    # 6. Suspicious keywords
    found = [k for k in KEYWORDS if k in (host + path_q).lower()]
    if found:
        hits.append((min(30, 10 * len(found)), "Contains suspicious keywords: " + ", ".join(found)))
    else:
        good.append("No suspicious keywords such as login/verify/bank")

    # 7. Subdomain count
    if len(sub_labels) >= 3:
        hits.append((15, f"Unusual number of subdomains ({len(sub_labels)}): {'.'.join(sub_labels)}"))
    elif len(sub_labels) == 2:
        hits.append((8, f"Several subdomains ({'.'.join(sub_labels)})"))

    # 8. Suspicious domain structure
    if not is_ip:
        name = reg_domain.split(".")[0]
        brand_in_sub = [b for b in BRANDS if any(b in s for s in sub_labels)]
        brand_in_path = [b for b in BRANDS if b in path_q.lower() and b not in name]
        if brand_in_sub or (any(b in name and b != name for b in BRANDS)):
            hits.append((25, f"Brand name imitated in a look-alike domain (real domain is '{reg_domain}')"))
        elif brand_in_path:
            hits.append((10, f"Brand name '{brand_in_path[0]}' appears in the path, not the real domain"))
        if labels[-1] in RISKY_TLDS:
            hits.append((12, f"Uses a top-level domain often abused by scammers (.{labels[-1]})"))
        if "xn--" in host:
            hits.append((20, "Punycode domain (xn--) can mimic look-alike characters"))
        if re.search(r"[a-z][0-9][a-z]", name):
            hits.append((10, "Digits mixed inside letters of the domain (e.g. paypa1) - possible look-alike"))
        if host in SHORTENERS:
            hits.append((15, "URL shortener hides the real destination"))
    if port and port not in (80, 443):
        hits.append((10, f"Uses an unusual port ({port})"))

    score = min(100, sum(p for p, _ in hits))
    label, icon, level = verdict_for(score)
    hits.sort(reverse=True)
    return {
        "score": score, "verdict": label, "icon": icon, "level": level,
        "reasons": hits, "good": good,
        "features": {"Domain / host": host, "URL length": n, "Protocol": scheme.upper(),
                     "Subdomains": len(sub_labels), "Keywords found": len(found),
                     "Special characters": specials, "IP address used": "Yes" if is_ip else "No"},
    }


# (category, points, regex patterns)
EMAIL_RULES = [
    ("Urgent / threatening language", 20, [
        r"\burgent(ly)?\b", r"\bimmediate(ly)?\b", r"within \d+ (hours?|days?|minutes?)", r"act now",
        r"final (notice|warning)", r"(will be|been) (suspended|blocked|locked|deactivated|closed)",
        r"legal action", r"last chance", r"expires? (today|soon)"]),
    ("Requests sensitive information (password / OTP / bank details)", 30, [
        r"\botp\b", r"one[- ]time (password|code)", r"\bpassword\b", r"\bpin\b", r"\bcvv\b",
        r"card number", r"account number", r"bank (details|account)", r"aadhaar|\bssn\b", r"credentials"]),
    ("Asks you to verify / update your account", 20, [
        r"verify your", r"confirm your (identity|account|details)",
        r"update your (account|details|information|payment)", r"validate your", r"re-?activate"]),
    ("Fake reward or too-good-to-be-true offer", 20, [
        r"you('ve| have)? won", r"congratulations", r"lottery", r"\bprize\b", r"free gift",
        r"claim your", r"cashback", r"\bwinner\b", r"exclusive offer"]),
    ("Generic greeting (real banks use your name)", 8, [
        r"dear (customer|user|client|member|account holder|sir/madam)"]),
    ("Pressure to click a link", 8, [r"click (here|the link|below)", r"follow the link", r"log ?in (here|below)"]),
]
TYPO_RE = re.compile(r"\b(kindly|recieve|acount|verifiy|securty|informations|costumer|loose your|pls)\b", re.I)


def analyze_email(text):
    findings, total = [], 0
    for cat, pts, patterns in EMAIL_RULES:
        ev = []
        for p in patterns:
            m = re.search(p, text, re.I)
            if m:
                ev.append(m.group(0))
        if ev:
            findings.append({"category": cat, "points": pts, "evidence": ev[:5]})
            total += pts

    # links
    links = []
    for u in URL_RE.findall(text):
        u = u.rstrip(".,;:!?")
        r = analyze_url(u)
        if "error" not in r:
            links.append((u, r))
    bad = [(u, r) for u, r in links if r["score"] >= 30]
    if bad:
        findings.append({"category": "Suspicious link(s) in message", "points": 25,
                         "evidence": [f"{u}  ->  {r['icon']} {r['verdict']} ({r['score']}/100)" for u, r in bad][:4]})
        total += 25

    # language quality
    ev = TYPO_RE.findall(text)
    caps = re.findall(r"\b[A-Z]{4,}\b", text)
    if len(caps) >= 3:
        ev.append("ALL-CAPS words: " + ", ".join(caps[:4]))
    if re.search(r"[!?]{2,}", text):
        ev.append("repeated !!! / ???")
    if ev:
        findings.append({"category": "Spelling / grammar / style abnormalities", "points": 10, "evidence": ev[:5]})
        total += 10

    score = min(100, total)
    label, icon, level = verdict_for(score)
    findings.sort(key=lambda f: -f["points"])
    return {"score": score, "verdict": label, "icon": icon, "level": level,
            "findings": findings, "links": links}
