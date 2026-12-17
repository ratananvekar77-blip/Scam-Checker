import difflib
import re
from urllib.parse import urlparse


# ---------- Detection data ----------

# phrase -> risk points
KEYWORDS = {
    "urgent": 10,
    "immediately": 8,
    "act now": 10,
    "within 24 hours": 12,
    "account blocked": 15,
    "account suspended": 15,
    "blocked": 8,
    "suspended": 8,
    "kyc": 12,
    "verify now": 12,
    "verify your": 10,
    "otp": 12,
    "cvv": 20,
    "upi pin": 20,
    "atm pin": 20,
    "lottery": 15,
    "you have won": 15,
    "prize": 10,
    "claim your": 10,
    "click here": 8,
    "digital arrest": 25,
    "arrest warrant": 20,
    "cbi": 12,
    "customs": 8,
    "money laundering": 15,
    "gift card": 15,
    "processing fee": 15,
    "send money": 15,
    "work from home": 8,
    "earn daily": 12,
    "guaranteed returns": 15,
}

SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "rb.gy", "is.gd"]

SUSPICIOUS_TLDS = [".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq",
                   ".click", ".work", ".loan", ".buzz", ".rest"]

# brand name -> its real domains
BRANDS = {
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "amazon": ["amazon.in", "amazon.com"],
    "flipkart": ["flipkart.com"],
    "paypal": ["paypal.com"],
    "irctc": ["irctc.co.in"],
}

# regex pattern -> (points, reason)
PATTERNS = [
    (r"(share|send|enter|provide|tell).{0,20}(otp|cvv|pin|password|card number)",
     25, "Asks you to share a sensitive detail (OTP, PIN, CVV or password)"),
    (r"(pay|transfer|deposit|send|fee).{0,30}(₹|rs\.?|inr|\$)\s?\d",
     15, "Asks you to pay or transfer money"),
]

# Any one of these means "Dangerous" no matter what else is in the message
CRITICAL_REGEXES = [
    r"(share|send|enter|provide|tell).{0,20}(otp|cvv|pin|password|card number)",
    r"digital arrest",
    r"(arrest|warrant).{0,40}(cbi|police|customs|ncb|court)",
    r"(cbi|police|customs|ncb).{0,40}(arrest|warrant)",
    r"do not (tell|inform|disconnect|share).{0,30}(anyone|family|call)",
]

ADVICE = {
        "No Scam Signs Found": [
        "No known scam signs were found, but this does not guarantee it is safe.",
        "If the message asks for money, OTP or personal details, verify it yourself first.",
    ],
    "Suspicious": [
        "Do not click any links or reply yet.",
        "Contact the company using the number on its official website.",
        "Never share OTP, PIN, CVV or passwords with anyone.",
    ],
    "Dangerous": [
        "Do NOT click links, call back, or send money.",
        "Real police, CBI or banks never ask for money or OTP over a call or message.",
        "Block the sender and report at cybercrime.gov.in or call 1930.",
    ],
}
# ---------- Helper functions ----------

def check_urls(text):
    """Look at every link in the text. Returns (points, reasons)."""
    points = 0
    reasons = []
    lower = text.lower()

    urls = re.findall(r"(?:https?://|www\.)[^\s]+", text, re.IGNORECASE)
    urls = [u.rstrip(".,);!?") for u in urls]

    # shorteners written without http, e.g. "bit.ly/abc"
    for s in SHORTENERS:
        if s in lower and not any(s in u.lower() for u in urls):
            urls.append(s)

    for url in urls:
        full = url if "://" in url else "http://" + url
        host = (urlparse(full).hostname or "").lower()

        if any(host == s or host.endswith("." + s) for s in SHORTENERS):
            points += 15
            reasons.append(f"Shortened link hides the real destination: {host}")

        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            points += 25
            reasons.append("Link uses an IP address instead of a website name")

        if "@" in url:
            points += 20
            reasons.append("Link contains '@', a common trick to hide the real site")

        if url.lower().startswith("http://"):
            points += 10
            reasons.append("Link does not use secure HTTPS")

        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            points += 15
            reasons.append(f"Link ends with a risky domain type: {host}")

        if host.count("-") >= 2:
            points += 10
            reasons.append("Link has many hyphens, common in fake sites")

        if host.count(".") >= 4:
            points += 10
            reasons.append("Link has too many subdomains")

        if host.startswith("xn--") or ".xn--" in host:
            points += 15
            reasons.append("Link uses disguised (punycode) characters")

        for brand, real_domains in BRANDS.items():
            is_real = any(host == d or host.endswith("." + d) for d in real_domains)
            if brand in host and not is_real:
                points += 30
                reasons.append(f"Looks like a fake {brand.capitalize()} website: {host}")

    return min(points, 60), reasons


def check_keywords(text):
    points = 0
    reasons = []
    lower = text.lower()

    for phrase, value in KEYWORDS.items():
        if re.search(r"\b" + re.escape(phrase) + r"\b", lower):
            points += value
            reasons.append(f"Suspicious phrase found: \"{phrase}\"")

    return min(points, 60), reasons


def check_patterns(text):
    points = 0
    reasons = []
    lower = text.lower()

    for pattern, value, reason in PATTERNS:
        if re.search(pattern, lower):
            points += value
            reasons.append(reason)

    letters = [c for c in text if c.isalpha()]
    if len(letters) >= 20:
        caps_ratio = sum(c.isupper() for c in letters) / len(letters)
        if caps_ratio > 0.6:
            points += 8
            reasons.append("Too many CAPITAL letters, used to create panic")

    if text.count("!") >= 3:
        points += 5
        reasons.append("Excessive exclamation marks")

    return points, reasons

IMPORTANT_WORDS = [
    "share", "send", "immediately", "urgent", "verify", "account",
    "blocked", "suspended", "password", "arrest", "warrant",
    "lottery", "prize", "claim", "refund", "customs", "money",
]

PRESSURE_WORDS = ["verify", "urgent", "immediately", "blocked",
                  "suspended", "account", "share", "send"]


def fix_spelling(text):
    """Correct near-miss spellings of important scam words (shear -> share)."""
    def fix(match):
        word = match.group(0)
        low = word.lower()
        if len(low) < 5 or low in IMPORTANT_WORDS:
            return word
        close = difflib.get_close_matches(low, IMPORTANT_WORDS, n=1, cutoff=0.8)
        return close[0] if close else word

    return re.sub(r"[A-Za-z]+", fix, text)


# ---------- Main function -----


def analyze_text(text):
    fixed = fix_spelling(text)      # used for words and patterns
    lower = fixed.lower()

    score = 0
    reasons = []

    for points, found in (
        check_keywords(fixed),
        check_urls(text),           # links use the original text
        check_patterns(fixed),
    ):
        score += points
        reasons.extend(found)

    # Critical red flags force a high score
    if any(re.search(p, lower) for p in CRITICAL_REGEXES):
        score = max(score, 70)
        reasons.append("Critical warning sign: this matches a very common scam tactic")

    # Sensitive detail + pressure words together = high risk
    has_sensitive = re.search(r"\b(otp|cvv|pin|password)\b", lower)
    pressure_count = sum(1 for w in PRESSURE_WORDS if w in lower)
    if has_sensitive and pressure_count >= 2:
        score = max(score, 65)
        reasons.append("Mentions a sensitive detail (OTP/PIN/CVV/password) with pressure words")

    score = min(score, 100)

    if score < 30:
        level = "No Scam Signs Found"
    elif score < 60:
        level = "Suspicious"
    else:
        level = "Dangerous"

    if not reasons:
        reasons.append("No known scam patterns found.")

    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "advice": ADVICE[level],
    }