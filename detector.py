"""
Scam Checker - detection engine (version 2)

Instead of matching a few exact phrases, this version looks for the
TACTICS that scammers use, in any wording:

  urgency, threat, sensitive-detail request, money request,
  reward bait, call-to-action (link/APK/WhatsApp), impersonation,
  and an account/payment "pretext".

Each tactic found adds points. Several tactics together (or dangerous
combinations such as "reward + payment") push the score up quickly.
"""

import re
import difflib
from urllib.parse import urlparse

# ---------------------------------------------------------------------
# 1. Spelling correction for important words (shear -> share, etc.)
# ---------------------------------------------------------------------

VOCAB = [
    "urgent", "urgently", "immediately", "verify", "verification", "account",
    "blocked", "suspended", "password", "arrest", "warrant", "lottery",
    "prize", "claim", "refund", "customs", "money", "share", "transfer",
    "deposit", "winner", "congratulations", "aadhaar", "payment", "delivery",
    "download", "install", "attached", "security", "update", "click",
    "reward", "investment", "guaranteed", "disconnected", "deactivated",
    "registration", "processing", "charges", "identity", "unauthorized",
    "suspicious", "customer", "package", "parcel",
]


def fix_spelling(text):
    """Correct near-miss spellings of important words."""
    def fix(match):
        word = match.group(0)
        low = word.lower()
        if len(low) < 5 or low in VOCAB:
            return word
        close = difflib.get_close_matches(low, VOCAB, n=1, cutoff=0.8)
        if close and close[0][0] == low[0]:
            return close[0]
        return word

    return re.sub(r"[A-Za-z]+", fix, text)


# ---------------------------------------------------------------------
# 2. Tactic definitions
#    name -> (points, reason text, list of regex patterns)
# ---------------------------------------------------------------------

MONEY_SYMBOL = r"(?:₹|\brs\.?\s?\d|\binr\b|\$|\busd\b)"

TACTICS = {
    "urgency": (
        10,
        "Creates pressure to act quickly",
        [
            r"\burgent(?:ly)?\b", r"\bimmediately\b", r"\bright now\b",
            r"\basap\b", r"\bact now\b", r"\bhurry\b", r"\blast chance\b",
            r"\blimited (?:seats|time|slots|offer|period)\b",
            r"\b(?:within|in) \d+ ?(?:hours?|hrs?|minutes?|mins?)\b",
            r"\b(?:update|verify|complete|confirm|pay|claim|redeem|click|register|apply|login|submit) now\b",
            r"\bwithout delay\b", r"\bat once\b", r"\b\d+ (?:slots|seats|spots) left\b",
            r"\b(?:turant|abhi|jaldi|fauran|foran|jald se jald|aaj hi)\b",
            r"\bexpires? (?:today|soon|tonight)\b", r"\bbefore it'?s too late\b",
            r"\bnow!",
        ],
    ),
    "threat": (
        20,
        "Threatens blocking, disconnection, penalty or loss of access",
        [
            r"\b(?:will be|has been|have been|is being|been|gets?|is|are|got|was) "
            r"(?:blocked|suspended|disconnected|deactivated|terminated|closed|"
            r"frozen|locked|restricted|cancelled|canceled)\b",
            r"\blegal action\b", r"\barrest\b", r"\bwarrant\b",
            r"\bcase (?:will be|has been) (?:filed|registered)\b",
            r"\bpenalty\b", r"\bfine of\b",
            r"\bavoid (?:returning|penalty|suspension|disconnection|closure|"
            r"cancellation)\b",
            r"\bunauthori[sz]ed access\b",
            r"\bfeatures? may be (?:temporarily )?(?:unavailable|restricted|disabled)\b",
            r"\bto prevent\b",
            r"\baccount (?:will|may) (?:be )?(?:blocked|closed|suspended)\b",
            r"\bon hold\b", r"\bwill be cut\b", r"\bcut off\b",
            r"\bto be (?:disconnected|blocked|suspended|deactivated|cancelled)\b",
            r"\b(?:police |fir |legal |court |cyber )?case\b[^.!?\n]{0,20}\b(?:registered|filed|against you)\b",
            r"\b(?:held|detained|seized|stuck|stopped) (?:at|by|in) (?:the )?customs\b",
            r"\b(?:band|block|bandh|suspend|disconnect|deactivate) ho (?:jayega|jaega|jayegi|jaegi|sakta|sakti)\b",
            r"\bkat (?:jayega|jaega|jayegi|jaegi)\b", r"\bband kar diya\b",
            r"\b(?:aaj raat|raat tak)\b",
        ],
    ),
    "sensitive": (
        30,
        "Asks you to share sensitive details (OTP, PIN, Aadhaar, bank details or password)",
        [
            r"\b(?:share|send|enter|provide|submit|give|tell|confirm|reply with|"
            r"forward|read out)\b[^.!?\n]{0,30}"
            r"\b(?:otp|pin\b(?!\s+(?:code|location|point|drop|this|message))|cvv|password|passcode|aadhaar|aadhar|pan card|pan number|"
            r"card number|card details|bank details|bank credentials|bank login|bank account|account number|"
            r"upi pin|ifsc|login details|credentials|net banking)\b",
            r"\b(?:needs?|requires?|required|asks? for)\b[^.!?\n]{0,20}\b(?:card details|card number|bank details|otp|cvv|password|aadhaar|aadhar)\b",
            r"\b(?:share|send|tell|read out|forward|give)\b[^.!?\n]{0,15}\b(?:the |this |that )?(?:code|number)\b[^.!?\n]{0,25}\b(?:received|sent|got|on your phone|by sms|via sms)\b",
            r"\b(?:otp|pin|cvv|password|aadhaar|aadhar) (?:batao|bhejo|bataiye|dijiye|dena|do|share karo|send karo)\b",
            r"\b(?:register|apply|login|log in|upload|link|verify)\b[^.!?\n]{0,30}"
            r"\b(?:aadhaar|aadhar|pan card|bank details|bank credentials|card details|bank account)\b",
            r"\b(?:share|give|read out|tell|forward)\b (?:it|this|the code|the otp)"
            r"[^.!?\n]{0,30}\b(?:to|with) (?:the |our )?"
            r"(?:agent|executive|caller|representative|team|support|delivery)\b",
        ],
    ),
    "money": (
        25,
        "Asks you to pay or transfer money, or pay a fee or deposit",
        [
            r"\b(?:pay|transfer|send|deposit|remit)\b[^.!?\n]{0,40}" + MONEY_SYMBOL,
            r"\b(?:registration|processing|verification|delivery|redelivery|release|"
            r"clearance|activation|joining|security|handling|refundable) "
            r"(?:fee|fees|charges?|deposit|amount)\b",
            r"\brefundable\b[^.!?\n]{0,25}\bdeposit\b",
            r"\b(?:fee|charges?|deposit) (?:of|is|are) (?:required|compulsory|mandatory)\b",
            r"\b(?:fee|charges?|deposit)\b[^.!?\n]{0,15}" + MONEY_SYMBOL + r"[^.!?\n]{0,20}required",
            r"\binvest\b[^.!?\n]{0,30}" + MONEY_SYMBOL,
            r"\bupi id\b",
            r"\bsend (?:me )?(?:some )?(?:money|cash)\b",
            r"\bbuy\b[^.!?\n]{0,25}\b(?:gift cards?|vouchers?)\b",
            r"\bsend\b[^.!?\n]{0,15}\b(?:btc|bitcoin|usdt|eth|crypto)\b",
            r"\b(?:paise|paisa|rupaye|rupay|raqam) (?:bhejo|bhej do|transfer|send|dijiye|do)\b",
            r"\bpay (?:now|immediately|today|online|here|the (?:amount|bill|fine|fee|dues))\b",
        ],
    ),
    "reward": (
        30,
        "Promises a prize, reward, easy money or guaranteed returns",
        [
            r"\bcongratulations\b(?!\s+(?:on|to|for)\b)",
            r"\byou(?:'ve| have| are| were) (?:won|been selected|selected|chosen)\b",
            r"\b(?:has|have) won\b", r"\blucky (?:winner|draw|customer|user)\b",
            r"\blottery\b", r"\bkbc\b", r"\bgiveaway\b",
            r"\bfree (?:iphone|gift|money|recharge|data|laptop|phone|voucher|cash|"
            r"gold|ticket)\b",
            r"\bguaranteed (?:returns?|profit|income|job|money)\b",
            r"\brisk[- ]free\b", r"\b100% (?:safe|guaranteed|risk)",
            r"\bearn(?:ing)?\b[^.!?\n]{0,40}\b(?:daily|per day|per hour|per month|a month|weekly|monthly|from home)\b",
            r"\b(?:get|receive)\b[^.!?\n]{0,25}\bback\b[^.!?\n]{0,15}\b(?:double|instantly|\d+x)\b",
            r"\bdouble your money\b", r"\bno experience\b",
            r"\bwork from home\b",
            r"\b(?:distributing|giving away)\b[^.!?\n]{0,40}" + MONEY_SYMBOL,
            r"\binvest\b[^.!?\n]{0,50}\b(?:get|earn|receive|returns?)\b[^.!?\n]{0,40}"
            r"(?:" + MONEY_SYMBOL + r"|\d+x|\d+%)",
            r"\bclaim your\b",
            r"\byou(?:'ve| have)? won\b(?![^.!?\n]{0,15}\b(?:match|game|race|toss|trophy|medal|debate|bet|argument|case|election|quiz|competition|contest|tournament|hackathon|finals?)\b)",
            r"\bwon\b[^.!?\n]{0,20}(?:" + MONEY_SYMBOL + r"|lakh|crore|million)",
            r"\bwin\b[^.!?\n]{0,20}" + MONEY_SYMBOL,
            r"\bwin\b[^.!?\n]{0,20}\b(?:iphone|gift|car|laptop|phone|prize|cash|gold|voucher|reward)\b",
            r"\binstant loan\b|\bpre-?approved loan\b|\bloan\b[^.!?\n]{0,30}\b(?:no documents?|without documents?|no cibil)\b",
            r"\b(?:inaam|inam|jeeta hai|jeet gaye|jackpot)\b",
            r"\b(?:data entry|typing|part[- ]time|online|home[- ]based) (?:job|work)\b",
            r"\bjob offer\b", r"\boffer letter\b",
            r"\breceived " + MONEY_SYMBOL,
        ],
    ),
    "reward_weak": (
        10,
        "Mentions a prize, winner or selection",
        [
            r"\bwinners?\b", r"\bprize\b", r"\bselected for\b", r"\bshortlisted\b",
            r"\bcashback\b", r"\bloan\b[^.!?\n]{0,30}\bapproved\b",
            r"\bselected\b",
        ],
    ),
    "cta": (
        10,
        "Pushes you to click a link, open an attachment or contact them on chat apps",
        [
            r"\bclick (?:here|on|to|the link|link|below|this)\b", r"\bpress \d\b",
            r"\b(?:link (?:par|pe) click|click karo|download karo|install karo)\b", r"\btap (?:here|the link)\b",
            r"\bdownload\b", r"\binstall\b",
            r"\battached\b", r"\battachment\b",
            r"\bopen the (?:file|link|attachment)\b",
            r"\b(?:use|using|via|through|from|at) this link\b",
            r"\b(?:whatsapp|telegram)\b",
            r"\bcall (?:this|the) number\b",
            r"\bcall\b[^.!?\n]{0,20}\d[\d\s-]{8,}", r"\bscan (?:the |this )?qr\b",
            r"\bregister now\b", r"\bapply now\b",
            r"\b(?:complete|submit)\b[^.!?\n]{0,25}\b(?:profile|form|documents)\b",
        ],
    ),
    "impersonation": (
        20,
        "Pretends to be an authority, a company team, or someone you know",
        [
            r"\bthis is (?:your )?(?:college |school |company )?"
            r"(?:principal|boss|manager|ceo|director|hod|professor|dean|chairman|"
            r"sir|madam|officer)\b",
            r"\bi am (?:currently )?in a meeting\b", r"\bi(?:'ll| will) explain later\b",
            r"\bsecurity team\b", r"\bcustomer (?:care|support|service)\b",
            r"\bsupport team\b", r"\bour team\b", r"\bcalling from\b",
            r"\b(?:external|third[- ]party) (?:onboarding |verification )?partner\b",
            r"\bdear (?:customer|user|account holder|valued customer|sir/madam)\b",
            r"\bvalued customer\b",
            r"\b(?:this is my new number|new number|lost my phone|changed my number)\b", r"\bofficial (?:representative|executive)\b",
            r"\b(?:cbi|ncb|customs|income tax|police|trai|rbi) (?:officer|department|dept|office|team)\b",
            r"\bneed (?:money|cash) urgently\b",
            r"\bi(?:'m| am) in (?:trouble|danger|hospital|an accident)\b",
            r"\bdo me a favou?r\b", r"\bsend me the (?:codes?|pin)\b",
            r"\btalk to (?:an? |our |the )?(?:executive|agent|officer|representative)\b",
            r"\b(?:your|my) (?:child|son|daughter|husband|wife|brother|sister|father|mother)\b[^.!?\n]{0,30}\b(?:accident|hospital|arrested|kidnapped|in trouble)\b",
            r"\bmet with an accident\b",
            r"\b(?:epfo|uidai|rbi|npci|irdai|sebi)\b[^.!?\n]{0,15}\b(?:alert|notice|team|department|dept|office|update)\b",
            r"\bsend me\b[^.!?\n]{0,20}\b(?:money|cash|gift cards?)\b",
        ],
    ),
    "pretext": (
        15,
        "Uses an account, payment or security problem as a reason to act",
        [
            r"\bkyc\b", r"\blogin attempt\b", r"\bnew device\b",
            r"\bsign-?in\b[^.!?\n]{0,50}\b(?:mismatch|different|unusual|new)\b",
            r"\b(?:mismatch|discrepancy)\b[^.!?\n]{0,60}"
            r"\b(?:device|profile|information|details|record)\b",
            r"\bunusual (?:transaction|activity|login)\b",
            r"\bunauthori[sz]ed (?:transaction|activity|login|payment|debit)\b",
            r"\bsuspicious (?:activity|login|transaction|order)\b",
            r"\baadhaar (?:verification|update|linking)\b",
            r"\b(?:epfo|pf|pension|provident fund)\b[^.!?\n]{0,40}\b(?:released|credited|pending|withdraw|claim)\b",
            r"\bverify your (?:identity|account|details|kyc|information|number)\b",
            r"\baccount (?:verification|update)\b",
            r"\bbilling (?:profile|information|details)\b",
            r"\b(?:outdated|incorrect|incomplete) (?:information|details|address|record)\b",
            r"\bupdate your (?:details|information|payment|billing|profile|address|account)\b",
            r"\bpayment\b[^.!?\n]{0,40}\b(?:pending|failed|declined|overdue|unpaid)\b",
            r"\bunpaid (?:bill|amount|dues?)\b",
            r"\bsettlement\b",
            r"\bkyc\b[^.!?\n]{0,25}\b(?:expired|expires?|expiring|will expire|pending|incomplete|not updated|invalid)\b",
            r"\b(?:refund|cashback|reward points?)\b[^.!?\n]{0,40}\b(?:pending|expire|expires|claim|credited|processed|approved)\b",
            r"\b(?:kyc|account) (?:update|verify|verification) karo\b",
            r"\bupdate (?:payment|billing) (?:details|information)\b",
            r"\b(?:invoice|receipt|statement|payment details)\b[^.!?\n]{0,60}\b(?:attached|confirm|review|open)\b",
            r"\b(?:attached|attachment)\b[^.!?\n]{0,40}\b(?:invoice|receipt|statement|payment details)\b",
            r"\btransaction\b[^.!?\n]{0,30}\b(?:reversed|failed|pending|on hold)\b",
            r"\bif (?:this|it) (?:was not|wasn'?t) you\b",
            r"\bif you did not (?:make|authori[sz]e|do)\b",
            r"\bregistered (?:device|mobile number)\b[^.!?\n]{0,40}\b(?:mismatch|verify|update)\b",
        ],
    ),
}

APK_PATTERN = r"\.apk\b|\bapk\b"

# Always Dangerous, whatever else is in the message
CRITICAL_REGEXES = [
    r"digital arrest",
    r"(arrest|warrant)[^.!?\n]{0,40}(cbi|police|customs|ncb|court)",
    r"(cbi|police|customs|ncb)[^.!?\n]{0,40}(arrest|warrant)",
    r"do not (?:tell|inform|disconnect|hang up)[^.!?\n]{0,30}(?:anyone|family|call)",
]

# ---------------------------------------------------------------------
# 3. Link checks
# ---------------------------------------------------------------------

SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "rb.gy", "is.gd"]

SUSPICIOUS_TLDS = [".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq",
                   ".click", ".work", ".loan", ".buzz", ".rest", ".icu", ".site"]

BRANDS = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "sbicard.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "gpay": ["pay.google.com"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "axis": ["axisbank.com"],
    "kotak": ["kotak.com"],
    "amazon": ["amazon.in", "amazon.com"],
    "flipkart": ["flipkart.com"],
    "paypal": ["paypal.com"],
    "irctc": ["irctc.co.in"],
    "aadhaar": ["uidai.gov.in"],
}


def check_urls(text):
    """Look at every link in the text. Returns (points, reasons, fake_brand)."""
    points = 0
    reasons = []
    fake_brand = False
    lower = text.lower()

    urls = re.findall(r"(?:https?://|www\.)[^\s]+", text, re.IGNORECASE)
    urls = [u.rstrip(".,);!?") for u in urls]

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
            reasons.append("Link contains '@', a trick to hide the real site")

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
                fake_brand = True
                reasons.append(f"Looks like a fake {brand.upper()} website: {host}")

    return min(points, 60), reasons, fake_brand


# ---------------------------------------------------------------------
# 4. Advice
# ---------------------------------------------------------------------

ADVICE = {
    "Very Low Risk": [
        "No known scam signs were found, but no checker can guarantee a message is safe.",
        "If it asks for money, OTP or personal details, verify it yourself first.",
    ],
    "Low Risk": [
        "A few minor warning signs were found. Read the message carefully.",
        "Do not share OTP, PIN or passwords, and check links before opening them.",
    ],
    "Medium Risk": [
        "Do not click any links, open attachments or reply yet.",
        "Contact the company using the number on its official website or app.",
        "Never share OTP, PIN, CVV or passwords with anyone.",
    ],
    "High Risk": [
        "Do NOT click links, open files, call back, or send money.",
        "Real police, CBI or banks never ask for money or OTP over a call or message.",
        "Block the sender and report at cybercrime.gov.in or call 1930.",
    ],
    "Critical Risk": [
        "This is almost certainly a scam. Do NOT click, call back, pay or share anything.",
        "Real police, CBI or banks never ask for money or OTP over a call or message.",
        "Block the sender and report at cybercrime.gov.in or call 1930 immediately.",
    ],
}


# ---------------------------------------------------------------------
# 5. Main function
# ---------------------------------------------------------------------

def find_tactics(text):
    """Return {tactic_name: matched_snippet} for every tactic found."""
    lower = text.lower()
    found = {}
    for name, (_, _, patterns) in TACTICS.items():
        for pattern in patterns:
            for m in re.finditer(pattern, lower):
                if name == "sensitive":
                    # "don't share your password" is a warning, not a request
                    before = lower[max(0, m.start() - 25):m.start()]
                    if re.search(r"(?:don'?t|do not|never|not)\s+(?:\w+\s+){0,2}$", before):
                        continue
                found[name] = m.group(0).strip()
                break
            if name in found:
                break
    # "share the wifi password" is an everyday message, not a scam
    if "sensitive" in found and re.search(r"wi-?fi|hotspot", lower) \
            and re.search(r"\bpassword\b", found["sensitive"]) \
            and not re.search(r"bank|card|account|otp|pin|cvv|aadhaar", found["sensitive"]):
        del found["sensitive"]
    return found


def is_genuine_otp_message(lower, has_url):
    """A normal bank OTP SMS: contains the code and tells you NOT to share it."""
    has_code = re.search(
        r"\b(?:otp|one[- ]time password|verification code)\b[^.!?\n]{0,30}\b\d{4,8}\b",
        lower,
    )
    warns = re.search(r"\bdo not share\b|\bnever share\b|\bdon'?t share\b", lower)
    return bool(has_code and warns and not has_url)


def analyze_text(text):
    fixed = fix_spelling(text)
    lower = fixed.lower()

    reasons = []
    score = 0

    tactics = find_tactics(fixed)

    # Tactic points
    for name, snippet in tactics.items():
        points, reason, _ = TACTICS[name]
        score += points
        reasons.append(f"{reason} (found: \"{snippet[:40]}\")")

    # APK files are especially risky
    has_apk = bool(re.search(APK_PATTERN, lower))
    if has_apk:
        score += 15
        reasons.append("Asks you to install an APK file, a common way to install malware")

    # Links
    url_points, url_reasons, fake_brand = check_urls(text)
    score += url_points
    reasons.extend(url_reasons)
    has_url = bool(re.search(r"https?://|www\.", lower))

    # Style: shouting and many exclamation marks
    letters = [c for c in text if c.isalpha()]
    if len(letters) >= 20 and sum(c.isupper() for c in letters) / len(letters) > 0.6:
        score += 8
        reasons.append("Too many CAPITAL letters, used to create panic")
    if text.count("!") >= 3:
        score += 5
        reasons.append("Excessive exclamation marks")

    # Several tactics together
    n = len(tactics)
    if n >= 3:
        score += 10
        reasons.append(f"{n} different scam tactics used together")
    if n >= 4:
        score += 10

    if "pretext" in tactics and "cta" in tactics:
        score += 15
        reasons.append("Uses an account/payment problem and asks you to open or click something")
    if "pretext" in tactics and "threat" in tactics:
        score += 10

    # Floors for dangerous combinations
    t = set(tactics)
    if "reward_weak" in t and t & {"money", "cta", "sensitive", "urgency", "threat",
                                   "impersonation", "pretext"}:
        t.add("reward")
    floor = 0

    # A threat against an account/SIM/service is suspicious by itself
    threat_obj = "threat" in t and bool(re.search(
        r"\b(?:account|card|sim|wallet|aadhaar|aadhar|connection|upi|number|pan|"
        r"service|profile|access|kyc|bijli|electricity|power|bill)\b", lower))
    if threat_obj:
        floor = max(floor, 30)
        if t & {"cta", "pretext", "urgency", "money", "sensitive", "impersonation"}:
            floor = max(floor, 60)

    # Real-looking pressure about KYC/billing/security problems
    if {"pretext", "urgency"} <= t:
        floor = max(floor, 40)

    # A bad link together with any scam tactic
    if url_points >= 25 and t:
        floor = max(floor, 60)
    if "sensitive" in t:
        floor = max(floor, 45)
        if re.search(r"\b(?:otp|pin|cvv|password|passcode)\b", tactics["sensitive"]):
            floor = max(floor, 70)
        if t & {"urgency", "threat", "pretext", "impersonation", "reward", "cta", "money"}:
            floor = max(floor, 70)
    if {"reward", "money"} <= t:
        floor = max(floor, 70)
    if "money" in t and t & {"reward", "impersonation", "threat", "cta", "pretext"}:
        floor = max(floor, 60)
    if {"money", "urgency"} <= t:
        floor = max(floor, 50)
    if "reward" in t and t & {"cta", "urgency", "threat", "impersonation", "pretext"}:
        floor = max(floor, 50)
    if "reward" in t and "cta" in t:
        floor = max(floor, 60)
    if "reward" in t:
        floor = max(floor, 30)
    if has_apk:
        floor = max(floor, 70)
    if fake_brand:
        floor = max(floor, 65)
    if any(re.search(p, lower) for p in CRITICAL_REGEXES):
        floor = max(floor, 70)
        reasons.append("Critical warning sign: this matches a very common scam tactic")

    score = max(score, floor)

    # Genuine bank OTP messages should not be flagged
    if is_genuine_otp_message(lower, has_url) and "sensitive" not in t and "money" not in t:
        score = 5
        reasons = ["Looks like a normal OTP message that warns you not to share the code"]

    # Never show 0: no checker can promise a message is completely safe
    score = max(2, min(score, 100))

    if score < 10:
        level = "Very Low Risk"
    elif score < 30:
        level = "Low Risk"
    elif score < 60:
        level = "Medium Risk"
    elif score < 80:
        level = "High Risk"
    else:
        level = "Critical Risk"

    if not reasons:
        reasons.append("No warning signs were detected in this message.")

    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "advice": ADVICE[level],
    }
