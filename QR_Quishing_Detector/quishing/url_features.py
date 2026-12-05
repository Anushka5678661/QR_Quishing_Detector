"""Units I, II and III - turns a URL string into a dictionary of features.

Parsing is done with regular expressions (Unit III) and the data is kept in
tuples, sets, lists and dictionaries (Unit II).

Member 2 (ML) should use the same feature names: see ML_FEATURE_NAMES and
features_to_vector() at the bottom of this file.
"""

import re

# ---------------------------------------------------------------- constants
SUSPICIOUS_KEYWORDS = (
    "login", "signin", "verify", "secure", "account", "update", "password",
    "confirm", "billing", "wallet", "suspend", "unlock", "prize", "reward",
    "claim", "airdrop", "payment", "bank",
)

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly", "goo.gl",
    "buff.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "zip",
    "loan", "country", "support", "icu",
}

BRAND_NAMES = (
    "paypal", "amazon", "google", "microsoft", "apple", "netflix", "facebook",
    "instagram", "whatsapp", "paytm", "hdfc", "icici", "sbi",
)

SECOND_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "com.au", "co.in", "org.in", "net.in", "ac.in",
    "gov.in", "co.jp", "com.br",
}

SPECIAL_CHARACTERS = "@-_?=&%~#$!*+"

URL_PATTERN = re.compile(
    r"^(?:(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*)://)?"
    r"(?P<userinfo>[^/?#@\s]*@)?"
    r"(?P<host>[^/?#:@\s]+)"
    r"(?::(?P<port>\d{1,5}))?"
    r"(?P<path>/[^?#\s]*)?"
    r"(?:\?(?P<query>[^#\s]*))?"
    r"(?:#\S*)?$"
)

IPV4_PATTERN = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
ODD_IP_PATTERN = re.compile(r"^(0x[0-9a-f]+|\d{8,10})$")      # hex / decimal IPs

# features that are plain numbers (used by the ML member)
ML_FEATURE_NAMES = [
    "url_length", "domain_length", "num_dots", "num_subdomains", "has_ip",
    "uses_https", "num_keywords", "num_special_chars", "num_digits",
    "num_digits_in_domain", "num_hyphens_in_domain", "is_shortener",
    "suspicious_tld", "path_depth", "num_query_params", "has_at_symbol",
    "has_punycode", "has_port", "brand_mismatch",
]


# ---------------------------------------------------------------- helpers
def is_ip_address(host):
    """True if the host is an IPv4 address (or a hex/decimal disguised one)."""
    match = IPV4_PATTERN.match(host)
    if match:
        return all(int(part) <= 255 for part in match.groups())
    return ODD_IP_PATTERN.match(host) is not None


def get_registered_domain(host):
    """'login.shop.example.co.uk' -> 'example.co.uk' ; 'a.b.site.com' -> 'site.com'."""
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in SECOND_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def count_chars(text, *characters):
    """Count how many times any of the given characters appear in text."""
    return sum(1 for ch in text if ch in characters)


def parse_url(url):
    """Split a URL into scheme/host/port/path/query. Raises ValueError if it is not a URL."""
    url = url.strip()
    if not url:
        raise ValueError("The QR code is empty.")

    match = URL_PATTERN.match(url)
    if match is None:
        raise ValueError("The QR content is not a web URL: " + url[:60])

    parts = match.groupdict()
    host = parts["host"].lower().rstrip(".")
    if "." not in host and not is_ip_address(host):
        raise ValueError("The QR content is not a web URL: " + url[:60])

    return {
        "scheme": (parts["scheme"] or "").lower(),
        "host": host,
        "port": parts["port"] or "",
        "path": parts["path"] or "",
        "query": parts["query"] or "",
    }


# ---------------------------------------------------------------- main function
def extract_features(url, keywords=SUSPICIOUS_KEYWORDS):
    """Return a dictionary with all URL features used by the rules."""
    url = url.strip()
    parsed = parse_url(url)
    host = parsed["host"]
    lowered = url.lower()
    labels = host.split(".")
    has_ip = is_ip_address(host)

    registered = host if has_ip else get_registered_domain(host)
    registered_name = registered.split(".")[0]
    tld = "" if has_ip else labels[-1]
    num_subdomains = 0 if has_ip else len(labels) - len(registered.split("."))

    keywords_found = list(filter(lambda word: word in lowered, keywords))

    brand_found = ""
    for brand in BRAND_NAMES:
        if brand in host and registered_name != brand:
            brand_found = brand
            break

    path_parts = [piece for piece in parsed["path"].split("/") if piece]
    query_params = [piece for piece in parsed["query"].split("&") if piece]

    features = {
        # raw text pieces (not used by ML, used for explanations)
        "url": url,
        "scheme": parsed["scheme"],
        "host": host,
        "registered_domain": registered,
        "tld": tld,
        "keywords_found": keywords_found,
        "keywords_text": ", ".join(keywords_found),
        "brand_found": brand_found,
        # numeric / flag features (flags are 0 or 1)
        "url_length": len(url),
        "domain_length": len(host),
        "num_dots": url.split("//")[-1].split("/")[0].count("."),
        "num_subdomains": num_subdomains,
        "has_ip": int(has_ip),
        "uses_https": int(parsed["scheme"] == "https"),
        "uses_http_only": int(parsed["scheme"] == "http"),
        "num_keywords": len(keywords_found),
        "num_special_chars": count_chars(url, *SPECIAL_CHARACTERS),
        "num_digits": len(list(filter(str.isdigit, url))),
        "num_digits_in_domain": 0 if has_ip else len(list(filter(str.isdigit, host))),
        "num_hyphens_in_domain": host.count("-"),
        "is_shortener": int(registered in SHORTENER_DOMAINS),
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "path_depth": len(path_parts),
        "num_query_params": len(query_params),
        "has_at_symbol": int("@" in url),
        "has_punycode": int("xn--" in host),
        "has_port": int(parsed["port"] != ""),
        "brand_mismatch": int(brand_found != ""),
    }
    return features


def features_to_vector(features):
    """List of numbers in the fixed order of ML_FEATURE_NAMES (for Member 2's model)."""
    return [features[name] for name in ML_FEATURE_NAMES]
