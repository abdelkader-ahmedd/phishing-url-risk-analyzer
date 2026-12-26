"""Small built-in brand list for impersonation heuristics.

This is deliberately tiny and illustrative. It is not a threat-intelligence
feed and absence from this list means nothing about a URL's safety.
"""

from __future__ import annotations

# brand token -> official registrable domains (exact suffix match)
BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "outlook.com"),
    "apple": ("apple.com", "icloud.com"),
    "google": ("google.com", "google.co.uk", "youtube.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.de"),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "netflix": ("netflix.com",),
    "chase": ("chase.com", "jpmorganchase.com"),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "github": ("github.com",),
    "linkedin": ("linkedin.com",),
    "dropbox": ("dropbox.com",),
    "adobe": ("adobe.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
}

# TLDs that appear disproportionately in abuse reports. A hit is a weak
# signal only (weight is low) -- plenty of legitimate sites use them.
SUSPICIOUS_TLDS = frozenset(
    {
        "zip", "mov", "xyz", "top", "click", "loan", "work", "party",
        "gq", "tk", "ml", "cf", "ga", "buzz", "icu", "rest", "sbs",
        "cam", "quest", "bond", "cfd",
    }
)

SHORTENER_HOSTS = frozenset(
    {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly", "is.gd", "ow.ly"}
)

# Credential / urgency lure words looked for in host labels, path and query.
LURE_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "account", "update", "password", "passwd", "confirm", "billing",
    "wallet", "recover", "unlock", "suspended", "urgent", "prize",
    "free", "claim", "authenticate", "credential",
)

REDIRECT_PARAMETERS = frozenset(
    {
        "url", "redirect", "redirect_url", "redirect_uri", "next",
        "return", "return_url", "returnurl", "continue", "dest",
        "destination", "target", "goto", "r", "u", "link", "out",
    }
)
