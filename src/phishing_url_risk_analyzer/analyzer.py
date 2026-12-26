"""Offline, explainable phishing-URL heuristics.

The analyzer only inspects the URL string. It never fetches the URL,
resolves DNS, or contacts any external service, so it is safe to run on
suspicious links copied from mail/logs without touching the destination.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import parse_qsl, unquote, urlsplit

from .brands import (
    BRAND_DOMAINS,
    LURE_KEYWORDS,
    REDIRECT_PARAMETERS,
    SHORTENER_HOSTS,
    SUSPICIOUS_TLDS,
)
from .models import AnalysisResult, Finding, level_for_score

_DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file"}
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
# Common Cyrillic/Greek letters that visually mimic Latin ones.
_CONFUSABLES = set("аеорсхуіјѕһԁɡոνρτχАВЕКМНОРСТХІЈЅΗ")


def levenshtein(a: str, b: str) -> int:
    """Classic edit distance (insert/delete/substitute), O(len(a)*len(b))."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _registrable(host: str) -> str:
    """Best-effort registrable domain (last two labels).

    Without a public-suffix list this is approximate for e.g. ``co.uk``;
    official-brand checks use suffix matching instead, so the approximation
    only affects which label is treated as the second-level domain.
    """
    labels = [p for p in host.split(".") if p]
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def _is_official(host: str, brand: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in BRAND_DOMAINS[brand])


def _scripts(text: str) -> set[str]:
    scripts = set()
    for ch in text:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        for script in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"):
            if name.startswith(script):
                scripts.add(script)
    return scripts


def _decoded_host(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return host


def analyze_url(raw_url: object) -> AnalysisResult:
    """Analyze one URL string. Malformed input yields findings, not crashes."""
    url = "" if raw_url is None else str(raw_url).strip()
    findings: list[Finding] = []

    def add(code: str, title: str, weight: int, detail: str, evidence: str = "") -> None:
        findings.append(Finding(code, title, weight, detail, evidence))

    def finish(scheme: str, host: str, normalized: str, error: str | None = None) -> AnalysisResult:
        ordered = sorted(findings, key=lambda f: (-f.weight, f.code, f.evidence))
        score = min(100, sum(f.weight for f in ordered))
        return AnalysisResult(
            url=url, normalized_url=normalized, scheme=scheme, host=host,
            score=score, level=level_for_score(score), findings=ordered,
            parse_error=error,
        )

    if not url:
        add("empty_url", "Empty URL", 40, "No URL was supplied, so nothing can be verified.")
        return finish("", "", "", "empty URL")

    if any(ord(c) < 32 or ord(c) == 127 for c in url):
        add("control_characters", "Control characters in URL", 35,
            "Control characters can hide the real destination from a reader.")

    if re.search(r"\s", url):
        add("embedded_whitespace", "Whitespace inside URL", 20,
            "Whitespace inside a URL is unusual and can be used to disguise it.")

    candidate = url
    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url)) or bool(
        re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", url)
    )
    if not has_scheme:
        add("missing_scheme", "Missing scheme", 10,
            "No scheme (https://) was present; the host was assumed for analysis.")
        candidate = "https://" + url.lstrip("/")

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        add("malformed_url", "Malformed URL", 50, f"URL could not be parsed: {exc}")
        return finish("", "", url, str(exc))

    scheme = (parts.scheme or "").lower()
    if scheme in _DANGEROUS_SCHEMES:
        add("dangerous_scheme", "Dangerous scheme", 60,
            f"Scheme '{scheme}:' can execute or embed content instead of loading a page.",
            scheme)
        return finish(scheme, "", url)
    if scheme and scheme not in {"http", "https"}:
        add("unusual_scheme", "Unusual scheme", 25,
            f"Scheme '{scheme}:' is not http/https.", scheme)
    elif scheme == "http":
        add("plain_http", "Plain HTTP", 8,
            "HTTP offers no transport encryption; credential pages should use HTTPS.")

    # --- userinfo / '@' confusion -------------------------------------------
    netloc = parts.netloc
    if "@" in netloc:
        userinfo = netloc.rsplit("@", 1)[0]
        add("userinfo_at_confusion", "'@' userinfo confusion", 35,
            "Text before '@' is userinfo, not the host; attackers put a trusted "
            "name there so the real host is easy to miss.", userinfo)
    if url.count("@") > 1 and "@" in netloc:
        add("multiple_at_signs", "Multiple '@' signs", 10,
            "Several '@' signs make the real host harder to spot.")

    host = (parts.hostname or "").lower().rstrip(".")
    try:
        port = parts.port
    except ValueError as exc:
        add("invalid_port", "Invalid port", 30, f"Port could not be parsed: {exc}")
        port = None

    if not host:
        add("missing_host", "Missing host", 45,
            "No host could be extracted, so the destination cannot be verified.")
        return finish(scheme, "", candidate, "missing host")

    if port is not None and not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)):
        add("nonstandard_port", "Non-standard port", 12,
            f"Port {port} is not the default for {scheme or 'this scheme'}.", str(port))

    decoded_host = _decoded_host(host)
    labels = [p for p in host.split(".") if p]
    decoded_labels = [p for p in decoded_host.split(".") if p]
    tld = labels[-1] if labels else ""
    sld = labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")

    # --- IP / encoded-IP host -------------------------------------------------
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        add("ip_host", "IP address as host", 30,
            "Legitimate login pages rarely use a bare IP address as host.", host)
    elif re.fullmatch(r"0x[0-9a-fA-F]+", host) or re.fullmatch(r"\d{7,10}", host):
        add("encoded_ip_host", "Encoded IP address as host", 35,
            "A single numeric/hex host can encode an IP address and hide it.", host)
    elif labels and all(re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", p) for p in labels) and len(labels) >= 3:
        add("encoded_ip_host", "Encoded IP address as host", 30,
            "Numeric labels in hex/octal form can encode an IP address.", host)

    # --- punycode / homograph-ish --------------------------------------------
    puny = [p for p in labels if p.startswith("xn--")]
    if puny:
        add("punycode_host", "Punycode (IDN) host", 25,
            "Punycode labels encode internationalized names and are a classic "
            "homograph-impersonation vehicle; check the decoded form.",
            ", ".join(puny) + " -> " + decoded_host)
    if any(ord(c) > 127 for c in decoded_host):
        add("non_ascii_host", "Non-ASCII characters in host", 20,
            "The decoded host contains non-ASCII characters that may mimic Latin letters.",
            decoded_host)
    confusables = sorted({c for c in decoded_host if c in _CONFUSABLES})
    if confusables:
        add("homograph_confusables", "Homograph confusable characters", 35,
            "Host contains characters that look like Latin letters but are not.",
            "".join(confusables) + " in " + decoded_host)
    scripts = _scripts(decoded_host)
    if len(scripts) > 1:
        add("mixed_scripts", "Mixed scripts in host", 30,
            "Host mixes writing systems, a strong homograph indicator.",
            ", ".join(sorted(scripts)))

    # --- host shape ------------------------------------------------------------
    subdomains = labels[:-2] if len(labels) > 2 and not is_ip else []
    meaningful_subs = [s for s in subdomains if s != "www"]
    if len(meaningful_subs) >= 3:
        add("deep_subdomains", "Deep subdomain nesting", 18,
            f"{len(meaningful_subs)} subdomain levels can bury the real registrable domain.",
            ".".join(meaningful_subs))
    elif len(meaningful_subs) == 2:
        add("deep_subdomains", "Multiple subdomains", 8,
            "Two subdomain levels; confirm the registrable domain is the one you expect.",
            ".".join(meaningful_subs))
    if len(host) > 40:
        add("long_host", "Unusually long host", 10, f"Host is {len(host)} characters long.", host)
    hyphen_count = sum(p.count("-") for p in labels if not p.startswith("xn--"))
    if hyphen_count >= 3:
        add("many_hyphens", "Many hyphens in host", 8,
            "Hyphen-stuffed hosts often stitch a brand name to lure words.", host)
    if sld and not sld.startswith("xn--") and sum(c.isdigit() for c in sld) >= 3:
        add("digit_heavy_sld", "Digit-heavy domain name", 8,
            "Several digits in the domain name can mimic letters (paypa1-style).", sld)
    if tld in SUSPICIOUS_TLDS:
        add("suspicious_tld", "Higher-abuse TLD", 12,
            f"'.{tld}' appears often in abuse reports; weak signal on its own.", tld)
    if host in SHORTENER_HOSTS or _registrable(host) in SHORTENER_HOSTS:
        add("url_shortener", "URL shortener host", 15,
            "A shortener hides the final destination until it is opened.", host)

    # --- brand impersonation ---------------------------------------------------
    host_tokens = set()
    for label in decoded_labels:
        host_tokens.update(t for t in re.split(r"[^a-z0-9]+", label.lower()) if t)
    path_text = unquote(parts.path or "").lower()
    for brand in sorted(BRAND_DOMAINS):
        if _is_official(host, brand):
            continue
        if brand in host_tokens and brand != sld:
            add("brand_in_subdomain", "Brand name outside registrable domain", 40,
                f"'{brand}' appears in the host but the registrable domain is "
                f"'{_registrable(host)}', not an official {brand} domain.", host)
        elif brand in path_text:
            add("brand_in_path", "Brand name in path of unrelated domain", 22,
                f"'{brand}' appears in the path of '{_registrable(host)}'.", parts.path)
        # Lookalike domain/subdomain token (edit distance / leetspeak).
        # Decoded labels are used so a punycode lookalike is judged on the
        # name a victim would see, not its xn-- encoding.
        decoded_sld = decoded_labels[-2] if len(decoded_labels) >= 2 else sld
        candidates = {decoded_sld} | host_tokens
        for cand in sorted(c for c in candidates if len(c) >= 4):
            if cand == brand:
                # Exact brand as a subdomain was already reported above; only
                # an exact brand second-level domain needs its own finding.
                if decoded_sld == brand and not _is_official(host, brand):
                    add("brand_sld_unofficial_tld", "Brand name on unofficial domain", 35,
                        f"Domain uses '{brand}' but '{_registrable(host)}' is not an "
                        f"official {brand} domain.", _registrable(host))
                break
            if cand.translate(_LEET) == brand:
                add("brand_leetspeak", "Leetspeak brand lookalike", 40,
                    f"'{cand}' reads as '{brand}' with digit/symbol substitutions.", cand)
                break
            distance = levenshtein(cand, brand)
            if distance == 1 or (distance == 2 and len(brand) >= 7):
                add("brand_lookalike", "Brand lookalike domain", 38,
                    f"'{cand}' is edit-distance {distance} from '{brand}' "
                    "(typosquat-style).", cand)
                break

    # --- path / query ----------------------------------------------------------
    if len(url) > 100:
        add("long_url", "Very long URL", 8, f"URL is {len(url)} characters long.")
    elif len(url) > 75:
        add("long_url", "Long URL", 5, f"URL is {len(url)} characters long.")

    haystack = " ".join([decoded_host, path_text, unquote(parts.query or "").lower()])
    hits = [kw for kw in LURE_KEYWORDS if kw in haystack]
    if hits:
        weight = min(24, 6 * len(hits))
        add("lure_keywords", "Credential/urgency lure keywords", weight,
            "Words commonly used on credential-harvesting pages were found. "
            "Context matters: real login pages use them too.",
            ", ".join(hits[:8]))

    encoded = url.count("%")
    if encoded >= 5:
        add("heavy_percent_encoding", "Heavy percent-encoding", 12,
            f"{encoded} percent-encoded sequences can obscure the destination.")
    if "%2f" in url.lower() or "%5c" in url.lower() or "%40" in url.lower():
        add("encoded_separators", "Encoded URL separators", 15,
            "Encoded '/', '\\' or '@' can make a URL read differently than it parses.")

    try:
        query_pairs = parse_qsl(parts.query, keep_blank_values=True)
    except ValueError:
        query_pairs = []
    for key, value in query_pairs:
        if key.lower() in REDIRECT_PARAMETERS:
            decoded_value = unquote(value)
            if re.search(r"https?://|^//", decoded_value, re.IGNORECASE):
                add("redirect_parameter", "Redirect parameter to another site", 25,
                    f"Parameter '{key}' carries an off-site destination; open-redirect "
                    "and phishing kits use this to bounce victims.", f"{key}={value[:80]}")
            elif value:
                add("redirect_parameter", "Redirect-style parameter", 10,
                    f"Parameter '{key}' looks like a redirect target.", f"{key}={value[:80]}")
            break

    if parts.fragment and ("@" in parts.fragment or "http" in parts.fragment.lower()):
        add("suspicious_fragment", "Suspicious fragment", 10,
            "Fragment contains '@' or a URL, which can mislead a casual reader.",
            parts.fragment[:80])

    return finish(scheme, host, candidate)


def analyze_many(urls: list[str]) -> list[AnalysisResult]:
    """Analyze a batch, preserving input order."""
    return [analyze_url(u) for u in urls]
