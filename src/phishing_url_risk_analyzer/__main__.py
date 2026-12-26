"""Allow ``python -m phishing_url_risk_analyzer``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
