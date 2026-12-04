"""Allow ``python -m dns_anomaly_detector``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
