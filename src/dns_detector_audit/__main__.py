"""Allow ``python -m dns_detector_audit``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
