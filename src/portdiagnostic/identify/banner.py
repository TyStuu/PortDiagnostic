"""Turn a banner into a product and version.

TASK 7 (Tyler): this matches the original parser, so it drops the patch level
and distro details and doesn't know vsftpd. tests/test_identify.py is the spec.
"""

import re

from portdiagnostic.models import Identification

_VERSION = r"(\d+\.\d+(?:\.\d+)?)"
_FLAGS = re.IGNORECASE | re.MULTILINE

_PATTERNS = [
    ("openssh", re.compile(rf"OpenSSH[_-]?{_VERSION}", _FLAGS)),
    ("apache", re.compile(rf"^Server:\s*Apache/{_VERSION}", _FLAGS)),
    ("nginx", re.compile(rf"^Server:\s*nginx/{_VERSION}", _FLAGS)),
]


def identify(banner: str | None) -> Identification | None:
    """Return what the banner claims to be, or None if we don't recognise it."""
    if banner is None:
        return None
    for product, pattern in _PATTERNS:
        if match := pattern.search(banner):
            return Identification(product=product, version=match.group(1))
    return None
