"""Turn a banner into a product, version and any distro details it gives."""

import re

from portdiagnostic.models import Identification

# Group names match the fields of Identification.
_VERSION = r"(?P<version>\d+\.\d+(?:\.\d+)?)"
_DISTRO = r"(?P<distro>Ubuntu|Debian)"
_FLAGS = re.IGNORECASE | re.MULTILINE | re.ASCII

_HTTP_PATTERNS = [
    ("apache", re.compile(rf"^Server:[ \t]*Apache/{_VERSION}(?: \({_DISTRO}\))?", _FLAGS)),
    ("nginx", re.compile(rf"^Server:[ \t]*nginx/{_VERSION}(?: \({_DISTRO}\))?", _FLAGS)),
]
_GREETING_PATTERNS = [
    # ^ and not \A: RFC 4253 lets a server send text lines before its SSH version string.
    (
        "openssh",
        re.compile(
            rf"^SSH-\d\.\d+-OpenSSH_{_VERSION}(?P<patch>p\d+)?"
            rf"(?: {_DISTRO}-(?P<distro_revision>[a-z0-9.+~]+)(?!\S))?",
            _FLAGS,
        ),
    ),
    ("vsftpd", re.compile(rf"\A220 \(vsFTPd {_VERSION}\)", _FLAGS)),
]


def identify(banner: str | None) -> Identification | None:
    """Return what the banner claims to be, or None if we don't recognise it."""
    if banner is None:
        return None
    patterns = _GREETING_PATTERNS
    if banner.startswith("HTTP/"):
        patterns = _HTTP_PATTERNS
        banner = re.split(r"\r?\n\r?\n", banner, maxsplit=1)[0]  # headers only
    for product, pattern in patterns:
        if match := pattern.search(banner):
            return _build(product, match.groupdict())
    return None


def _build(product: str, fields: dict[str, str | None]) -> Identification:
    if distro := fields.get("distro"):
        # Older Ubuntu packages say "Debian-8ubuntu1", so the revision beats the label.
        revision = fields.get("distro_revision") or ""
        fields["distro"] = "ubuntu" if "ubuntu" in revision.lower() else distro.lower()
    return Identification(product=product, **fields)
