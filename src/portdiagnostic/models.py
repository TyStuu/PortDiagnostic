"""Typed data passed between pipeline stages.

scan -> OpenPort -> identify -> Identification -> lookup -> LookupResult
"""

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

Port = Annotated[int, Field(ge=1, le=65535)]


class Model(BaseModel):
    # frozen: a later stage can't quietly rewrite earlier evidence.
    # extra="forbid": a misspelt field is an error, not silently dropped.
    model_config = ConfigDict(frozen=True, extra="forbid")


class OpenPort(Model):
    port: Port
    # Untrusted: whoever runs the target chooses this text.
    banner: str | None = None


class Identification(Model):
    """What a banner claims to be. A claim, not a verified fact."""

    product: str
    version: str  # upstream version only, e.g. "6.6.1"
    patch: str | None = None  # upstream patch level, e.g. "p1"
    distro: str | None = None  # "ubuntu", "debian"
    distro_revision: str | None = None  # e.g. "2ubuntu2.13", needed for backport checks


class Service(Model):
    """An open port, plus its identification if there is one.

    Unidentified services are kept so the report can list them.
    """

    open_port: OpenPort
    identification: Identification | None = None


class CveMatch(Model):
    cve_id: Annotated[str, Field(pattern=r"^CVE-\d{4}-\d{4,}$")]
    description: str
    severity: str | None = None
    cvss_version: str | None = None
    cvss_score: Annotated[float, Field(ge=0, le=10)] | None = None
    references: tuple[str, ...] = ()
    source: str
    retrieved_at: datetime


class LookupStatus(StrEnum):
    OK = "ok"
    FAILED = "failed"


class LookupResult(Model):
    """The outcome of asking one source about one service.

    "No CVEs found" and "the lookup failed" must never look the same.
    """

    status: LookupStatus
    matches: tuple[CveMatch, ...] = ()
    error: str | None = None

    @model_validator(mode="after")
    def _status_agrees_with_contents(self) -> Self:
        if self.status is LookupStatus.FAILED and not self.error:
            raise ValueError("a failed lookup must say why")
        if self.status is LookupStatus.FAILED and self.matches:
            raise ValueError("a failed lookup cannot carry matches")
        if self.status is LookupStatus.OK and self.error:
            raise ValueError("a successful lookup cannot carry an error")
        return self
