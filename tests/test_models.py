from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from portdiagnostic.models import CveMatch, LookupResult, LookupStatus, OpenPort

MATCH = CveMatch(
    cve_id="CVE-2011-2523",
    description="example",
    source="nvd",
    retrieved_at=datetime(2026, 1, 1, tzinfo=UTC),
)


def test_failed_lookup_must_say_why():
    with pytest.raises(ValidationError):
        LookupResult(status=LookupStatus.FAILED)


def test_failed_lookup_cannot_carry_matches():
    with pytest.raises(ValidationError):
        LookupResult(status=LookupStatus.FAILED, error="timeout", matches=(MATCH,))


def test_empty_success_is_allowed():
    assert LookupResult(status=LookupStatus.OK).matches == ()


def test_made_up_cve_id_format_is_rejected():
    with pytest.raises(ValidationError):
        CveMatch(**{**MATCH.model_dump(), "cve_id": "CVE-LATEST"})


def test_evidence_cannot_be_changed():
    with pytest.raises(ValidationError):
        OpenPort(port=22).banner = "edited"
