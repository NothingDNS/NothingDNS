"""Model and transport decoding boundaries."""

import pytest

from nothingdns import NothingDNSValidationError, Transport, models


def test_present_soa():
    """An empty object still denotes an SOA."""
    assert models.ZoneDetail.from_dict({"soa": {}}).soa == models.SOA()
    assert models.ZoneDetail.from_dict({}).soa is None


def test_model_scalars():
    """Preserve false and reject lossy conversions."""
    assert not models.ZoneList.from_dict({"truncated": "false"}).truncated
    with pytest.raises(NothingDNSValidationError):
        models.Record.from_dict({"ttl": 1.2})
    with pytest.raises(NothingDNSValidationError):
        models.CacheStats.from_dict({"hit_ratio": "NaN"})


@pytest.mark.parametrize("value", [{}, [None], [1]])
def test_nameservers(value):
    """Invalid names must not turn into strings."""
    with pytest.raises(NothingDNSValidationError):
        models.ZoneDetail.from_dict({"nameservers": value})


def test_local_errors():
    """Invalid arguments fail before sending."""
    with pytest.raises(NothingDNSValidationError):
        Transport("https://example.test/?x")
    with pytest.raises(NothingDNSValidationError):
        Transport(timeout=-1)
