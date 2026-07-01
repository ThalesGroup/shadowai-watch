import pytest
from shadowai_watch.discovery.dns_resolver import DnsResolver


class TestDnsResolver:
    def test_resolve_known_domain(self):
        resolver = DnsResolver({"test": ["localhost"]})
        resolver.resolve_all()
        assert resolver.ip_count > 0
        result = resolver.lookup("127.0.0.1")
        assert result is not None
        assert result[0] == "test"

    def test_resolve_bad_domain(self):
        resolver = DnsResolver({"bad": ["nonexistent.invalid.tld"]})
        resolver.resolve_all()
        assert resolver.ip_count == 0

    def test_get_known_ips(self):
        resolver = DnsResolver({"test": ["localhost"]})
        resolver.resolve_all()
        ips = resolver.get_known_ips()
        assert isinstance(ips, set)
        assert len(ips) > 0

    def test_maybe_refresh_respects_interval(self):
        resolver = DnsResolver({"test": ["localhost"]}, refresh_interval=9999)
        resolver.resolve_all()
        count1 = resolver.ip_count
        resolver.maybe_refresh()  # should not refresh (interval not elapsed)
        assert resolver.ip_count == count1
