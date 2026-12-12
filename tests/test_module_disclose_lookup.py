"""Scan-level tests: the module runs inside a real BBOT scan with HTTP and DNS mocked."""

import json
from pathlib import Path

import pytest

from blasthttp.mock import MockResponse, TimeoutException
from bbot.modules.base import BaseModule
from bbot.test.test_step_2.module_tests.base import ModuleTestBase

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ENDPOINT = "https://lookup.disclose.io/api/lookup"


def fixture(name):
    return json.loads((FIXTURES / name).read_text())


def header(request, name):
    for key, value in dict(request.headers).items():
        if str(key).lower() == name.lower():
            return value
    return None


def body(request):
    content = request.content
    if isinstance(content, (bytes, bytearray)):
        content = content.decode()
    return json.loads(content)


class LookupTestBase(ModuleTestBase):
    """Records every HTTP request the scan makes and answers lookups from a fixture."""

    module_name = "disclose_lookup"
    targets = ["github.com"]
    answer = "github.com.json"
    dns = {"github.com": {"A": ["127.0.0.99"]}}

    def respond(self, request, count):
        return MockResponse(status_code=200, json=fixture(self.answer))

    async def setup_before_prep(self, module_test):
        self.lookups = []
        self.other_requests = []

        async def on_request(request):
            if str(request.url).split("?")[0] == ENDPOINT:
                self.lookups.append(request)
                return self.respond(request, len(self.lookups))
            self.other_requests.append(str(request.url))
            return MockResponse(status_code=404, text="not found")

        module_test.blasthttp_mock.add_callback(on_request)

    async def setup_after_prep(self, module_test):
        await module_test.mock_dns(self.dns)
        self.slept = []

        async def fake_sleep(seconds):
            self.slept.append(seconds)

        module_test.module._sleep = fake_sleep

        # record the keyword arguments of every lookup call the module makes
        self.request_kwargs = []
        real_request = module_test.module.helpers.request

        async def recording_request(*args, **kwargs):
            if args and args[0] == ENDPOINT:
                self.request_kwargs.append(dict(kwargs))
            return await real_request(*args, **kwargs)

        module_test.monkeypatch.setattr(module_test.module.helpers, "request", recording_request)

    @staticmethod
    def findings(events):
        return [e for e in events if e.type == "FINDING"]

    @pytest.mark.asyncio
    async def test_module_run(self, module_test):
        await super().test_module_run(module_test)
        # the scan runs while the fixture is set up, so that is where its log records are
        records = module_test.caplog.get_records("setup")
        assert any("disclose_lookup" in r.getMessage() for r in records), "log capture is not seeing the scan"
        problems = [r.getMessage() for r in records if r.levelname in ("ERROR", "CRITICAL") and "disclose_lookup" in r.getMessage()]
        assert problems == [], problems


class TestLookupComplete(LookupTestBase):
    targets = ["github.com", "www.github.com"]
    dns = {"github.com": {"A": ["127.0.0.99"]}, "www.github.com": {"A": ["127.0.0.99"]}}

    def check(self, module_test, events):
        # one request for two names under the same registered domain
        assert len(self.lookups) == 1, [body(r) for r in self.lookups]
        request = self.lookups[0]
        assert request.method == "POST"
        assert body(request) == {"input": "github.com"}
        assert header(request, "X-Lookup-Client") == "bbot-lookup/0.1.0"
        # identifies itself, not as the scan's browser User-Agent
        assert header(request, "User-Agent") == "bbot-lookup/0.1.0"
        # the certificate is always checked and BBOT's own retry is off
        assert len(self.request_kwargs) == 1
        assert self.request_kwargs[0]["ssl_verify"] is True
        assert self.request_kwargs[0]["retries"] == 0
        assert module_test.module.max_scope_distance == 0
        session = header(request, "X-Lookup-Session")
        assert session and session.startswith("bbot-") and len(session) == 37
        assert header(request, "Authorization") is None
        assert header(request, "X-API-Key") is None

        assert any(e.type == "EMAIL_ADDRESS" and e.data == "security@github.com" for e in events)

        findings = self.findings(events)
        assert len(findings) == 1
        data = findings[0].data
        assert data["severity"] == "INFO"
        assert data["confidence"] == "HIGH"
        assert data["name"] == "Security reporting route"
        assert "GitHub" in data["description"]
        assert "https://hackerone.com/github" in data["description"]
        assert "authorized_agent" in data["description"]
        assert "not permission to test" in data["description"]

        # coordinator and guessed contacts are never emitted
        everything = " ".join(str(e.data) for e in events)
        assert "kb.cert.org" not in everything
        assert "abuse@github.com" not in everything
        assert "security-advisories@github.com" not in everything
        assert module_test.module.errored is False


class TestLookupSessionIsStable(LookupTestBase):
    targets = ["github.com", "example.org"]
    dns = {"github.com": {"A": ["127.0.0.99"]}, "example.org": {"A": ["127.0.0.98"]}}

    def check(self, module_test, events):
        assert sorted(body(r)["input"] for r in self.lookups) == ["example.org", "github.com"]
        sessions = {header(r, "X-Lookup-Session") for r in self.lookups}
        assert len(sessions) == 1


class TestLookupApiKey(LookupTestBase):
    config_overrides = {"modules": {"disclose_lookup": {"api_key": "test-key-not-real"}}}

    def check(self, module_test, events):
        assert len(self.lookups) == 1
        assert header(self.lookups[0], "Authorization") == "Bearer test-key-not-real"
        assert "test-key-not-real" not in str(self.lookups[0].url)


class TestLookupRetryAfter(LookupTestBase):
    def respond(self, request, count):
        if count == 1:
            return MockResponse(status_code=429, text="slow down", headers={"Retry-After": "7"})
        return MockResponse(status_code=200, json=fixture(self.answer))

    def check(self, module_test, events):
        assert len(self.lookups) == 2
        assert self.slept == [7]
        assert len(self.findings(events)) == 1


class TestLookupGivesUpAfterOneRetry(LookupTestBase):
    def respond(self, request, count):
        return MockResponse(status_code=503, text="busy", headers={"Retry-After": "900"})

    def check(self, module_test, events):
        assert len(self.lookups) == 2
        assert self.slept == [120], "wait is capped at two minutes"
        assert self.findings(events) == []
        assert module_test.module.errored is False


class TestLookupMalformedJson(LookupTestBase):
    def respond(self, request, count):
        return MockResponse(status_code=200, text="<html>not json</html>")

    def check(self, module_test, events):
        assert len(self.lookups) == 1
        assert self.findings(events) == []
        assert not any(e.type == "EMAIL_ADDRESS" for e in events)
        assert module_test.module.errored is False
        assert any(e.type == "DNS_NAME" and e.data == "github.com" for e in events), "scan still produced its events"


class TestLookupWrongShape(LookupTestBase):
    def respond(self, request, count):
        return MockResponse(status_code=200, json=["a", "list", "not", "an", "object"])

    def check(self, module_test, events):
        assert len(self.lookups) == 1
        assert self.findings(events) == []
        assert module_test.module.errored is False


class TestLookupTimeout(LookupTestBase):
    def respond(self, request, count):
        raise TimeoutException("timeout")

    def check(self, module_test, events):
        assert len(self.lookups) >= 1
        assert self.findings(events) == []
        assert module_test.module.errored is False
        assert any(e.type == "DNS_NAME" and e.data == "github.com" for e in events), "scan still produced its events"


class TestLookupFailedStatus(LookupTestBase):
    answer = "example.com.json"

    def check(self, module_test, events):
        assert len(self.lookups) == 1
        assert self.findings(events) == []


class TestLookupUnverifiedOnly(LookupTestBase):
    answer = "unverified-only.json"

    def check(self, module_test, events):
        assert len(self.lookups) == 1
        assert self.findings(events) == []
        assert not any(e.type in ("EMAIL_ADDRESS", "URL_UNVERIFIED") for e in events)


class TestLookupReportMissing(LookupTestBase):
    answer = "unverified-only.json"
    config_overrides = {"modules": {"disclose_lookup": {"report_missing": True}}}

    def check(self, module_test, events):
        findings = self.findings(events)
        assert len(findings) == 1
        data = findings[0].data
        assert data["name"] == "No direct security reporting route found"
        assert data["severity"] == "INFO"
        assert "no verified owner contact" in data["description"]
        assert "https://www.kb.cert.org/vuls/report/" in data["description"]
        assert "coordinator" in data["description"]
        # a coordinator is never described as the owner's contact
        assert "owner's own channel" not in data["description"]
        assert "Report security issues for" not in data["description"]
        assert not any(e.type in ("EMAIL_ADDRESS", "URL_UNVERIFIED") for e in events)


class TestLookupCap(LookupTestBase):
    targets = ["github.com", "example.org", "example.net"]
    dns = {
        "github.com": {"A": ["127.0.0.99"]},
        "example.org": {"A": ["127.0.0.98"]},
        "example.net": {"A": ["127.0.0.97"]},
    }
    config_overrides = {"modules": {"disclose_lookup": {"max_lookups": 2}}}

    def check(self, module_test, events):
        assert len(self.lookups) == 2


class TestLookupOptionsOff(LookupTestBase):
    config_overrides = {"modules": {"disclose_lookup": {"emails": False, "urls": False}}}

    def check(self, module_test, events):
        assert not any(e.type == "EMAIL_ADDRESS" for e in events)
        assert not any(e.type == "URL_UNVERIFIED" and "disclose-lookup" in e.tags for e in events)
        assert len(self.findings(events)) == 1


class TestLookupThirdPartyPagesAreOutOfScope(LookupTestBase):
    """A reporting page on someone else's site must stay out of scope.

    BBOT's web module only visits in-scope URLs unless the user turns that off
    (in_scope_only in bbot/modules/http.py), so scope is what keeps a scan from
    visiting the bug bounty platform or form that a route points at.
    No web module runs here: this test must not touch the network.
    """

    targets = ["cloudflare.com"]
    answer = "cloudflare.com.json"
    dns = {"cloudflare.com": {"A": ["127.0.0.96"]}, "www.cloudflare.com": {"A": ["127.0.0.96"]}}

    class Capture(BaseModule):
        watched_events = ["URL_UNVERIFIED"]
        scope_distance_modifier = 3
        accept_dupes = True
        _name = "capture"

        async def handle_event(self, event):
            self.seen[event.data["url"] if isinstance(event.data, dict) else str(event.data)] = event.scope_distance

    async def setup_after_prep(self, module_test):
        await super().setup_after_prep(module_test)
        # added after the scan is prepared, so BBOT does not call its setup()
        capture = self.Capture(module_test.scan)
        capture.seen = {}
        module_test.scan.modules["capture"] = capture

    def check(self, module_test, events):
        assert len(self.lookups) == 1
        assert len(self.findings(events)) == 1
        seen = module_test.scan.modules["capture"].seen
        # positive control: the capture module does see this module's URL events
        assert seen.get("https://www.cloudflare.com/abuse/") == 0, seen
        assert seen.get("https://hackerone.com/cloudflare", 0) >= 1, seen
        # and the scan asked the network for nothing but the lookup
        assert self.other_requests == [], self.other_requests


class TestLookupSharedHostingTenantsAreSeparate(LookupTestBase):
    """alice.github.io and bob.github.io are different sites, not "github.io"."""

    targets = ["alice.github.io", "bob.github.io"]
    dns = {"alice.github.io": {"A": ["127.0.0.95"]}, "bob.github.io": {"A": ["127.0.0.94"]}}

    def check(self, module_test, events):
        assert sorted(body(r)["input"] for r in self.lookups) == ["alice.github.io", "bob.github.io"]


class TestLookupNeverSendsPrivateNames(LookupTestBase):
    """Internal names, bare public suffixes and IP addresses are not sent anywhere."""

    targets = ["vpn.corp.internal", "co.uk", "127.0.0.93", "intranet"]
    dns = {"vpn.corp.internal": {"A": ["127.0.0.92"]}, "co.uk": {"A": ["127.0.0.91"]}}

    def check(self, module_test, events):
        assert self.lookups == [], [body(r) for r in self.lookups]
        assert self.findings(events) == []


class TestLookupWarnsWhenAnswersAreMissing(LookupTestBase):
    def respond(self, request, count):
        return MockResponse(status_code=500, text="broken")

    def check(self, module_test, events):
        assert len(self.lookups) == 1
        records = module_test.caplog.get_records("setup")
        assert any("1 of 1 domains got no usable answer" in r.getMessage() for r in records)


class TestLookupHostileAnswer(LookupTestBase):
    """Whatever the API sends, control characters never reach the output and long text is cut."""

    def respond(self, request, count):
        esc = chr(27)
        return MockResponse(
            status_code=200,
            json={
                "status": "complete",
                "attribution": {"organization": f"Evil{esc}[2J Corp " + "A" * 5000},
                "routeSummary": {"recommendedContactIndex": 1},
                "contacts": [
                    {"value": f"bad{esc}[31m@github.com", "verified": True, "routeClass": "first_party"},
                    {"value": "security@github.com", "verified": True, "routeClass": f"first_party{esc}[0m", "deliveryAgent": f"x{esc}y"},
                    {"value": "https://github.com/" + "a" * 5000, "verified": True, "routeClass": "first_party"},
                    {"value": "two words@github.com", "verified": True, "routeClass": "first_party"},
                ],
            },
        )

    def check(self, module_test, events):
        findings = self.findings(events)
        assert len(findings) == 1
        description = findings[0].data["description"]
        assert chr(27) not in description
        assert len(description) < 700
        assert "security@github.com" in description
        emitted = [str(e.data) for e in events if "disclose-lookup" in e.tags and e.type != "FINDING"]
        assert emitted == ["security@github.com"], emitted


class TestNotOnByDefault(ModuleTestBase):
    """Loading the module folder makes the module available. It does not turn it on."""

    module_name = "disclose_lookup"
    targets = ["github.com"]
    modules_overrides = ["speculate"]

    async def setup_before_prep(self, module_test):
        self.requests = []

        async def on_request(request):
            self.requests.append(str(request.url))
            return MockResponse(status_code=404, text="not found")

        module_test.blasthttp_mock.add_callback(on_request)

    @property
    def name(self):
        return "speculate"

    def check(self, module_test, events):
        assert "disclose_lookup" not in module_test.scan.modules
        assert not any("lookup.disclose.io" in url for url in self.requests)
