"""Tests for the pure helpers: no scan, no network."""

import json
import asyncio
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"

spec = importlib.util.spec_from_file_location("disclose_lookup_under_test", ROOT / "disclose_modules" / "disclose_lookup.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def fixture(name):
    return json.loads((FIXTURES / name).read_text())


class FakeTime:
    def __init__(self):
        self.now = 1000.0
        self.slept = []

    def clock(self):
        return self.now

    async def sleep(self, seconds):
        assert seconds > 0, "limiter asked to sleep for nothing"
        self.slept.append(seconds)
        self.now += seconds


def test_rate_window_never_exceeds_limit_in_any_window():
    fake = FakeTime()
    window = mod.RateWindow(25, period=60.0, clock=fake.clock, sleep=fake.sleep)
    grants = []

    async def run():
        for _ in range(120):
            await window.acquire()
            grants.append(fake.now)
            fake.now += 0.01

    asyncio.run(run())
    assert len(grants) == 120
    for i, start in enumerate(grants):
        in_window = [g for g in grants[i:] if g - start < 60.0]
        assert len(in_window) <= 25, f"{len(in_window)} grants within 60s of grant {i}"
    assert fake.slept, "120 grants at 25 a minute must have waited"


def test_rate_window_does_not_wait_under_the_limit():
    fake = FakeTime()
    window = mod.RateWindow(25, clock=fake.clock, sleep=fake.sleep)

    async def run():
        for _ in range(25):
            await window.acquire()

    asyncio.run(run())
    assert fake.slept == []


def test_retry_after_seconds():
    assert mod.retry_after_seconds("7") == 7
    assert mod.retry_after_seconds(" 12 ") == 12
    assert mod.retry_after_seconds("100000") == 120
    assert mod.retry_after_seconds("0") == 1
    assert mod.retry_after_seconds("-5") == 1
    assert mod.retry_after_seconds(None) == 30
    assert mod.retry_after_seconds("Wed, 21 Oct 2026 07:28:00 GMT") == 30


def test_pick_contacts_puts_recommended_first_and_drops_guesses():
    data = fixture("github.com.json")
    picked = mod.pick_contacts(data, 3)
    assert [c["value"] for c in picked] == [
        "https://hackerone.com/github",
        "security@github.com",
        "https://msrc.microsoft.com/report/vulnerability/new",
    ]
    for contact in mod.pick_contacts(data, 50):
        assert contact["verified"] is True
        assert contact["routeClass"] not in ("inferred", "coordinator")


def test_pick_contacts_has_no_repeats():
    data = fixture("disclose.io.json")
    values = [c["value"].lower() for c in mod.pick_contacts(data, 50)]
    assert len(values) == len(set(values))
    assert values[0] == "security@disclose.io"


def test_unverified_guesses_and_coordinators_are_never_picked():
    data = fixture("unverified-only.json")
    assert data["status"] == "partial"
    assert len(data["contacts"]) == 3, "fixture should still hold its three contacts"
    assert mod.pick_contacts(data, 50) == []
    assert mod.first_coordinator(data) == "https://www.kb.cert.org/vuls/report/"


def test_pick_contacts_survives_bad_shapes():
    assert mod.pick_contacts({}, 3) == []
    assert mod.pick_contacts({"contacts": "nope"}, 3) == []
    assert mod.pick_contacts({"contacts": [None, 5, {"value": 3, "verified": True, "routeClass": "first_party"}]}, 3) == []
    odd_index = {
        "contacts": [{"value": "a@example.org", "verified": True, "routeClass": "first_party"}],
        "routeSummary": {"recommendedContactIndex": 99},
    }
    assert [c["value"] for c in mod.pick_contacts(odd_index, 3)] == ["a@example.org"]
    assert mod.pick_contacts({"contacts": [], "routeSummary": {"recommendedContactIndex": True}}, 3) == []


def test_describe_route_names_owner_route_and_class():
    data = fixture("cloudflare.com.json")
    best = mod.pick_contacts(data, 1)[0]
    text = mod.describe_route("cloudflare.com", data, best)
    assert "https://hackerone.com/cloudflare" in text
    assert "Cloudflare" in text
    assert "authorized_agent" in text
    assert "run by HackerOne" in text
    assert "not permission to test" in text


def test_describe_route_lists_the_other_verified_routes():
    data = fixture("github.com.json")
    picked = mod.pick_contacts(data, 3)
    text = mod.describe_route("github.com", data, picked[0], picked[1:])
    assert text.startswith("Report security issues for github.com to https://hackerone.com/github (")
    assert "Other verified routes: security@github.com (a related party, not confirmed as the owner); " in text
    assert "https://msrc.microsoft.com/report/vulnerability/new (a related party, not confirmed as the owner)." in text
    assert "kb.cert.org" not in text
    assert "Other verified routes" not in mod.describe_route("github.com", data, picked[0])


def test_describe_route_does_not_invent_an_owner():
    data = {"status": "partial", "attribution": {"confidence": "low"}}
    contact = {"value": "psirt@example.org", "verified": True, "routeClass": "related_party"}
    text = mod.describe_route("example.org", data, contact)
    assert "did not name an owner" in text
    assert "not confirmed as the owner" in text
    assert "owner's own channel" not in text


def test_unverified_contact_is_never_picked_whatever_its_route_class():
    # lookup can return a search-discovered lead as verified: false with an owner-like class
    lead = {"value": "https://example.org/security", "verified": False, "routeClass": "first_party", "source": "search-discovery"}
    missing = {"value": "psirt@example.org", "routeClass": "first_party"}
    truthy = {"value": "team@example.org", "verified": "true", "routeClass": "first_party"}
    good = {"value": "security@example.org", "verified": True, "routeClass": "first_party"}
    data = {"status": "partial", "contacts": [lead, missing, truthy, good], "routeSummary": {"recommendedContactIndex": 0}}
    assert [c["value"] for c in mod.pick_contacts(data, 10)] == ["security@example.org"]


def test_registered_domain():
    rd = mod.registered_domain
    assert rd("vpn.example.co.uk") == "example.co.uk"
    assert rd("WWW.Example.com.") == "example.com"
    assert rd("alice.github.io") == "alice.github.io"
    assert rd("x.alice.github.io") == "alice.github.io"
    # nothing public to look up: never sent
    assert rd("vpn.corp.internal") is None
    assert rd("co.uk") is None
    assert rd("github.io") is None
    assert rd("com") is None
    assert rd("localhost") is None
    assert rd("10.0.0.1") is None
    assert rd("2001:db8::1") is None
    assert rd("") is None
    assert rd(None) is None


def test_clean_text_and_clean_value():
    esc = chr(27)
    assert mod.clean_text(f"Evil{esc}[2J\nCorp") == "Evil [2J Corp"
    assert len(mod.clean_text("A" * 5000)) == 120
    assert mod.clean_text(None) == ""
    assert mod.clean_value(" security@example.org ") == "security@example.org"
    assert mod.clean_value(f"a{esc}b@example.org") is None
    assert mod.clean_value("two words@example.org") is None
    assert mod.clean_value("x" * 513) is None
    assert mod.clean_value(7) is None
