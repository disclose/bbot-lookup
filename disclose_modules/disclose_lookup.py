# disclose_lookup: a BBOT module for lookup.disclose.io
#
# For each registered domain in scope, ask lookup.disclose.io where a security
# issue should be reported, and add the answer to the scan.
#
# Data notice: this module sends each in-scope registered domain to
# lookup.disclose.io (or the endpoint you configure). It makes no request to
# the target itself. It only runs if you load it.
#
# SPDX-License-Identifier: AGPL-3.0-or-later

import time
import uuid
import asyncio

import tldextract

from bbot.modules.base import BaseModule
from bbot.core.helpers.regexes import email_regex
from bbot.core.config.models import BaseModuleConfig, Field

__version__ = "0.1.0"

# Route classes that are never emitted as contacts for the target.
# "inferred" is a guess (for example security@<domain> by convention).
# "coordinator" is a fallback such as CERT/CC, not the owner.
NOT_A_DIRECT_ROUTE = frozenset({"inferred", "coordinator", "none", ""})

ROUTE_WORDING = {
    "first_party": "the owner's own channel",
    "authorized_agent": "an intake the owner has authorized",
    "related_party": "a related party, not confirmed as the owner",
}

CONFIDENCE = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW"}

REMINDER = "A reporting route is not permission to test."

MAX_VALUE_LENGTH = 512
MAX_NAME_LENGTH = 120

# Uses the suffix list bundled with tldextract (no download), and counts shared-hosting
# suffixes such as github.io, so alice.github.io is its own domain and not "github.io".
_extract = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True, cache_dir=None)


def registered_domain(host):
    """The registered domain for a hostname, or None when there is nothing public to look up.

    None for IP addresses, single labels, a bare public suffix (co.uk) and names
    whose suffix is not public (vpn.corp.internal): those never leave the machine.
    """
    host = str(host or "").strip().strip(".").lower()
    if not host or "." not in host:
        return None
    parsed = _extract(host)
    if not parsed.suffix or not parsed.domain or parsed.ipv4 or parsed.ipv6:
        return None
    return parsed.top_domain_under_public_suffix or None


def clean_text(value, limit=MAX_NAME_LENGTH):
    """Text from the API, made safe to print: no control characters, bounded length."""
    if not isinstance(value, str):
        return ""
    text = "".join(ch if ch.isprintable() else " " for ch in value)
    text = " ".join(text.split())
    return text[:limit]


def clean_value(value):
    """A contact value from the API, or None if it is not a plain single token."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > MAX_VALUE_LENGTH:
        return None
    if any(ch.isspace() or not ch.isprintable() for ch in value):
        return None
    return value


class RateWindow:
    """Allow at most `limit` acquisitions in any `period` seconds."""

    def __init__(self, limit, period=60.0, clock=time.monotonic, sleep=asyncio.sleep):
        self.limit = max(1, int(limit))
        self.period = float(period)
        self._clock = clock
        self._sleep = sleep
        self._stamps = []
        self._lock = asyncio.Lock()

    async def acquire(self):
        async with self._lock:
            while True:
                now = self._clock()
                self._stamps = [s for s in self._stamps if now - s < self.period]
                if len(self._stamps) < self.limit:
                    self._stamps.append(now)
                    return
                await self._sleep(self._stamps[0] + self.period - now)


def retry_after_seconds(value, default=30, ceiling=120):
    """Read a Retry-After header given in seconds. Never wait longer than `ceiling`."""
    try:
        seconds = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(1, min(seconds, ceiling))


def is_direct_route(contact):
    """True for a verified contact that belongs to the owner, its agent or a related party."""
    if not isinstance(contact, dict):
        return False
    if contact.get("verified") is not True:
        return False
    if clean_value(contact.get("value")) is None:
        return False
    return str(contact.get("routeClass") or "") not in NOT_A_DIRECT_ROUTE


def pick_contacts(data, limit):
    """Direct routes from a lookup answer, lookup's recommended contact first, no repeats."""
    contacts = data.get("contacts")
    if not isinstance(contacts, list):
        return []
    ordered = list(contacts)
    summary = data.get("routeSummary")
    index = summary.get("recommendedContactIndex") if isinstance(summary, dict) else None
    if isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(contacts):
        ordered.insert(0, ordered.pop(index))
    picked, seen = [], set()
    for contact in ordered:
        if not is_direct_route(contact):
            continue
        value = contact["value"].strip()
        if value.lower() in seen:
            continue
        seen.add(value.lower())
        picked.append(contact)
        if len(picked) >= limit:
            break
    return picked


def first_coordinator(data):
    contacts = data.get("contacts")
    if not isinstance(contacts, list):
        return None
    for contact in contacts:
        if isinstance(contact, dict) and contact.get("routeClass") == "coordinator" and contact.get("verified") is True:
            value = clean_value(contact.get("value"))
            if value:
                return value
    return None


def owner_name(data):
    attribution = data.get("attribution")
    if isinstance(attribution, dict):
        return clean_text(attribution.get("organization")) or None
    return None


def route_wording(contact):
    route_class = clean_text(str(contact.get("routeClass") or ""), 40)
    wording = ROUTE_WORDING.get(route_class, route_class.replace("_", " "))
    agent = clean_text(contact.get("deliveryAgent"))
    if route_class == "authorized_agent" and agent:
        wording = f"{wording}, run by {agent}"
    return wording


def describe_route(domain, data, contact, others=()):
    """A short text a person can act on, without claiming more than lookup did."""
    route_class = clean_text(str(contact.get("routeClass") or ""), 40)
    wording = route_wording(contact)
    owner = owner_name(data)
    owner_text = f"Owner according to lookup.disclose.io: {owner}." if owner else "lookup.disclose.io did not name an owner."
    other_text = ""
    if others:
        listed = "; ".join(f"{c['value'].strip()} ({route_wording(c)})" for c in others)
        other_text = f" Other verified routes: {listed}."
    return (
        f"Report security issues for {domain} to {contact['value'].strip()} ({wording}). "
        f"{owner_text} Route class: {route_class}. Lookup status: {clean_text(str(data.get('status')), 20)}.{other_text} {REMINDER}"
    )


class disclose_lookup(BaseModule):
    watched_events = ["DNS_NAME"]
    produced_events = ["EMAIL_ADDRESS", "URL_UNVERIFIED", "FINDING"]
    flags = ["passive", "safe"]
    meta = {
        "description": "Find where to report a security issue for each domain, using lookup.disclose.io. "
        "Sends each in-scope registered domain to lookup.disclose.io",
        "author": "@disclose",
        "created_date": "2026-12-12",
    }

    class Config(BaseModuleConfig):
        api_key: str = Field("", description="Optional lookup.disclose.io API key (higher rate limit)", sensitive=True)
        endpoint: str = Field("https://lookup.disclose.io/api/lookup", description="Lookup API endpoint")
        rate_limit: int = Field(25, description="Most lookups to send per minute")
        max_lookups: int = Field(500, description="Most domains to look up in one scan")
        max_contacts: int = Field(3, description="Most contacts to emit per domain")
        emails: bool = Field(True, description="Emit EMAIL_ADDRESS events")
        urls: bool = Field(True, description="Emit URL_UNVERIFIED events")
        report_missing: bool = Field(False, description="Also emit a finding when no direct route is found")
        timeout: int = Field(30, description="Seconds to wait for one lookup")

    # only names that are in scope are ever sent, whatever the scan's search distance
    in_scope_only = True

    async def setup(self):
        self.endpoint = str(self.config.get("endpoint", "") or "").strip()
        if not self.endpoint.startswith(("https://", "http://")):
            return False, "endpoint must be an http(s) URL"
        self.max_lookups = max(0, int(self.config.get("max_lookups", 500)))
        self.max_contacts = max(1, int(self.config.get("max_contacts", 3)))
        self.timeout = max(1, int(self.config.get("timeout", 30)))
        self._emails = bool(self.config.get("emails", True))
        self._urls = bool(self.config.get("urls", True))
        self._report_missing = bool(self.config.get("report_missing", False))
        self._rate = RateWindow(self.config.get("rate_limit", 25))
        self._sleep = asyncio.sleep
        self._lookups = 0
        self._unanswered = 0
        self._cap_warned = False
        # one opaque session per scan; says nothing about the scan or its targets
        self._headers = {
            "Accept": "application/json",
            # say what we are, instead of sending the scan's browser User-Agent
            "User-Agent": f"bbot-lookup/{__version__}",
            "X-Lookup-Client": f"bbot-lookup/{__version__}",
            "X-Lookup-Session": f"bbot-{uuid.uuid4().hex}",
        }
        api_key = str(self.config.get("api_key", "") or "").strip()
        if api_key:
            self._headers["Authorization"] = f"Bearer {api_key}"
        return True

    def _incoming_dedup_hash(self, event):
        # one request per registered domain; subdomains share their parent's answer
        return hash(registered_domain(event.host)), "already looked up this registered domain"

    async def filter_event(self, event):
        host = str(event.host or "")
        if "_wildcard" in host.split("."):
            return False, "event is wildcard"
        if event.scope_distance != 0:
            return False, "event is not in scope"
        if registered_domain(host) is None:
            return False, "not a public registered domain"
        return True

    async def report(self):
        # BBOT calls this once when the scan ends
        if self._unanswered:
            self.warning(
                f"{self._unanswered} of {self._lookups} domains got no usable answer from the lookup API, "
                "so reporting routes are missing for them. Run with -v for details."
            )

    async def handle_event(self, event):
        try:
            domain = registered_domain(event.host)
            if not domain:
                return
            if self._lookups >= self.max_lookups:
                if not self._cap_warned:
                    self._cap_warned = True
                    self.warning(f"Reached max_lookups ({self.max_lookups}); skipping the remaining domains")
                return
            self._lookups += 1
            data = await self.lookup(domain)
            if data is None:
                self._unanswered += 1
            else:
                await self.emit_answer(domain, data, event)
        except Exception as e:
            # a lookup problem must never fail the scan
            self.verbose(f"Lookup for {event.host} was skipped: {e}")
            self.trace()

    async def lookup(self, domain):
        """POST one domain to the lookup API. Returns the parsed answer, or None."""
        for attempt in range(2):
            await self._rate.acquire()
            response = await self.helpers.request(
                self.endpoint,
                method="POST",
                json={"input": domain},
                headers=dict(self._headers),
                timeout=self.timeout,
                # always check the API's certificate: BBOT's default for scan targets is not to
                ssl_verify=True,
                # retries are handled here, so Retry-After is respected and every request is counted
                retries=0,
            )
            if response is None:
                self.verbose(f"No answer from the lookup API for {domain}")
                return None
            status = getattr(response, "status_code", 0)
            if status in (429, 503) and attempt == 0:
                wait = retry_after_seconds(self._header(response, "Retry-After"))
                self.verbose(f"Lookup API asked to wait {wait}s (HTTP {status})")
                await self._sleep(wait)
                continue
            if status != 200:
                self.verbose(f"Lookup API returned HTTP {status} for {domain}")
                return None
            try:
                data = response.json()
            except Exception:
                self.verbose(f"Lookup API sent an answer that is not JSON for {domain}")
                return None
            if not isinstance(data, dict):
                return None
            return data
        return None

    @staticmethod
    def _header(response, name):
        headers = getattr(response, "headers", None) or {}
        try:
            for key, value in dict(headers).items():
                if str(key).lower() == name.lower():
                    return value
        except Exception:
            pass
        return None

    async def emit_answer(self, domain, data, event):
        if data.get("status") not in ("complete", "partial"):
            return
        contacts = pick_contacts(data, self.max_contacts)
        if not contacts:
            if self._report_missing:
                await self.emit_missing(domain, data, event)
            return

        for contact in contacts:
            value = clean_value(contact["value"])
            route_class = clean_text(str(contact.get("routeClass") or "unknown"), 40).replace("_", "-")
            tags = ["disclose-lookup", f"route-{route_class}"]
            if email_regex.fullmatch(value):
                if self._emails:
                    await self.emit_safely(value, "EMAIL_ADDRESS", event, tags, f"{{module}} found a reporting address for {domain}: {{event.data}}")
            elif value.lower().startswith(("https://", "http://")):
                if self._urls:
                    await self.emit_safely(value, "URL_UNVERIFIED", event, tags, f"{{module}} found a reporting page for {domain}: {{event.data}}")

        best = contacts[0]
        finding = {
            "name": "Security reporting route",
            "severity": "INFO",
            "confidence": CONFIDENCE.get(str(best.get("confidence") or "").lower(), "UNKNOWN"),
            "host": str(event.host),
            "description": describe_route(domain, data, best, contacts[1:]),
        }
        await self.emit_safely(finding, "FINDING", event, ["disclose-lookup"], f"{{module}} found where to report security issues for {domain}")

    async def emit_missing(self, domain, data, event):
        coordinator = first_coordinator(data)
        fallback = f" A coordinator can be asked instead: {coordinator}." if coordinator else ""
        finding = {
            "name": "No direct security reporting route found",
            "severity": "INFO",
            "confidence": "UNKNOWN",
            "host": str(event.host),
            "description": f"lookup.disclose.io found no verified owner contact for {domain}.{fallback} {REMINDER}",
        }
        await self.emit_safely(finding, "FINDING", event, ["disclose-lookup", "route-none"], f"{{module}} found no direct reporting route for {domain}")

    async def emit_safely(self, data, event_type, parent, tags, context):
        try:
            await self.emit_event(data, event_type, parent=parent, tags=tags, context=context)
        except Exception as e:
            self.debug(f"Could not emit {event_type}: {e}")
