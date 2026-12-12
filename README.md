<div align="center">

<a href="https://disclose.io"><img src="docs/marquee.png" alt="bbot-lookup · disclose.io" width="820"></a>

# bbot-lookup

### Find **where to report a security issue** for every domain in a [BBOT](https://github.com/blacklanternsecurity/bbot) scan. Powered by [lookup.disclose.io](https://lookup.disclose.io).

<p>
<a href="LICENSE"><img src="https://img.shields.io/github/license/disclose/bbot-lookup?color=5B3AB6&label=license" alt="license"></a>
<a href="https://github.com/disclose/bbot-lookup/actions/workflows/build.yml"><img src="https://github.com/disclose/bbot-lookup/actions/workflows/build.yml/badge.svg" alt="CI build"></a>
<a href="https://lookup.disclose.io"><img src="https://img.shields.io/badge/lookup-lookup.disclose.io-5B3AB6" alt="lookup lookup.disclose.io"></a>
<a href="https://github.com/blacklanternsecurity/bbot"><img src="https://img.shields.io/badge/for-BBOT-5B3AB6" alt="for BBOT"></a>
<a href="https://github.com/disclose/bbot-lookup/issues"><img src="https://img.shields.io/badge/PRs-welcome-5B3AB6" alt="PRs welcome"></a>
</p>

*Part of **[the disclose.io Project](https://disclose.io)**: the open, vendor-neutral infrastructure for vulnerability disclosure. [Browse the ecosystem →](https://github.com/disclose)*

</div>

---

# Disclosure Lookup: a BBOT module

A [BBOT](https://github.com/blacklanternsecurity/bbot) module that tells you where to report a security issue for each domain in your scan. It asks [lookup.disclose.io](https://lookup.disclose.io) once per registered domain and adds the answer to the scan results.

From a real scan of `github.com` (BBOT's text output, wrapped here):

```
[FINDING]  Severity: [INFO] Confidence: [HIGH]
  Report security issues for github.com to https://hackerone.com/github
  (an intake the owner has authorized, run by HackerOne). Owner according to
  lookup.disclose.io: GitHub. Route class: authorized_agent. Lookup status:
  complete. Other verified routes: security@github.com (a related party, not
  confirmed as the owner); https://msrc.microsoft.com/report/vulnerability/new
  (a related party, not confirmed as the owner). A reporting route is not
  permission to test.
```

## What it sends, and where

**This module sends every in-scope registered domain in your scan to lookup.disclose.io.** That is how it works, and there is no offline mode. If your target list is confidential, do not load it.

- It sends the registered domain only (`example.com`, not `vpn.example.com`), one request per domain. A site on shared hosting is its own domain (`alice.github.io`, not `github.io`).
- It sends only names that are in scope, whatever search distance the scan uses.
- It never sends IP addresses, internal names (`vpn.corp.internal`) or anything else that is not under a public suffix.
- Each request carries the client name and version (`bbot-lookup/0.1.0`, also as the User-Agent) and a random session ID that is made fresh for each scan. It adds nothing else about you or the scan. Requests go out the same way as the rest of your scan, so a proxy or extra HTTP headers set in your BBOT config apply to them too.
- The API's TLS certificate is always checked.
- It makes no request to the target.
- It is never on by default. It runs only when you load its folder and name the module, as below. Once its folder is loaded, BBOT treats it like any other passive module, so `-f passive` and `-f safe` will also select it.

## Install

Tested with BBOT 3.1.0.

```
git clone https://github.com/disclose/bbot-lookup
sh bbot-lookup/install.sh
```

`install.sh` writes a preset to `~/.bbot/presets/disclose-lookup.yml` that points at the cloned folder. It changes nothing else.

## Use

```
bbot -p ~/.bbot/presets/disclose-lookup.yml -t example.com
```

BBOT asks you to confirm before it loads a module folder that is not its own. Add `-y` to answer yes in a script.

Combine it with other presets as usual:

```
bbot -p subdomain-enum ~/.bbot/presets/disclose-lookup.yml -t example.com
```

If you would rather not run the install script, copy `disclose-lookup.yml` and change `module_dirs` to the full path of the `disclose_modules` folder. BBOT reads a relative path from the folder you run it in, and does not expand `~`.

## What you get

For each registered domain where lookup.disclose.io has a verified route:

| Event | When |
|---|---|
| `FINDING` (severity INFO) | Always. Names the best route, what kind of route it is, the owner lookup.disclose.io attributed, and the other verified routes picked (two more by default). |
| `EMAIL_ADDRESS` | For each reporting address among the routes picked (`max_contacts`, 3 by default, counting addresses and pages together). BBOT only shows it by default if the address is on an in-scope domain. |
| `URL_UNVERIFIED` | For each reporting page among the routes picked. BBOT leaves this event type out of its output by default; the finding carries the link. |

Events are tagged `disclose-lookup` and `route-<class>`.

Route classes, as lookup.disclose.io reports them:

| Class | Meaning |
|---|---|
| `first_party` | The owner's own channel, for example from its security.txt. |
| `authorized_agent` | An intake the owner has authorized, such as a disclosure platform. |
| `related_party` | A related organization, such as a parent company or host. Not confirmed as the owner. |

What it will not do:

- It never emits a guessed address (such as `security@` by convention) or an unverified lead.
- It never presents a coordinator, such as CERT/CC, as the owner's contact. Coordinators appear only in the optional "no direct route" finding.
- It never fails your scan. If the API is slow, down or returns something unexpected, the domain is skipped and the scan carries on. At the end of the scan it warns you how many domains got no answer.

The module trusts what lookup.disclose.io tells it, as it would any data source. Text from the API is stripped of control characters and cut to a fixed length before it is shown. A reporting page or address on an in-scope host becomes an in-scope event, as it does with BBOT's own `securitytxt` module, so other modules you have turned on may visit it.

Finding a contact is not permission to test. Check the owner's policy first.

## Options

Set these under `config.modules.disclose_lookup` in the preset, or with `-c modules.disclose_lookup.<name>=<value>`.

| Option | Default | What it does |
|---|---|---|
| `api_key` | empty | Optional lookup.disclose.io API key. Raises the rate limit. |
| `rate_limit` | 25 | Most lookups per minute. Without a key the API allows 30 new lookups a minute per session; with a standard key, 120. |
| `max_lookups` | 500 | Most domains to look up in one scan. |
| `max_contacts` | 3 | Most contacts to emit per domain. |
| `emails` | true | Emit `EMAIL_ADDRESS` events. |
| `urls` | true | Emit `URL_UNVERIFIED` events. |
| `report_missing` | false | Also emit a finding when no direct route is found. |
| `timeout` | 30 | Seconds to wait for one lookup. |
| `endpoint` | `https://lookup.disclose.io/api/lookup` | The lookup API to call. |

If the API answers 429 or 503, the module waits for the time the API asks (two minutes at most), tries once more, then moves on.

## Tests

BBOT 3.x has no macOS build of its HTTP engine, so the tests run in a Linux container:

```
tools/test.sh
```

The tests use BBOT's own test base with HTTP and DNS mocked, and each scan-level test asserts that the scan asked the network for nothing but the lookup. The first run downloads BBOT and the test tools into a container volume. The answers in `tests/fixtures/` are real lookup.disclose.io responses, trimmed to the fields the module reads.

CI (`.github/workflows/build.yml`) runs the same script on every push and pull request.

## Other lookup.disclose.io integrations

The same lookup, in other tools:

| Tool | Repo |
|---|---|
| Command line and recon pipelines | [`dio-lookup`](https://github.com/disclose/dio-lookup) |
| Nuclei | [`nuclei-templates`](https://github.com/disclose/nuclei-templates) |
| Nmap | [`nmap-lookup`](https://github.com/disclose/nmap-lookup) |
| Burp Suite | [`burp-lookup`](https://github.com/disclose/burp-lookup) |
| Caido | [`caido-lookup`](https://github.com/disclose/caido-lookup) |
| ZAP | [`zap-lookup`](https://github.com/disclose/zap-lookup) |
| Chrome | [`chrome-extension-v2`](https://github.com/disclose/chrome-extension-v2) |

## API

The lookup API is documented at [lookup.disclose.io/api-docs](https://lookup.disclose.io/api-docs).

## License

AGPL-3.0-or-later, the same license family as BBOT. See `LICENSE`.
