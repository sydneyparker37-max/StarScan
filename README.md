# StarScan

An authorised threat-surface scanner: an orchestration and advisory layer over
established open-source scanners. It takes a target an operator has **proven
control of**, runs a layered assessment inside a time-boxed, rate-limited
engagement, and returns prioritised findings with concrete remediation.

This repository implements **Phase 0 (skeleton), Phase 1 (authorisation) and
Phase 2 (nmap and testssl.sh)** of the design document. The authorisation path
shipped first, because retrofitting it means every stored result has questionable
provenance; the scanners now sit behind that gate and cannot run without it.

**It reads; it does not write.** No exploitation, no credential attacks, no
lateral movement, no social engineering.

---

## What is implemented

| Design doc item | Where |
|---|---|
| Finding schema, assets, engagements, runs, audit log as real tables | `app/models.py`, `migrations/versions/` |
| FastAPI app + worker, Postgres, Redis/RQ, Docker Compose | `app/main.py`, `app/api.py`, `app/jobs.py`, `app/worker.py`, `docker-compose.yml` |
| Target verification: DNS TXT, well-known file, Ed25519-signed manual approval for IP/CIDR | `app/verify.py`, `app/authorisation.py`, `app/services.py` |
| Engagement scope record (window, profiles, exclusions, rate ceiling, named authoriser) | `app/models.py` (`Engagement`), `app/services.py` |
| `assert_in_scope` gate, called at three points | `app/scope.py`, `app/services.py`, `app/jobs.py` |
| Append-only, hash-chained audit log, enforced by DB triggers | `app/audit.py`, initial migration |
| Global kill switch | `app/killswitch.py` |
| Normalisation, stable fingerprint, cross-scanner dedupe | `app/normalise.py`, `app/pipeline.py` |
| Scanner interface (`available/preflight/run/parse`) and a shell-free process runner | `app/scanners/base.py`, `app/scanners/process.py` |
| nmap wrapper: host discovery, port/service inventory, XML parser | `app/scanners/nmap.py` |
| testssl.sh wrapper: protocol/cipher/certificate checks, JSON parser | `app/scanners/testssl.py` |
| Server-rendered report pages (the same templates Phase 5 will print to PDF) | `app/templates/` |
| Client-facing report whose coverage statement is derived from the run's own jobs | `app/report.py`, `app/templates/report.html` |
| Per-engagement rate ceiling: shared token bucket and concurrency cap, held around every scanner process | `app/ratelimit.py`, `app/jobs.py`, `app/scanners/process.py` |

### Not built yet (by design)

Phases 3–6: nuclei with self-hosted interactsh, trivy/osv-scanner, KEV/EPSS
enrichment and effective-severity scoring, the curated remediation library, PDF
export and scan-to-scan diffing, ZAP, cloud posture, scheduling, multi-tenancy and
per-user access control. `web-passive`, `web-active` and `sca` are therefore
refused at enqueue with `PROFILE_HAS_NO_SCANNERS` instead of queueing a run that
would find nothing and look like a pass.

---

## Quick start (Docker Compose)

```bash
cp .env.example .env
python -c "import secrets;print('OPERATOR_API_TOKEN=' + secrets.token_urlsafe(32))" >> .env
docker compose up --build
```

* `db` — PostgreSQL 16, not published to the host
* `migrate` — `alembic upgrade head`, runs once and exits
* `app` — uvicorn on <http://localhost:8000>
* `worker` — `python -m app.worker` (RQ)
* `redis` — queue, not published to the host

Manual IP/CIDR approval needs an authorising keypair: the private key stays with
the authorising party, and the deployment gets only the public key.

```bash
docker compose run --rm -v "$PWD:/srv/starscan" app \
  python scripts/authorisation.py keygen --private-key-file authorisation.key
# paste the printed AUTHORISATION_PUBLIC_KEY line into .env, then:
```

Then seed a reviewable demo (a loopback target approved the way the design doc
requires for IP ranges, one engagement, one run). The seed signs the authorisation
with that private key; there is no demo bypass:

```bash
docker compose run --rm -v "$PWD:/srv/starscan" app python scripts/demo_seed.py
```

### Compose exit criteria

Phase 0 — “a working page showing a finding that came through the queue”:
open <http://localhost:8000>, the run page and dashboard list the stub finding
produced by the worker.

Phase 1 — “an out-of-scope scan attempt is refused at enqueue *and* in the
worker, and the refusal appears in the audit log”: covered by
`tests/test_api_flow.py` and `tests/test_worker_gate.py`, and reproducible by
hand with the scope-check and run endpoints below.

---

## Running without Docker

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
export DATABASE_URL=postgresql+psycopg://starscan:starscan@localhost:5432/starscan
export REDIS_URL=redis://localhost:6379/0
export OPERATOR_API_TOKEN=$(python -c "import secrets;print(secrets.token_urlsafe(32))")
.venv/bin/alembic upgrade head
.venv/bin/uvicorn app.main:app --reload        # terminal 1
.venv/bin/python -m app.worker                  # terminal 2
```

If no Redis is available, set `EXECUTION_MODE=inline`: jobs then execute in a
background thread of the API process. It is fine for a single-node review box
and for CI, but it loses the queue's durability and at-most-once delivery, so it
is not the supported production configuration.

---

## API walkthrough

All writes need `X-Operator-Token: $OPERATOR_API_TOKEN`. Reads are open to the
deployment network (see limitations).

### 1. Claim a target and prove control

```bash
curl -sX POST localhost:8000/api/targets -H "X-Operator-Token: $TOKEN" \
  -H 'content-type: application/json' -d '{"kind":"domain","host":"example.com"}'
```

The response contains the challenge: publish

```
_scanverify.example.com.  TXT  "scanner-verify=<token>"
```

or serve `https://example.com/.scan-verification.txt` containing the token, then:

```bash
curl -sX POST localhost:8000/api/targets/<id>/verify -H "X-Operator-Token: $TOKEN"
```

Verification lasts 90 days, and a failed re-check revokes it immediately.

IPs and CIDR ranges cannot prove control by DNS, so they take the documented
manual route — a signed authorisation document plus an explicitly named
approver. The document is an Ed25519 signature over a canonical statement that
binds the target, the reference, the approving human and an expiry:

```bash
# once, by the authorising party: the private key never leaves them
python scripts/authorisation.py keygen --private-key-file authorisation.key
# -> AUTHORISATION_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----\n..."  (put it in .env)

# per range they authorise
python scripts/authorisation.py sign --private-key-file authorisation.key \
  --kind cidr --host 10.0.0.0/24 --ref SIGNED-DOC-42 \
  --approver "Grace Hopper" --expires-at 2026-12-31T00:00:00Z

curl -sX POST localhost:8000/api/targets/<id>/approve -H "X-Operator-Token: $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"authorisation_ref":"SIGNED-DOC-42","approver_name":"Grace Hopper",
       "expires_at":"2026-12-31T00:00:00+00:00","signature":"<base64>"}'
```

The server rebuilds the statement from the target and the request, verifies the
signature against `AUTHORISATION_PUBLIC_KEY`, and only then marks the target
verified. With no key configured the route is closed rather than open. There is
no bypass flag, not even for administrators — and the operator token cannot
produce a signature, so nobody can approve their own range.

The signed term becomes the target's verification expiry and may not exceed
`VERIFICATION_TTL_DAYS`. Rotating the public key instantly invalidates every
approval signed with the old one; the gate re-verifies the stored statement on
every read rather than trusting the row's state.

### 2. Open an engagement (the scope record)

```bash
curl -sX POST localhost:8000/api/engagements -H "X-Operator-Token: $TOKEN" \
  -H 'content-type: application/json' -d '{
    "name": "Q2 external review",
    "target_ids": ["<target-id>"],
    "allowed_profiles": ["discovery", "tls"],
    "not_before": "2026-06-01T09:00:00Z",
    "not_after":  "2026-06-08T17:00:00Z",
    "authoriser_name": "Ada Byron",
    "authorisation_ref": "AUTH-2026-001",
    "excluded_hosts": ["payments.example.com"],
    "max_requests_per_second": 2
  }'
curl -sX POST localhost:8000/api/engagements/<id>/activate -H "X-Operator-Token: $TOKEN"
```

Activation is refused unless at least one target is currently verified and an
authoriser is named.

### 3. Dry-run the scope before committing

```bash
curl -sX POST localhost:8000/api/engagements/<id>/scope-check \
  -H 'content-type: application/json' \
  -d '{"host":"www.example.com","port":443,"profile":"tls"}'
# -> {"allowed": false, "violation": {"code": "HOST_NOT_IN_SCOPE", ...}}
```

### 4. Run

```bash
curl -sX POST localhost:8000/api/engagements/<id>/runs -H "X-Operator-Token: $TOKEN" \
  -H 'content-type: application/json' -d '{"profile":"discovery"}'
```

Out of scope → `403` with a stable code, no run and no jobs created, and a
`scope_violation_blocked` row in the audit log.

A run's report (`/api/runs/<id>` and `/runs/<id>`) lists what *that run*
observed, tagged `new` or `persisting` against the previous run of the same
engagement, and a separate `fixed` list for findings the previous run saw and
this one did not. `fixed` here means "not observed": the finding keeps its own
status until the remediation is verified.

### 5. The client report

```bash
curl -s localhost:8000/api/runs/<run-id>/report   # JSON
# open http://localhost:8000/runs/<run-id>/report  # the printable page
```

The report opens with a coverage statement, not a findings table, because a
findings list on its own says what was seen and never what was looked at. The
coverage status is derived from that run's jobs at generation time, so it cannot
be written by hand, and the document names what was tested, what was not and
why, which profile was covered, and which authorised profiles were not run.

| Coverage status | When | What the report tells the client |
|---|---|---|
| `complete` | every requested check succeeded | what ran, and that the findings are what those checks observed |
| `partial` | a check failed or was refused, or the run was cancelled | which checks did not complete, and that their area is not tested rather than clean |
| `blocked` | the scope gate refused every check | nothing reached the target; the report is not an assessment |
| `not_run` | the run created no jobs | nothing was tested |
| `in_progress` | checks are still queued or running | a snapshot, explicitly not a final result |

Every report repeats the standing limits: no exploitation or credential
attacks, no vulnerability matching yet, only the profiles listed as covered were
run, and an absent finding is not proof that a weakness is absent. A lapsed
target verification is noted too, since it changes what the client may rely on
the report for.

Coverage belongs to a run, not to an engagement: two runs with different
profiles cover different things, so the deliverable is per run and the report
names the profile it covers.

### 6. Findings, audit, kill switch

```bash
curl -s localhost:8000/api/findings?engagement_id=<id>&severity=high
curl -s localhost:8000/api/audit            # includes chain verification status
curl -sX POST localhost:8000/api/admin/kill-switch -H "X-Operator-Token: $TOKEN" \
  -H 'content-type: application/json' -d '{"engaged":true,"reason":"client request"}'
```

---

## The scope gate

`app/scope.py` is a pure function over an immutable `EngagementScope` snapshot,
so every refusal case is unit-tested without a database or a network. It runs at
three points, each independently sufficient:

1. **Enqueue** (`services.create_run`) — the whole enqueue is atomic: one
   out-of-scope target creates no run and no jobs.
2. **Worker, before a command exists** (`jobs.run_scan_job`) — scope is re-read
   from the database; the job payload is never trusted. The host is then
   resolved once (`app/resolution.py`) and every address it points at is checked
   (`pin_resolved_address`), so the decision is about an address and not only a
   name.
3. **After the scan** (`select_in_scope_hosts`) — anything reported for a host
   that was not authorised (redirect target, discovered subdomain, third-party
   dependency) is discarded and audited.

Rules:

| Situation | Result |
|---|---|
| Verified host, matching profile and port | allowed |
| `example.com` verified, request for `notexample.com` | refused (`HOST_NOT_IN_SCOPE`) — matching is on label boundaries |
| `example.com` verified, request for `www.example.com` | refused unless `*.example.com` is verified: a wildcard authorisation is an explicit decision |
| `*.example.com` verified, request for the apex | refused |
| Host matches `excluded_hosts` (or is a subdomain of one) | refused (`HOST_EXCLUDED`), even if also verified |
| Engagement `draft`/`suspended`, or now outside `not_before`/`not_after` | refused |
| Profile not in `allowed_profiles`, port outside `allowed_ports` | refused |
| Engagement has no verified targets | refused before any host check |
| Target verification expired | refused (`TARGET_VERIFICATION_EXPIRED`), and `load_scope` never treats it as verified |
| Verified `example.com` resolves to `127.0.0.1`, `10.1.2.3`, `169.254.169.254`, `100.64.0.1`, `fe80::1` or another non-public address, with no CIDR authorised | refused (`DNS_UNSAFE_ADDRESS`) — a name authorisation is not an address authorisation |
| Engagement authorises `10.0.0.0/8`, the name resolves to `10.1.2.3` | allowed, and the scan is pinned to `10.1.2.3` |
| Engagement authorises `10.0.0.0/8`, the name resolves to `192.168.0.10` | refused (`DNS_ADDRESS_NOT_IN_SCOPE`) |
| The name does not resolve at all | refused (`DNS_RESOLUTION_FAILED`) — an address nobody can name is an address nobody authorised |
| Verified IP literal, but the resolver disagrees with it | refused |
| One name, several addresses, one of them unauthorised | the whole name is refused |
| Manual IP/CIDR approval whose signature no longer verifies (edited row, rotated key, or an approval recorded before this route existed) | refused (`TARGET_VERIFICATION_EXPIRED`) — `load_scope` re-checks the signed statement instead of trusting the stored state |
| Signed document's expiry later than `VERIFICATION_TTL_DAYS` | refused at approval (`AUTHORISATION_TERM_TOO_LONG`) |
| Manual approval for a domain | refused (`MANUAL_APPROVAL_NOT_APPLICABLE`) — domains prove control by DNS |

The worker resolves *then* scans: the scanned command gets the validated address
as its target, not the hostname. nmap is pointed straight at the address;
testssl.sh gets `--ip`, which connects to that address while keeping the URI
hostname for SNI and the certificate checks. The completion audit record carries
`resolved_addresses` and `pinned_address` so an operator can see what was
checked and where the traffic went.

Rate ceiling (`max_requests_per_second`) is a promise for the whole engagement,
not for each job. Before a scanner process starts, the runner waits for a token
from a bucket keyed by `engagement_id` in Redis, and holds one of at most
`MAX_CONCURRENT_SCANS_PER_ENGAGEMENT` slots for that engagement. Each process is
given `ceiling // cap` as its own rate, so two workers add capacity without
adding traffic. The default cap is 2, and it can never exceed the ceiling.
Waiting for a token or a slot honours the kill switch, and a slot lease expires
if its worker dies. In `inline` mode, or if Redis is unreachable, the limiter is
process-local; see the limitations below. Scanners cannot raise the ceiling.

---

## Scanners (Phase 2)

| Profile | Scanners | What it answers |
|---|---|---|
| `discovery` | nmap `-sn` | which authorised hosts answer, as one INFO inventory entry per host |
| `tls` | nmap `-sT -sV -p 443`, testssl.sh | what is listening on the port, then the protocol, cipher and certificate problems |
| `web-passive`, `web-active`, `sca` | — | refused: no scanner exists for them yet |

Both wrappers are unprivileged (`-sT` connect scan, no raw sockets), build their
argv as a list with no shell anywhere, run with a scrubbed environment, are
killed as a process group on timeout, and store nothing when they fail. The rate
ceiling is the engagement's: it arrives in `Plan.max_requests_per_second` as
this process's share (`ceiling // concurrency cap`) and becomes nmap's
`--max-rate`. testssl.sh is sequential, so that ceiling is an upper bound it
cannot exceed rather than a target it paces towards.

What nmap results become findings (everything else is inventory or another
phase's job):

| Observation | Severity |
|---|---|
| Docker API reachable on 2375/2376 | critical |
| Redis, Memcached, Elasticsearch, MongoDB, Cassandra reachable | high |
| FTP, Telnet, TFTP, rlogin, rsh, VNC reachable | medium (cleartext, CWE-319) |
| MySQL, PostgreSQL, MSSQL, Oracle reachable | medium |
| Any other non-web port open | low |
| 80/443 open | info (the TLS and HTTP layers report on these) |

For testssl.sh, passing rows (`OK`, `FINE`) and context rows (`INFO`) are not
findings at all; `WARN` becomes low, and severity otherwise comes from the tool.
Results are always attributed to the host the gate approved, never to a PTR
record or a service banner, so the post-scan scope filter and the asset identity
stay anchored to the authorised target.

### Installing the tools

```bash
# Debian/Ubuntu (the container image already does this)
sudo apt-get install -y nmap

# testssl.sh: a shell script, installed beside the app
git clone --depth 1 https://github.com/drwetter/testssl.sh /opt/testssl
export TESTSSL_BINARY=/opt/testssl/testssl.sh
```

Both are resolved from `NMAP_BINARY` / `TESTSSL_BINARY` (a bare name is looked up
on `PATH`). A missing tool is not a crash: the job fails with
`SCANNER_UNAVAILABLE: <tool> is not installed` and the run reports `partial`, so a
half-installed deployment cannot look like a clean scan.

## Tests

```bash
pip install -e '.[dev]'
pytest                       # needs PostgreSQL
```

The suite runs against real PostgreSQL 16 because the schema depends on JSONB,
arrays, advisory locks and triggers; testing against SQLite would test a
different product. Point it at a database with:

```bash
export TEST_DATABASE_URL=postgresql+psycopg://starscan:starscan@127.0.0.1:5432/starscan_test
```

The default is that URL. To get one from Compose, publish Postgres on loopback
only (`ports: ["127.0.0.1:5432:5432"]` on the `db` service) and create the test
database once:

```bash
docker compose up -d db
docker compose exec db createdb -U starscan starscan_test
```

Alternatively `pip install pgserver` provides a PostgreSQL 16 binary with no
Docker at all, and `TEST_DATABASE_URL` can point at its socket.

Each test runs in a transactional savepoint and rolls back. Without a reachable
database the tests skip with a message rather than passing silently.

Coverage highlights:

* `test_scope_gate.py` — every refusal case: out-of-scope host, suffix attack,
  subdomain without wildcard, excluded host, expired/suspended engagement,
  expired verification, profile and port violations, CIDR membership, plus the
  post-scan filter.
* `test_api_flow.py` — verification, manual approval, activation preconditions,
  refusal at enqueue with the audit row, queue outage handling, and a full run
  that stores a finding and renders it on the dashboard, run page, finding page
  and audit page.
* `test_worker_gate.py` — worker-side refusal after suspension, forged job
  payloads, post-scan host filtering, kill switch behaviour, idempotent jobs,
  cross-scanner dedupe and reopening of a fixed finding.
* `test_report.py` — the coverage statement for every run state (complete,
  partial, blocked, not run, in progress, cancelled), the authorised-but-not-run
  profile gap, the absence-of-findings caveat, and both report endpoints over a
  real run, including one whose scanner is missing.
* `test_authorisation.py` — signed manual approval: the canonical statement,
  every edited field invalidating the signature, a signature from another key,
  malformed statements and keys, the policy ceiling on the signed term, and the
  gate dropping a target whose proof was tampered with or signed by a key that
  has since been rotated.
* `test_resolution.py` — resolve-then-scan: normalisation, resolver failure,
  loopback/RFC1918/link-local/CGNAT/multicast answers without an authorised
  CIDR, an internal address that *is* authorised, one bad address among good
  ones, excluded ranges, and an IP literal the resolver contradicts.
* `test_audit.py` — chain linkage, tamper detection, and the database triggers
  that reject `UPDATE`, `DELETE` and `TRUNCATE`.
* `test_verification.py` — TXT and well-known checks, redirect-to-another-host
  refusal, revocation on failed re-check.
* `test_scanners.py` — command building (including a hostname that looks like a
  shell command), parser mappings for both tools, closed/filtered ports, CIDR
  attribution, the engagement rate ceiling reaching `--max-rate`, a missing
  binary, a killed timeout, and proof that the gate runs before any process is
  started.
* `test_ratelimit.py` — the ceiling divided across the concurrency cap for every
  rate/cap pair, the local bucket's pacing and abort, the slot cap and its
  release on failure, the engagement-scoped Redis keys, the Redis-down fallback,
  and the process runner taking and releasing a slot around a real process.

The scanner tests never open a socket: `tests/conftest.py` points both wrappers
at scripts that emit real nmap XML and a real testssl.sh JSON report.

---

## Security notes and limitations

* **Reads are unauthenticated** on the assumption that the app is bound to a
  trusted network. Per-user access control is Phase 6; until then do not expose
  port 8000 publicly.
* **Single operator token.** Every write is audited with actor `operator`;
  there is no per-user attribution yet. The manual IP/CIDR route is the one
  exception that needs more than that token: it requires a signature from the
  authoriser's private key, which this deployment does not hold. Key custody is
  therefore a real control — if the operator also owns the signing key, the
  second-party property is gone, so keep it with the client.
* **`EXECUTION_MODE=inline`** trades queue durability for simplicity. Use
  `redis` when more than one person relies on the results.
* **The rate ceiling is shared through Redis.** In `inline` mode, or when Redis
  is unreachable, the token bucket and the concurrency cap live in one process.
  The ceiling then holds only while that process is the only one scanning. In
  `redis` mode it holds across workers, which is the supported deployment.
* **The RQ transport is not exercised by the test suite** (no Redis in CI): tests
  call the same `run_scan_job`/`execute_job` function the worker calls. The
  enqueue outage path is tested; `docker compose up` is what proves the RQ hop.
* **Self-hosted OAST only.** `INTERACTSH_SERVER` is empty by default. Do not
  point it at a public interactsh instance: callbacks would leak client hostnames
  and tokens to a third party.
* **Only `discovery` and `tls` scan anything.** The remaining profiles are
  refused at enqueue rather than silently producing no findings.
* **No vulnerability matching yet.** nmap reports open services; it does not
  claim a version is vulnerable. That is Phase 3's job, and until then a clean
  run means "nothing this phase looks for", not "nothing is wrong". The client
  report's coverage statement states this, and refuses to call an incomplete run
  complete.
* **Nmap licensing.** nmap is installed from the distribution package
  (`apt-get install nmap`) and never vendored into this repository; its licence is
  not ours to redistribute with our own code. testssl.sh is fetched at deploy
  time, not committed.
* **testssl.sh `--headers` findings are stored as `tls`.** Keeping one scanner in
  one category keeps fingerprints stable across phases; the trade-off is that
  HSTS-style headers sit under `tls` rather than `web`.
