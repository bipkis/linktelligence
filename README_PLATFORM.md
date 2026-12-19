# Linktelligence — unified infrastructure security platform

This file describes the integrated deployment on top of the existing GNN, LAN collector and CVE Researcher modules.

## Services

| Service | Container | Role |
|---|---|---|
| FastAPI + GNN | api | Existing GNN inference, deterministic topology diagnostics, unified ingestion and asset/finding API |
| External network scanner | network-scanner | Nmap TCP inventory + Nuclei HTTP(S) CVE/misconfiguration templates |
| Dashboard | dashboard | Single UI for GNN result, topology diagnostics, assets, agent status, vulnerability register and detailed scan reports |
| LAN topology collector | lan-collector profile | Existing ARP/Nmap/SNMP/HTTP-fingerprint collector, scheduled upload |
| Host vulnerability agent | host-agent profile | Grype filesystem/package scan and secure report upload |

The api container stores all platform projections and original CVE reports in one persistent SQLite database volume. The scanner is separated from FastAPI so Nmap/Nuclei workloads do not consume API worker processes.

## Data flow

    LAN collector ──(topology + IP/MAC metadata)──┐
                                                   v
    External scanner ──(Nmap/Nuclei report)──> FastAPI + GNN ──> SQLite
                                                   ^
    Host agent ────────(Grype + machine-id/IP/MAC)─┘
                                                   |
                                                   v
                                             Dashboard UI

1. The LAN collector discovers devices and builds a graph. It sends GNN input (nodes, edges) plus a separate assets[] metadata envelope. The GNN feature pipeline only sees nodes and edges, preserving model compatibility.
2. The unified topology endpoint runs the exact existing model/diagnostic flow and persists a snapshot with the model output and rule-based findings.
3. Nmap/Nuclei reports are normalized and stored as external observations; the same results are projected into the common vulnerability register.
4. The Grype agent sends a host report. The API correlates a host against prior observations using machine-id, MAC, IP and hostname aliases, then projects package/CVE findings into that host's asset record.
5. The dashboard reads one overview, the latest topology, assets and findings. It never recalculates GNN predictions in the browser.

## Asset identity and correlation

The common asset key is stable once discovered. The preferred matching order is machine-id, MAC address, IP address, then hostname. The collector and agent expose identifiers as metadata, never as GNN node features. An IP address can be reassigned and hostnames can be duplicated; for higher assurance, add a per-agent enrolled identity/certificate and bind its machine identity to an owner-controlled inventory record.

The collector can import an existing adjacency and per-link metrics export on
each cycle. See [the JSON format and optional Compose overlay](lan_collector/README.md#источники-связей-и-измерений).
Without an export the graph is inferred. FDB entries indicate reachability only.
The dashboard shows link sources, metric coverage, stale observations and differences
between GNN and rule predictions. Observations older than one hour are flagged.
The agent's IP/MAC data reflect the host's network namespace at scan time.

## API

Existing routes remain available:

- POST /api/analyze — backward-compatible GNN-only inference.
- GET /api/sample — demo topology.
- /api/v1/cve/* — external scan, host report ingestion and raw CVE reports.

Unified platform routes:

| Method | Path | Purpose |
|---|---|---|
| POST | /api/v1/platform/topology | Ingest topology, run GNN/diagnostics and persist a snapshot |
| GET | /api/v1/platform/overview | KPI summary and latest analysis |
| GET | /api/v1/platform/topology/latest | Latest topology/model/diagnostics |
| GET | /api/v1/platform/assets | Asset inventory |
| GET | /api/v1/platform/assets/{asset_key} | Asset details and findings |
| GET | /api/v1/platform/findings | Unified vulnerability register |

Admin reads and external scans require X-API-Key with CVE_ADMIN_API_KEY; agent ingestion requires CVE_AGENT_API_KEY; topology uploads accept PLATFORM_COLLECTOR_API_KEY (collector) or CVE_ADMIN_API_KEY (manual dashboard upload). The internal scanner service has its own CVE_SCANNER_API_KEY and is not published to the host.

## Topology history and expert evaluation

Open **История топологии** in the dashboard. Filter by exact site name and select a
date for the archived graph and the predictions originally saved with it. Archived
nodes use snapshot-time asset keys. Current finding counts are intentionally omitted.

Select **A** and **B**, then **Сравнить**. The direction is A → B, including when
selecting across pages. Both snapshots must have the same site, collector and source.
The comparison covers node membership and types, undirected links, bandwidth,
throughput and evidence sources. Observation timestamps alone do not count as changes.
An apparent disappearance can reflect incomplete observation or a changed asset key.
IP and hostname identities are weaker than stable machine IDs or MACs.

By default, the comparison excludes missing, ambiguous and ephemeral asset keys
and their incident edges. Use **Номера узлов стабильны** only when the same node
IDs refer to the same devices in both graphs. Different or unknown model versions
are flagged. A change of GNN score alone does not establish a change in network health.

### Evaluating a real LAN

Open a real snapshot and enter independent references in **Экспертная проверка снимка**.
Use contemporaneous measurements for congestion and an independently verified network
diagram for the two structural risk categories. The first category is a graph with
hosts but neither a firewall nor IDS/IPS. The second is a direct printer-router edge.
Each category counts once. Supply a score in [0,1] only if an independent, consistent
scoring rubric is available. Record the evidence in the note. Do not copy model outputs
or calculated rule labels as ground truth.

The application requires an administrator key. The reviewer name and real-network
confirmation are user declarations, not authenticated personal identities or proof
of measurement. Sample/demo graphs, marked synthetic or test sources, edgeless graphs
and legacy graphs without a weights fingerprint cannot be reviewed. Blank fields are
excluded from each metric. Resubmission replaces the entire set of labels for that
snapshot, preserving older revisions. A stale revision returns HTTP 409.

The panel groups snapshots by site, collector, source and SHA-256 of the original
model weights. It reports exact-match accuracy separately for congestion and risk
class, plus mean absolute error against the saved score. Each metric shows its own
sample count. A dash means no references. Counts include provisional graphs and show
their number separately. Repeated snapshots of one LAN may be correlated. This is
descriptive monitoring of reviewed snapshots, not a held-out generalization estimate.
No training or model replacement takes place.

Schema migration 8 adds indexes and the revision table. It preserves old snapshots.
All routes below require admin authentication under `/api/v1/platform/topology`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/history?site=lab&limit=10&offset=0` | Newest first, site optional |
| GET | `/snapshots/{id}` | Archived graph, diagnostics and latest review |
| GET | `/compare?before={idA}&after={idB}&by_id=false` | Compare A with B |
| PUT | `/snapshots/{id}/review` | Save revision, starting with `revision=0`, `real_network=true`, reviewer, note and one or more of bottleneck, security_class, score |
| GET | `/snapshots/{id}/evaluation` | Metrics for the selected snapshot's group |

## Quick start

1. Copy .env.example to .env.
2. Replace all four API keys with independently generated high-entropy secrets.
3. Validate Compose configuration:

       docker compose --env-file .env config

4. Build and start the core platform:

       docker compose --env-file .env up --build -d

Open http://127.0.0.1:8080, enter CVE_ADMIN_API_KEY, and connect. API is bound to 127.0.0.1:8000 by default; dashboard to 127.0.0.1:8080.

Check deployment:

       docker compose ps
       docker compose logs -f api network-scanner dashboard
       curl http://127.0.0.1:8000/api/health
       curl http://127.0.0.1:8000/api/v1/cve/health

### Update Nuclei templates

After reviewing the template update process, update templates in the persistent scanner volume:

       docker compose exec network-scanner nuclei -update-templates

Review/pin the community templates before scanning production systems. Nuclei checks are active HTTP requests; excluding intrusive tags does not prove that every selected template is side-effect-free.

### Enable the LAN collector

Configure COLLECTOR_SUBNET in .env to an explicitly authorized local subnet, then:

       docker compose --env-file .env --profile collector up --build -d lan-collector
       docker compose logs -f lan-collector

The collector uses host networking and NET_RAW/NET_ADMIN capabilities to see the physical host's LAN. Empty COLLECTOR_SUBNET only collects the local host's current ARP/neighbour observations and interfaces; set a CIDR explicitly to enable Nmap discovery. SNMP v2c community strings are sent as clear text on the network; use read-only communities, restricted management VLANs, or prefer SNMPv3 authPriv for production (the current collector CLI supports v2c only).

For one-off collection outside Docker:

       export PLATFORM_COLLECTOR_API_KEY='...'
       python lan_collector/linktelligence_collector.py collect --subnet 10.10.0.0/24 -o topology.json
       python lan_collector/linktelligence_collector.py send topology.json --url http://127.0.0.1:8000

### Enable a local host agent

For a single Linux host only:

       docker compose --env-file .env --profile agent up --build -d host-agent
       docker compose logs -f host-agent

This optional profile mounts the host root filesystem read-only, uses host network/PID/UTS namespaces and runs as root to maximize package visibility. It is not a central multi-host agent. For multiple machines, deploy Dockerfile.agent/the Python package natively on each endpoint and configure:

       export LINKTELLIGENCE_SERVER_URL="https://linktelligence.example"
       export LINKTELLIGENCE_CVE_API_KEY="$CVE_AGENT_API_KEY"
       python -m cve_researcher.agent --root /

HTTPS is required for non-loopback agent uploads.

# Scheduled scans

All schedule values are expressed in seconds. Set a job interval to `0` to
disable it, except Grype: its host-agent profile requires an interval of at
least 60 seconds.

| Variable | Job | Default |
| --- | --- | ---: |
| `NUCLEI_SCAN_INTERVAL_SECONDS` | Scheduled Nmap discovery + Nuclei checks | `0` (disabled) |
| `GRYPE_SCAN_INTERVAL_SECONDS` | Local host package scan via Grype | `3600` |
| `COLLECTOR_INTERVAL_SECONDS` | LAN host/topology discovery and upload | `900` |

For example, to scan an authorized /24 network daily, scan the host hourly,
and collect the LAN every 15 minutes:

```dotenv
CVE_ALLOWED_CIDRS=10.10.0.0/24
NUCLEI_SCAN_INTERVAL_SECONDS=86400
NUCLEI_SCAN_TARGET=10.10.0.0/24
GRYPE_SCAN_INTERVAL_SECONDS=3600
COLLECTOR_INTERVAL_SECONDS=900
COLLECTOR_SUBNET=10.10.0.0/24
```

The Nuclei scheduler runs once immediately after startup, then follows the
configured interval. It calls the existing authenticated
`POST /api/v1/cve/network-scan` endpoint, so reports and findings are stored
through the same path as manual scans. That endpoint performs Nmap host/service
discovery first and then Nuclei checks on discovered HTTP(S) services; it is
not a Nuclei-only run. The target must be within `CVE_ALLOWED_CIDRS`.
Scheduled scans are disabled by default.

Enable the optional LAN collector and host agent profiles:

```bash
docker compose --env-file .env up --build -d
docker compose --env-file .env --profile collector up --build -d lan-collector
docker compose --env-file .env --profile agent up --build -d host-agent
```

The Dashboard's **История сканирований** table has an **Открыть** action for each report. External scan details include Nuclei execution state, HTTP(S) target count, findings, warnings and Nmap-discovered services.\n\nCheck scheduler and worker logs:

```bash
docker compose logs -f scan-scheduler
docker compose logs -f lan-collector
docker compose logs -f host-agent
```

Changing intervals in `.env` requires recreating the corresponding containers.
For example:

```bash
docker compose --env-file .env up -d --force-recreate scan-scheduler
docker compose --env-file .env --profile collector up -d --force-recreate lan-collector
docker compose --env-file .env --profile agent up -d --force-recreate host-agent
```

The Grype agent is currently a single-host profile; deploy one agent on each
machine to inventory multiple hosts. The LAN collector is a separate process
from the Grype agent.

### External vulnerability scan

1. Set CVE_ALLOWED_CIDRS to specific owned/authorized CIDRs in .env.
2. Recreate services so the scanner receives the configuration.
3. Use the dashboard external scan form, or:

       curl -X POST http://127.0.0.1:8000/api/v1/cve/network-scan \
         -H "X-API-Key: $CVE_ADMIN_API_KEY" \
         -H "Content-Type: application/json" \
         -d '{"target":"10.10.0.15"}'

The scanner defaults to TCP connect/service detection and a capped top-port set; Nuclei checks discovered HTTP(S) endpoints. CVE_MAX_TARGETS defaults to 256 addresses per request. No target is accepted unless every address is inside the explicit allowlist.

## Remediation Planner and Executor status

The Remediation Planner stores advisory plans after checking Grype fixed-version evidence
against identity-verified host APT metadata. Native APT simulation is followed by a
simulation approval. Creating an execution job is a distinct, second administrator action
that creates an immutable, host-bound execution authorization. The execution worker and
API lifecycle are now integrated, but package installation remains **disabled by default**.

See [Remediation Executor design proposal](docs/REMEDIATION_EXECUTOR_DESIGN.md) for the
security architecture, approval binding, audit trail and release gates.

### APT coverage and host readiness

The host agent queries local APT metadata for eligible Debian packages in existing
findings in batches of up to 128 names. The checked count includes successful queries
even when APT returns no candidate. Failed batches leave the report incomplete with
status `error`. Their packages are excluded from the checked count. These read-only
queries neither refresh package lists nor install packages.

The admin asset list and detail endpoints expose `remediation_readiness`.
The dashboard shows the last agent report and APT check separately from network
observations, plus executor registration and last contact. Registration alone does
not establish that the executor is currently online. Review warnings before creating
a plan. Server-side checks still apply to simulation and execution.

Deploy the updated API and dashboard together. Update the agent separately on each
reporting host. Existing reports retain their original coverage until a new report
arrives. Recreate plans that reference an older APT check. This change does not
enroll executors or enable package installation.

### Executor heartbeat and independent APT refresh

Each authenticated simulation queue poll with the enrolled machine ID updates
`executor_last_seen`, including an empty poll. The status in the Assets table is
`online` for less than 60 seconds, `delayed` through 180 seconds, `offline` after
180 seconds and `never_connected` before the first contact. The clock measures
polls. A long-running job can temporarily move a healthy worker to delayed or
offline. Use the default 15-second polling interval for these thresholds.

Upgrade the API and dashboard together, then replace the deployed
`/opt/linktelligence/cve_researcher/host_executor.py` from the same commit and
restart `linktelligence-remediation-executor.service`. Existing credentials and
tunnel settings remain valid. Database migration 9 adds the refresh queue.
Only workers advertising `X-APT-Refresh: 1` receive these jobs. Legacy simulation
workers can still poll, but their online status does not demonstrate support for
refresh. Update the worker if a request remains queued.

In **Активы**, select **Обновить данные APT** on a registered host in
`apt_simulation` mode. The dashboard polls assets every 5 seconds while pending
and 30 seconds otherwise when visible. The admin endpoint
`POST /api/v1/platform/remediation/apt-refresh` accepts an `asset_key` only.
It coalesces pending requests for the enrollment and expires them after 10 minutes.
Read `remediation_readiness.apt_refresh` on the asset for the latest outcome.

The executor checks the host platform and index freshness, then reads local
`apt-cache policy` in batches of 128 for up to 3,000 distinct Debian package
names in existing open findings. It never refreshes repository indexes, runs a
new finding collection or installs packages. The server requires the complete
requested set, validates enrollment, and discards results superseded by newer
reports. Errors preserve the previous APT policy. Successful refresh replaces
only the asset's APT metadata. Agent timestamps, findings and archived reports
stay unchanged. Create a new draft after a successful refresh. All package
identity, fixed version and simulation checks still apply.

### Simulation approval versus execution authorization

Native `apt_simulation` results can be approved or rejected only after the API revalidates
the plan digest, current findings, asset machine identity, APT candidate evidence,
active Executor enrollment and normalized transaction digest. That decision is immutable
and scoped to the simulation. It does not by itself start package installation.

A separate authenticated administrator request to
`POST /api/v1/platform/remediation/approvals/{approval_id}/execution-jobs` creates the
immutable execution authorization and queued job. This is the explicit second action before
a host can claim an executable job. Its actor and comment are audited. Review the complete
requested and dependency transaction, exact versions, target host and maintainer-script
warning before taking that action.

### Execution job API and opt-in worker

The job lifecycle is host-bound and auditable:

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/platform/remediation/approvals/{approval_id}/execution-jobs` | Create the separately authorized execution job |
| GET | `/api/v1/platform/remediation/execution-jobs` | List jobs, optionally filtered by asset_key and approval_id |
| GET | `/api/v1/platform/remediation/execution-jobs/{execution_id}` | Read a job |
| POST | `/api/v1/platform/remediation/execution-jobs/{execution_id}/cancel` | Cancel a queued job only |
| POST | `/api/v1/platform/remediation/execution-jobs/{execution_id}/reconcile` | Admin resolves an interrupted job as succeeded or failed |
| POST | `/api/v1/executor/execution-jobs/claim` | Host-scoped claim; executable claims request `execution_requested=true` |
| POST | `/api/v1/executor/execution-jobs/{execution_id}/heartbeat` | Renew the active claim lease |
| POST | `/api/v1/executor/execution-jobs/{execution_id}/phase` | Advance preflight, running and verifying phases |
| POST | `/api/v1/executor/execution-jobs/{execution_id}/result` | Submit bounded package and DPKG verification evidence |

The executor state sequence is `queued → claimed → preflight → running → verifying`.
A successful result is accepted only from `verifying`, must match the approved transaction
digest, must report every approved package at its exact target version, and must include
APT exit code 0 plus a clean `dpkg --audit`. A stale simulation requires a new review.
A claim lease or authorization TTL expiring before the worker enters `running` safely
expires the job without package changes.
Once `running` begins, the approval TTL no longer interrupts an active DPKG transaction;
a lost worker lease moves the job to `interrupted_needs_reconciliation`. Such jobs are never
automatically requeued or retried. The worker does not kill APT/DPKG to meet a network or
heartbeat timeout.

### Independent installation gates

The API/control-plane and package-installation flags are separate:

```dotenv
REMEDIATION_EXECUTOR_MODE=apt_simulation
REMEDIATION_EXECUTION_MODE=control_plane
REMEDIATION_APT_INSTALL_ENABLED=false
```

`REMEDIATION_EXECUTION_MODE=control_plane` enables job queueing, control-plane claims and
lease management. Keep this mode enabled while any execution job is active so heartbeat,
verification and result submission remain available. It does not authorize an executable
claim by itself. Setting `REMEDIATION_APT_INSTALL_ENABLED=true` is the independent
server-side opt-in required before the API will accept `execution_requested=true`. It
blocks new transitions into `running`; setting it back to false after a job is already
running does not interrupt APT and does not block verification/result submission. The API
service receives
`REMEDIATION_EXECUTION_MODE`, `REMEDIATION_EXECUTION_LEASE_SECONDS` and
`REMEDIATION_APT_INSTALL_ENABLED` from `.env`; recreate the API container after changing
them. Keep the installation flag false outside a disposable Debian or Ubuntu amd64/arm64 test
environment.

The native host credential file has a second, independent local opt-in. The default is
false, and the ordinary simulation worker ignores it:

```json
{
  "server_url": "https://linktelligence.example.internal",
  "token": "ONE_TIME_HOST_ENROLLMENT_TOKEN",
  "poll_interval_seconds": 15,
  "request_timeout_seconds": 15,
  "command_timeout_seconds": 300,
  "apt_list_max_age_seconds": 2592000,
  "allow_package_installation": false
}
```

The execution-only worker refuses to start unless this field is the JSON boolean
`true`. The file must remain root-owned with mode `0600`. It also requires a valid
host-scoped executor token and HTTPS for non-loopback API URLs. The installer accepts
only the `apt-platform-v2` execution policy; unknown policy versions fail closed.
Inline HTTP(S) URL userinfo is redacted from captured APT output before it is sent to the API.

**Do not enable both gates or run the execution-only worker on the main Linktelligence
host.** The current systemd unit
`systemd/linktelligence-remediation-executor.service` remains simulation-only and keeps
the host filesystem read-only. It is not suitable for package installation and must not
be repurposed for this worker.

### Supported APT releases

The native executor accepts the following exact OS identities on **amd64 and arm64**.
The API and both host workers share the allowlist in `cve_researcher/apt_platform.py`.

| ID | VERSION_ID | Codename |
|---|---|---|
| debian | 10 | buster |
| debian | 11 | bullseye |
| debian | 12 | bookworm |
| debian | 13 | trixie |
| ubuntu | 22.04 | jammy |
| ubuntu | 24.04 | noble |

The matrix is covered by simulated host tests. Validate the installed Python, APT,
DPKG and systemd versions on a disposable VM for each release before deployment.
No distribution upgrade, repository change or extended support subscription is performed.
[Debian 10 LTS ended in June 2024](https://www.debian.org/News/2024/20240615).
Older releases may need separately maintained repositories with current trusted indexes
and an actual fixed candidate. An archived package list alone cannot provide this.

**Upgrading from v1** — Stop polling, allow active jobs to finish and cancel pending
installations. Deploy the API and both workers together, including `apt_platform.py`.
Restart the simulation service. Existing enrollments can be reused for unchanged hosts.
Create fresh simulations and approvals. The new policy binds each job to the OS ID,
release, codename and architecture. Both the inventory and the host must match.
Old jobs remain readable but cannot be installed by the new worker.

### Scheduled installation on a disposable VM

1. Take a snapshot. Use a Grype host report with a stable machine ID and fresh APT
   evidence. Network-only findings and hosts without an enrolled executor are unsupported.
2. Follow the simulation service setup below. With the API in `apt_simulation` mode,
   enroll the asset once via the administrator endpoint
   `POST /api/v1/platform/remediation/executors/enrollments` with
   `{"asset_key":"<asset key>"}`. Keep the returned token in the protected configuration
   on that host. Run the simulation service and verify that it can return a passed simulation.
3. From the reviewed checkout install the additional files. Ensure the entire
   `/opt/linktelligence` tree is root-owned and only root can write to it.

```bash
sudo install -o root -g root -m 0644 cve_researcher/{__init__,apt_platform,host_executor,execution_worker,apt_installer}.py /opt/linktelligence/cve_researcher/
sudo install -o root -g root -m 0644 systemd/linktelligence-remediation-install.{service,timer} /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/linktelligence-remediation-install.{service,timer}
sudo systemctl daemon-reload
```

4. Review the existing queue before enabling installation. Any still-valid queued
   authorization may run. Set the local JSON flag to true and the API installation flag
   to true as described above. Recreate the API and dashboard from the updated checkout.
   Start the timer for this maintenance session with
   `sudo systemctl start linktelligence-remediation-install.timer`. It runs one claim
   at a time, first after 15 seconds and then 30 seconds after each invocation exits.
5. In **Планирование исправлений**, select open Grype findings, create a plan, queue a
   simulation and refresh its status. Review the host, dependency changes and exact
   versions. Approve the simulation, then choose **Разрешить установку на устройстве**
   and confirm. Use **Обновить задания** to see verified versions or failure reasons.
   Cancellation is available only while queued. A new attempt requires a fresh
   simulation and approval. Check the next Grype report for actual finding closure.
6. Stop polling with `sudo systemctl stop linktelligence-remediation-install.timer`.
   Let any active service finish before changing the control plane or shutting down.
   Check `journalctl -u linktelligence-remediation-install.service`. Disable both
   installation flags after the test. For an interrupted result, inspect the host,
   package versions and DPKG audit before using the reconciliation endpoint with
   `{"status":"failed","comment":"<observations>"}` or verified success. Never
   requeue an uncertain transaction automatically.

Run `node --test dashboard/remediation.test.cjs` for the dashboard checks. The round-trip
test in `linktelligence_platform/tests/test_execution_jobs.py` substitutes host operations.
Validate locking, service interruption and recovery on the disposable VM separately.

### Phase 1: mock-only job workflow

Phase 1 adds SQLite records for host-scoped executor enrollment, queued simulations,
workflow-only approvals, disabled execution records and append-only audit events.

The workflow is disabled by default. To exercise it in a development environment only,
set:

```dotenv
REMEDIATION_EXECUTOR_MODE=mock
REMEDIATION_APT_MAX_AGE_SECONDS=86400
REMEDIATION_APPROVAL_TTL_SECONDS=900
```

The mock workflow does not launch a worker process or invoke APT/DPKG. An administrator
enrolls an asset with a stable machine-id; the API returns a one-time host-scoped token.
The executor uses `X-Executor-Token`, which is not interchangeable with
`CVE_ADMIN_API_KEY`. It claims a synthetic simulation job and submits normalized
package-change records. Installations, removals, downgrades and unknown operations are
blocked.

**Mock identity is not host attestation.** The claim endpoint receives `machine_id` in
the request body, so a caller holding the mock token can assert the enrolled value. This
proves credential-to-asset binding in the control plane, not that the request originated
from the physical machine. Do not expose mock mode to untrusted networks or use it to
authorize real package changes. A real Executor requires host-held mTLS credentials,
enrollment/revocation controls and a separate security review. Current admin audit
records identify the shared admin API-key principal (`admin_api_key`), not an individual
human; per-user authentication/RBAC is required before multi-user approval workflows.

A mock simulation can be approved only to test control-plane transitions. The approval is
marked `approval_scope=mock_only`; its associated execution record is always
`status=not_enabled` and `execution_enabled=false`. There is no execution endpoint or
code path in Phase 1. Do not treat mock approval as authorization to change a host.

New routes (all admin routes require `X-API-Key`; executor routes require the enrolled
host token):

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/platform/remediation/executors/enrollments` | Enroll a host in the active executor mode; token is returned once |
| POST | `/api/v1/platform/remediation/executors/enrollments/{executor_id}/revoke` | Revoke a host token |
| POST | `/api/v1/platform/remediation/plans/{plan_id}/simulate` | Queue an eligible, fresh plan for mock or APT simulation, depending on server mode |
| GET | `/api/v1/platform/remediation/simulations/{simulation_id}` | Read simulation state |
| POST | `/api/v1/executor/jobs/claim` | Claim a job matching the API's active executor mode |
| POST | `/api/v1/executor/jobs/{simulation_id}/simulation-result` | Submit a synthetic or native APT simulation result |
| POST | `/api/v1/platform/remediation/simulations/{simulation_id}/approve` | Approve mock workflow or native simulation-only result |
| POST | `/api/v1/platform/remediation/simulations/{simulation_id}/reject` | Reject a passed simulation |
| GET | `/api/v1/platform/remediation/executions/{execution_id}` | Read the permanently disabled execution record |
| GET | `/api/v1/platform/remediation/audit` | Read append-only remediation audit events |

Run the Phase 1 tests:

```bash
python -m pytest -v linktelligence_platform/tests/test_remediation_jobs.py
```

## Phase 2: native APT simulation-only Host Executor

Phase 2 adds a separate native worker for **Debian and Ubuntu on amd64 and arm64**. It is not part of the
API container and is not an extension of the read-only Grype scanner. The worker polls
the API over HTTPS (HTTP is accepted only for loopback), verifies the local
`/etc/machine-id`, OS release, dpkg architecture, installed package versions, held
packages, APT candidates and local package-list freshness, then invokes a fixed APT
simulation command using an argument array and `shell=False`.

The only APT transaction command is equivalent to:

```text
/usr/bin/apt-get -s --only-upgrade --no-remove --no-install-recommends -V \
  install package=exact-version
```

This is a simulation, not an installation. The worker never runs `apt-get update`,
`apt-get install` without `-s`, `upgrade`, `full-upgrade`, `dist-upgrade`,
`autoremove`, `purge`, or any force/ignore flag. It rejects held packages, stale
package lists, candidate/version drift, fresh package installs, removals, downgrades and
unrecognized operation records. Additional already-installed dependency upgrades are
included in the normalized transaction result.

APT documents that `-s` does not change packages but disables APT's own package-manager
locking. The worker compensates during preflight/simulation by holding POSIX shared locks
on the DPKG frontend, DPKG database and APT lists lock files; a concurrent writer using
the standard locks causes the job to block. These locks are released after simulation,
so the result is still not a reservation for a later package operation and remains
advisory.
A passed native simulation requires a native approval and a separate installation authorization.

### Enablement boundaries

The API setting remains `REMEDIATION_EXECUTOR_MODE=disabled` by default. Supported values:

- `disabled`: all executor job endpoints are disabled;
- `mock`: synthetic Phase 1 workflow only;
- `apt_simulation`: queue jobs for the native simulation-only worker.

Do not set `apt_simulation` on a production host until the test suite passes and the
worker is installed intentionally. The worker requires a one-time host enrollment token.
Store it in a root-owned credential file with mode `0600`; never put it in command-line
arguments, shell history, logs or source control. For non-loopback API URLs, HTTPS with
normal certificate validation is mandatory; redirects are rejected so the executor
credential is not forwarded to a different endpoint.

The systemd unit is
`systemd/linktelligence-remediation-executor.service`. It runs as root to read host
package metadata accurately, has no Linux capabilities, makes the host filesystem
read-only, isolates a private writable `/tmp`, and sets `NoNewPrivileges=yes`. Its
worker implementation has no package installation command. Review the unit and worker
source before installing it.

### Install files (do not start the service yet)

From the repository checkout on a supported Debian or Ubuntu target host:

```bash
sudo install -d -o root -g root -m 0755 /opt/linktelligence/cve_researcher
sudo install -d -o root -g root -m 0700 /etc/linktelligence-executor

sudo install -o root -g root -m 0644 cve_researcher/apt_platform.py /opt/linktelligence/cve_researcher/
sudo install -o root -g root -m 0755 \
  cve_researcher/host_executor.py \
  /opt/linktelligence/cve_researcher/host_executor.py

sudo install -o root -g root -m 0644 \
  systemd/linktelligence-remediation-executor.service \
  /etc/systemd/system/linktelligence-remediation-executor.service

sudo systemd-analyze verify \
  /etc/systemd/system/linktelligence-remediation-executor.service
```

Enrollment is performed only after the control plane is deliberately configured for
`apt_simulation`. The API returns a one-time token; put that token in
`/etc/linktelligence-executor/credentials.json` with this shape:

```json
{
  "server_url": "https://linktelligence.example.internal",
  "token": "PASTE_THE_ONE_TIME_ENROLLMENT_TOKEN_HERE",
  "poll_interval_seconds": 15,
  "request_timeout_seconds": 15,
  "command_timeout_seconds": 300,
  "apt_list_max_age_seconds": 2592000
}
```

For the API running on the same host and bound to loopback, `http://127.0.0.1:8000`
is permitted. Then set permissions:

```bash
sudo chown root:root /etc/linktelligence-executor/credentials.json
sudo chmod 0600 /etc/linktelligence-executor/credentials.json
```

Do not start or enable the service until the API mode, host enrollment and test results
have been reviewed. Starting the worker while the API is disabled will not install
packages, but the worker will be unable to claim jobs. The simulation service never claims installation jobs.

Run worker unit tests without invoking host APT:

```bash
python -m pytest -v cve_researcher/tests/test_host_executor.py
```

The worker asks `apt-get indextargets` for the downloaded binary `Packages` indexes,
requires each target to be authenticated (`Trusted: yes`) and verifies that the target
files exist below the APT lists directory. It validates each local `InRelease`/`Release`
Date and honors `Valid-Until` when present. For repositories that omit `Valid-Until`,
Linktelligence applies a stricter 30-day maximum age by default (configurable with
`apt_list_max_age_seconds`); this is stricter than APT's default `Acquire::Max-ValidTime=0`.
The only age exception is an active official base archive with the host's codename
and no `Valid-Until`. It must have a matching fresh security archive with a trusted
binary Packages index. Expired metadata, stale updates and stale third-party repositories
still block the transaction.
It deliberately does not use individual Package/Translation/icon file mtimes as a freshness
signal, because unchanged indexes can remain untouched after a successful `apt-get update`.
A job expires after one hour; local command timeout is capped at 900 seconds. It also holds
shared POSIX read locks on the DPKG frontend, DPKG database and APT lists lock files while it
checks state and runs the simulation. A concurrent package-manager operation therefore
causes the job to block instead of racing the simulation. It runs `dpkg --audit`
read-only, rejects held or Essential packages anywhere in the proposed transaction,
limits a job to 20 requested packages and 100 transaction entries, and sends the
normalized transaction to the API.

## Tests

Run the GNN tests from their package directory so the existing `server` imports resolve:

       cd gnn_prototype
       python -m pytest -q tests
       cd ..

The collector's legacy checks are executable test scripts (they call `sys.exit`), so run them directly rather than through pytest:

       python lan_collector/test_collector.py
       python lan_collector/test_http_fingerprint.py

Run the CVE and platform pytest suites from the repository root:

       python -m pytest -q cve_researcher/tests linktelligence_platform/tests

These are unit and mock-based checks. Real Docker builds, Nmap/Nuclei scans, host-agent operation and LAN routing still require a controlled integration test in a staging environment.

## Current limitations / next hardening stage

- SQLite/WAL is suitable for a single-node prototype and low-volume deployment. Move to PostgreSQL before multi-worker/multi-node production, and add migrations instead of ad-hoc schema creation.
- External CVE correlation is currently based on Nuclei template IDs and CVE identifiers; Nmap service/version/CPE inventory is retained in the raw scan report but is not yet a full CPE-to-NVD vulnerability matcher.
- The collector's collapsed-core graph is inferred when LLDP/FDB relations are unavailable; graph lines may be hypotheses rather than verified links.
- The agent does not yet have a per-host client certificate, enrollment lifecycle, signed reports, retry queue, or policy-driven schedules. The shared agent API key should be treated as a first deployment stage only.
- Scan endpoints are synchronous. For enterprise scale, move scans to a job queue, persist job states, enforce per-tenant concurrency, and publish updates to the UI.
- Add role-based access control, TLS termination, reverse-proxy authentication, audit logs, retention/backup controls and alert delivery before Internet-facing deployment.
- GNN security class is trained on two topology-rule categories only; it is not an all-purpose CVE or cybersecurity risk classifier. Keep GNN, rule diagnostics, network scan findings and package findings separated in reports.