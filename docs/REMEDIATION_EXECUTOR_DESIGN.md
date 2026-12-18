# Remediation Executor — design proposal

**Status:** Phases 1–3 implemented; Phase 4 execution lifecycle and opt-in worker implemented on `feature/remediation-execution-jobs`, not yet validated on a disposable host  
**Branch:** `feature/remediation-execution-jobs`  
**Scope:** controlled Debian 10–13 and Ubuntu 22.04/24.04 amd64/arm64 APT upgrades proposed by the existing Remediation Planner

> Package execution is disabled by default. Plan creation or reading never invokes APT,
> DPKG, a shell, or a host-side command. Real package changes require a separate execution
> job authorization, the server-side `REMEDIATION_APT_INSTALL_ENABLED=true` flag, the
> local root-owned `allow_package_installation=true` flag, and the execution-only worker.

## 1. Current boundary

The platform currently has a useful separation:

- the Grype Host Agent scans a host filesystem and submits package findings plus bounded
  APT package metadata;
- the API verifies Debian package identity, architecture and installed-version equality,
  then compares an APT candidate with Grype fixed-version evidence;
- the Remediation Planner persists advisory plans with
  `requires_approval=true`, `execution_enabled=false` and per-item
  `execution_supported=false`.

The current `host-agent` Compose profile is a scanner. Its host-root mount is read-only.
The FastAPI process is also a containerized control plane. Neither is an appropriate place
to add privileged package installation.

**Design decision:** the future Executor is a separate, native host-side service (for
example, a systemd-managed worker) installed on each explicitly enrolled Linux host. It
polls the control plane over outbound HTTPS. The API never receives a general-purpose
remote-shell capability and never executes APT itself.

## 2. Security invariants

These invariants are release blockers, not optional hardening tasks.

1. **Plan creation is never execution.** A scan, finding update, plan creation, plan read,
   or dashboard refresh cannot start a simulation or install.
2. **Fail closed.** Only a package item whose operation is `apt_package_upgrade`, whose
   remediation status is `fix_available`, and whose APT identity is verified can enter
   the simulation candidate set. `unknown`, `unfixed`, `vendor_fix_pending`,
   unverified identity, unsupported OS, and mixed-status package groups are not executable.
3. **Exact versions only.** The server derives package names and exact candidate versions
   from the immutable plan. The client cannot submit arbitrary commands, shell fragments,
   package globs, repository URLs, apt options, environment variables, or filesystem paths.
4. **No shell.** Process execution uses a fixed executable and an argument array
   (`subprocess.run([...], shell=False)`). No `bash -c`, `sh -c`, `eval`, or string
   concatenation into a command line.
5. **No removals, new package installs, or downgrades in v1.** APT simulation must not
   contain removals, fresh package installs, or downgrades. The selected targets are
   already-installed packages. Dependency upgrades are shown as part of the transaction
   and bound to the approval; they are not silently hidden.
6. **No force flags.** Never use `--allow-unauthenticated`, `--allow-downgrades`,
   `--allow-remove-essential`, `--allow-change-held-packages`, `--force-yes`,
   `--fix-broken`, `dist-upgrade`, `full-upgrade`, `autoremove`, or `purge`.
   Held packages are not overridden.
7. **Approval is bound to the exact simulation.** Any change to target identity, package
   state, target versions, APT metadata, dependency transaction, or policy version
   invalidates the approval and requires a new simulation and approval.
8. **Per-host isolation.** An executor credential is unique to one enrolled host. It is
   not the admin API key, the scanner key, or a shared agent key.
9. **Auditable and idempotent.** Every transition has an actor, timestamp, request/job ID,
   policy version and result. A job ID can be applied at most once; uncertain outcomes
   are reconciled, never blindly retried.
10. **No automatic reboot or service restart.** Package maintainer scripts may restart
    services; the UI must warn about this. The Executor itself never reboots the host or
    restarts services in v1.
11. **No automatic rollback promise.** Debian package downgrades are not a general,
    reliable rollback strategy. A host backup or snapshot is an operator responsibility.

Approving an APT transaction is also approval to run the selected packages' maintainer
scripts with root privileges. This must be explicit in the approval screen.

## 3. Components and trust boundaries

### Control plane (existing API + future job API)

Responsibilities:

- create and persist immutable remediation plan snapshots;
- request simulations and validate returned simulation evidence;
- display the full package transaction and warnings;
- collect an approval tied to one simulation digest;
- queue a single-use execution job;
- expose job state and append-only audit events.

The API process has no host package-manager privileges and does not mount the host root
read-write.

### Host Executor (new native service)

Responsibilities:

- enroll as one host identity and authenticate with a unique device credential;
- poll for jobs over outbound HTTPS; no inbound listener is required;
- confirm its machine identity matches the asset bound to the job;
- independently re-check OS, architecture, installed versions, APT candidates and policy;
- run the fixed APT simulation;
- return normalized transaction evidence;
- after the separate execution-job authorization is claimed, re-simulate and execute only
  the exact approved transaction;
- verify installed versions and DPKG health, then report a signed/ authenticated result.

The Executor should run on the host OS, not inside the current read-only scanner container.
The first supported targets are Debian 10–13 and Ubuntu 22.04/24.04 on amd64 and arm64. Other architectures and
distributions must be explicit test targets before enablement.

### Authentication

- Admin operations use an authenticated human principal. A shared `CVE_ADMIN_API_KEY`
  alone identifies a service credential, not an individual approver; it is insufficient
  for a meaningful human approval audit trail.
- Each Executor is enrolled separately and has a host-scoped credential (prefer mTLS
  client certificates with rotation/revocation; a unique per-host token is an interim
  prototype option).
- The job is bound to `asset_key`, machine-id/enrollment identity, OS ID/release and
  architecture. IP address or hostname alone is not an execution identity.
- A worker may claim only jobs for its own enrolled host.

## 4. End-to-end workflow

### A. Plan

The Planner continues to create an advisory, immutable snapshot. It remains non-executable.
A plan digest is computed from canonical JSON, including the asset identity, selected
finding keys, package names, installed versions, Grype fixed-version evidence, APT
candidate versions and planner/policy version.

A later agent report does not silently rewrite an existing plan. It makes the plan stale
for execution if the relevant evidence changes.

### B. Simulation request

An administrator explicitly requests a simulation for one plan. The API creates a
simulation job; it does not run a command locally.

The Host Executor checks all of the following before invoking APT:

- its enrolled machine identity equals the plan's asset identity;
- the host is the supported OS/release/architecture;
- each selected item is still `apt_package_upgrade` / `fix_available`;
- APT identity is still verified, and installed package versions still exactly match
  the plan;
- the exact requested target version is still available from configured repositories;
- package lists and plan evidence are within a configured freshness window;
- no other Linktelligence package operation is active;
- no incompatible APT/DPKG operation is holding the package manager.

No implicit `apt-get update` is run. A stale package index means the simulation is blocked
and the operator must refresh package metadata through the normal maintenance process,
then create a fresh plan/simulation.

### C. APT simulation

For each already-installed target, the worker constructs an argument vector from the
validated plan, conceptually:

```text
/usr/bin/apt-get -s --only-upgrade --no-remove --no-install-recommends \
  install libavcodec61=7:7.1.6-0+deb13u1
```

The actual invocation must be a list of arguments with `shell=False`; the example is not
a shell command to paste into a terminal.

- `-s` / `--simulate` performs no package changes.
- `--only-upgrade` prevents installing packages that are not already installed.
- `--no-remove` makes APT abort if the proposed transaction would remove packages.
- `--no-install-recommends` avoids expanding the transaction with Recommends.

The worker fixes `LC_ALL=C`, bounds output size and runtime, and parses the documented
simulation operation records (`Inst`, `Remv`, `Conf`). Unknown or malformed operation
records fail closed. It records all proposed upgrades, including dependency upgrades,
so the administrator sees the complete transaction rather than only the original CVE
targets.

APT simulation disables package-manager locking. It is therefore an observation, not a
reservation: a different package operation may change host state after simulation. The
Executor must re-check state and re-run simulation immediately before applying an approved
job. If the canonical transaction digest differs from the approved digest, the old
approval is invalidated and a new review is required. The real APT invocation must acquire
APT/DPKG locks normally; lock contention is a blocked/retryable state, never a reason to
delete lock files or bypass locking.

A simulation is blocked when it proposes removals, fresh installs, downgrades, an
unavailable exact target, a held target, unauthenticated packages, or any result the
strict parser cannot classify. Dependency upgrades are included in the approved digest.
Any essential-package change should require a separate, explicitly enabled policy; the
initial MVP should block it.

### D. Human review and approval

The approval view must show, at minimum:

- target host identity, OS, release and architecture;
- requested packages with installed and exact target versions;
- all dependency upgrades proposed by APT;
- any held/essential package warnings;
- simulation time, APT metadata freshness and transaction digest;
- possible service restarts and whether a reboot may be required;
- a clear statement that package maintainer scripts run as root.

Approval binds to:
`plan_digest`, `simulation_digest`, `asset_identity`, exact transaction,
`policy_version` and an expiry time. Suggested initial expiry: 15 minutes. An expired,
changed or superseded simulation cannot be approved or executed.

For the first private-lab MVP, one authenticated administrator may approve. Before
multi-user/production use, add per-user principals and preferably a second-person
approval policy for high-impact hosts. Do not represent a shared API key as an
individual approver.

### E. Execution

Only a job with a valid approval may be claimed by the matching Executor. Immediately
before applying:

1. re-check machine identity, package state, APT candidate versions and metadata;
2. run the simulation again;
3. compare the complete normalized transaction digest with the approved digest;
4. abort and require re-approval on any difference;
5. run only the same fixed executable and exact target versions, with the fixed
   allowlisted arguments and APT's normal locks;
6. never execute an arbitrary command supplied by the API.

Do not forcibly kill APT/DPKG during a package transaction just because an HTTP request or
worker heartbeat timed out. A lost connection or worker crash during execution produces
an `interrupted_needs_reconciliation` state. The system first checks process/lock state,
DPKG audit state, installed versions and APT/DPKG logs; it must not automatically replay
the job.

### F. Post-execution verification

A job is `succeeded` only if all requested packages report the exact approved target
versions, the APT process exits successfully, and DPKG reports no incomplete/broken
package state. Otherwise the result is `failed` or
`interrupted_needs_reconciliation`; no automatic retry or rollback is performed.

Record the exit code, bounded stdout/stderr (with inline URL credentials redacted),
transaction digest, requested and observed package versions, DPKG audit result, timestamps,
and references to APT/DPKG logs. The native worker accepts only the explicitly supported
`apt-platform-v2` execution policy; unknown versions fail closed.

## 5. State model

Keep the existing remediation plan immutable. Execution lifecycle belongs in separate
records so a plan remains an accurate historical snapshot.

Suggested simulation states:

- `queued`
- `running`
- `passed`
- `blocked`
- `stale`
- `failed`
- `expired`

Suggested execution states:

- `awaiting_approval`
- `approved`
- `queued`
- `running`
- `succeeded`
- `failed`
- `blocked`
- `stale`
- `cancelled`
- `interrupted_needs_reconciliation`

Allowed high-level transitions:

```text
draft plan
  -> simulation queued -> simulation running
       -> blocked / stale / failed
       -> passed -> awaiting approval
                    -> approved -> queued -> running
                                      -> succeeded / failed /
                                         interrupted_needs_reconciliation
```

Cancellation is safe before a job starts. Once APT/DPKG is running, cancellation is only a
request to stop at a safe boundary; v1 should not send a hard kill into an active DPKG
transaction.

## 6. Persistence and audit model

Do not overload the current `remediation_plans` row with mutable execution state. Add
separate tables in a versioned migration:

- `remediation_simulations`: simulation ID, plan ID/digest, asset/enrollment identity,
  executor ID, policy version, status, APT metadata/state fingerprints, normalized
  transaction JSON/digest, bounded output, created/finished/expiry timestamps.
- `remediation_approvals`: approval ID, simulation ID/digest, decision, authenticated
  principal ID, timestamp, expiry and idempotency key.
- `remediation_executions`: execution ID, simulation/approval IDs, asset/enrollment
  identity, status, lease/heartbeat fields, start/finish times, exit code, observed
  package state and result digest.
- `remediation_audit_events`: append-only events for plan selection, simulation,
  blocking reason, approval/rejection, claim, execution start/finish, reconciliation,
  cancellation and credential revocation.

Use unique constraints/idempotency keys so duplicate POSTs or repeated job polling cannot
create duplicate package transactions. An authorization TTL expiring while a job is still
`claimed` or `preflight` safely expires it because no package transaction has started.
Once the job reaches `running`, the authorization TTL no longer interrupts APT; a worker
lease expiring in `running` or `verifying` moves the job to
`interrupted_needs_reconciliation` and must not make it automatically executable again.

SQLite is acceptable for the current single-node prototype, but migrations and atomic
state transitions are required before execution is enabled. PostgreSQL is a later
multi-worker/HA requirement, not a prerequisite for the first isolated lab prototype.

## 7. Implemented API surface

Admin/control plane:

- `POST /api/v1/platform/remediation/approvals/{approval_id}/execution-jobs` creates a
  separate immutable execution authorization and job from a current approved native
  simulation. This second administrator action is distinct from simulation approval.
- `GET /api/v1/platform/remediation/execution-jobs` lists jobs.
- `GET /api/v1/platform/remediation/execution-jobs/{execution_id}` reads a job.
- `POST /api/v1/platform/remediation/execution-jobs/{execution_id}/cancel` cancels
  queued jobs only.
- `POST /api/v1/platform/remediation/execution-jobs/{execution_id}/reconcile` records an
  administrator's succeeded/failed decision for an interrupted job.

Host Executor API (host-scoped Executor authentication):

- `POST /api/v1/executor/execution-jobs/claim`; executable claims must set
  `execution_requested=true` and pass the server install gate.
- `POST /api/v1/executor/execution-jobs/{execution_id}/heartbeat` renews the lease for
  claimed, preflight, running or verifying jobs.
- `POST /api/v1/executor/execution-jobs/{execution_id}/phase` enforces the ordered
  claimed → preflight → running → verifying sequence.
- `POST /api/v1/executor/execution-jobs/{execution_id}/result` accepts bounded result
  evidence. Success requires exact package-version verification and a clean DPKG audit.

Admin operations require the admin API key; Executor operations require the enrolled host
token. The credentials are not interchangeable. The result endpoint is idempotent for a
replayed identical terminal or interrupted result. A lost lease during execution never
requeues the job; administrators must reconcile it.

## 8. Implementation phases and release gates

### Phase 0 — design (this document)

No new execution endpoint, worker, APT command or production behavior.

### Phase 1 — job and audit model only

- add schema migration, immutable simulation/approval/execution records and append-only
  audit events;
- implement API state transitions with a fake executor;
- test auth separation, host binding, duplicate requests, stale plans, expired approvals,
  invalid transitions and fail-closed eligibility;
- no subprocess and no privileged host service.

### Phase 2 — simulation-only native Executor

- support Debian 10–13 and Ubuntu 22.04/24.04 on amd64 and arm64 with fixed APT/DPKG discovery and simulation using shell-free argument arrays;
- no code path for real installation exists in this release;
- test malformed APT output, removals, new packages, downgrades, held packages,
  unavailable versions, stale metadata and concurrent package-manager activity;
- run against disposable Debian and Ubuntu VMs, not the current working host.

### Phase 3 — simulation-bound decisions (implemented)

- native `apt_simulation` results can be approved or rejected only after revalidating the
  immutable plan, current findings, asset machine identity, APT metadata and active
  Executor enrollment;
- decisions are immutable, idempotent, audited and bound to the exact normalized
  transaction digest, plan digest and an expiry no later than the simulation;
- dashboard review shows requested and dependency upgrades, transaction digest and the
  warning that future package maintainer scripts would run as root;
- native decisions use `approval_scope=simulation_only` and never create executable jobs;
- `REMEDIATION_ADMIN_PRINCIPAL` labels the deployment's shared admin credential; it is
  not per-user authentication or RBAC;
- no installation command, execution endpoint or package-changing code path exists.

### Phase 4 — explicitly gated execution in a disposable lab

- Implements the standalone `AptInstaller` and the separate `ExecutionHostWorker`.
- Adds executor phase, heartbeat and result APIs plus administrator reconciliation.
- The worker re-simulates the originally selected packages, compares the full transaction
  digest, applies only exact approved upgrades, then verifies every package and DPKG state.
- Requires independent server and local opt-ins; both default to disabled.
- The existing simulation-only systemd unit is unchanged and is not suitable for install
  operations. The separate opt-in
  `linktelligence-remediation-install.timer` activates a one-shot installation service
  on a disposable VM. See [the setup and recovery procedure](../README_PLATFORM.md#scheduled-installation-on-a-disposable-vm).
- The integration tests use fakes and do not install packages. Validate only in a disposable
  VM of each target release before enabling either gate; test interrupted DPKG, reboots, lock contention,
  partial failures and administrator reconciliation.
- Do not enable on the main Linktelligence host until recovery procedures and a security
  review are complete.

### Phase 5 — production readiness

Require per-host certificate enrollment/revocation, per-user RBAC, backup/snapshot policy,
maintenance windows, service restart/reboot handling, metrics/alerts, audit retention,
recovery runbooks and a security review.

**Release gate:** phases 1–3 do not modify installed packages. Phase 4 contains an install
path, but it remains unreachable in normal deployments while either opt-in is false.
Integration tests must pass and disposable-host recovery procedures must be validated
before either gate is enabled.

## 9. References

- Debian Trixie `apt-get(8)`: simulation mode, `--only-upgrade`, `--no-remove`,
  package operation output and simulation locking caveat:
  https://manpages.debian.org/trixie/apt/apt-get.8.en.html
- Debian Trixie `apt(8)`: APT upgrade/install behavior:
  https://manpages.debian.org/trixie/apt/apt.8.en.html
- systemd `systemd.exec(5)`: filesystem and service sandboxing options:
  https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html

Systemd sandbox settings must be validated against package maintainer scripts. In
particular, `ProtectSystem=full/strict` makes OS paths read-only unless deliberately
exempted; blindly applying it to a package installer can break legitimate package writes.
