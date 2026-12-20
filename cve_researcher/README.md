# CVE Researcher

CVE Researcher adds two complementary vulnerability-assessment paths to Linktelligence:

1. **External/network scan:** Nmap inventories open TCP services and performs lightweight version detection. Nuclei runs the existing constrained HTTP(S) checks plus service-aware TCP/SSL checks. Each discovered endpoint is matched to a service profile and only the exact YAML templates allowlisted for that profile are run.
2. **Internal/host scan:** a small Python agent runs Grype on the local filesystem, normalizes package vulnerability matches and sends the report to the Linktelligence API.

The scanner and Host Agent are assessment/inventory components; they do not contain a standalone exploit engine, credential guessing, or remediation executor. Linktelligence also provides a separate draft-only Remediation Planner: it evaluates Grype findings against host OS/architecture metadata, curated vendor advisories, and read-only APT candidate information. Creating a plan does not execute package-manager commands or modify a host. Nuclei HTTP templates send HTTP requests, while TCP/SSL templates establish connections and may send protocol-specific payloads. A template can still cause application-side effects even when intrusive/DoS tags are excluded. Review and pin the template set, test it against staging first, and run production scans only in an approved maintenance window.

## Components and data flow

```text
Operator
  | POST /api/v1/cve/network-scan (admin X-API-Key)
  v
FastAPI -> target allowlist -> Nmap -> HTTP(S) endpoints + open TCP IP:PORT endpoints -> Nuclei HTTP + allowlisted TCP/SSL detection templates
  |                                                |
  +---------------------- SQLite <----------------+
                         ^
                         |
Host -> cve_researcher.agent -> Grype local filesystem scan
                         |
                         + POST /api/v1/cve/agent-reports (agent X-API-Key)
```

Reports are stored in SQLite. The existing GNN endpoint `POST /api/analyze` remains unchanged.

## 1. Install external scanner dependencies

Install Nmap and Nuclei on the Linktelligence server and ensure both executables are in `PATH`.

- Nmap: https://nmap.org/download.html
- Nuclei: https://github.com/projectdiscovery/nuclei/releases

Install/update Nuclei community templates as an administrator before enabling scans:

```bash
nuclei -update-templates
```

The scanner uses TCP connect scanning with lightweight service detection (`-sT -sV --version-light`), a bounded top-port list, and a moderate timing profile. HTTP(S) Nuclei checks retain the `cve,misconfig` tag filter and medium/high/critical severity. The TCP/SSL phase is service-aware: Nmap's service name/product and port are mapped to a profile such as `ssh`, `postgresql`, `redis`, `mysql`, `smb`, or `rdp`. Only exact `.yaml`/`.yml` files configured for that profile are executed; template directories are rejected. The default example enables only `ssh` with `network/detection/openssh-detect.yaml`. Other profiles remain unscanned until their reviewed template files are explicitly added to `CVE_NUCLEI_SERVICE_TEMPLATES_JSON`. The value is a JSON object whose keys are profile names and whose values are template paths relative to `CVE_NUCLEI_TEMPLATES_DIR`, for example `{"ssh":["network/detection/openssh-detect.yaml"]}`. Set it to `{}` to disable service-aware TCP/SSL checks. The legacy `CVE_NUCLEI_NETWORK_TAGS` and `CVE_NUCLEI_NETWORK_TEMPLATES` selectors remain available only when the service-profile variable is unset; broad `detect,discovery` tags should not be used because they load unrelated protocol probes. The phase uses INFO and higher severities and is bounded by `CVE_NUCLEI_NETWORK_MAX_TARGETS` (default 2048). Both phases also exclude templates tagged `dos,intrusive,bruteforce,fuzz,headless`; that exclusion is defense in depth, not the primary scope control. Templates can still send protocol-specific probes, so review the selected files and test them against staging before production use. Raw request/response bodies are not stored. Template updates are deliberately not performed inside an API request.

Nuclei community templates change over time. Review and pin/update the template set according to your change-control process. A template-based match is an indication requiring validation, not proof that the vulnerable condition is exploitable.

Each parsed Nuclei match receives a `finding_type`: `vulnerability` (an explicit CVE in the template ID or structured `classification.cve-id` metadata), `misconfiguration`, `exposure`, `service_detection`, `threat_detection`, `informational`, or `unclassified`. References are retained as supporting links but are **never** parsed as CVE evidence: detection templates may cite historical CVEs without claiming that the target is affected. Grype package matches are classified as `vulnerability`. These categories describe the observation and do not assert exploitability. The platform API persists and filters by `finding_type`; existing SQLite databases are migrated in place, including correction of legacy Nuclei CVE IDs that came only from references.


## Finding lifecycle

The platform distinguishes **open** from **not observed**. A finding becomes `not_observed` only when a later successful scan explicitly covered the same asset IP/port and the same Nuclei template-selection profile, but did not return that finding. Failed/skipped phases, endpoints that were not scanned, legacy observations without a stored scope, and scans using a changed template profile do not change its status. This state is not a remediation claim: it means only that the finding did not recur in the matching completed scan.

Each row tracks `first_seen`, `last_seen`, `seen_count`, `reopen_count`, `last_checked_at`, `last_checked_report_id`, and `not_observed_at`. A later match returns the row to `open`, increments its observation and reopen counters, and clears `not_observed_at`. External scan reports store the exact HTTP and TCP/SSL targets and selector settings used. For service-aware scans, each TCP endpoint also stores its own profile/template fingerprint, so scanning SSH cannot change the lifecycle state of findings on an unscanned PostgreSQL or Redis endpoint.

Grype findings are marked `not_observed` only after the agent explicitly declares `scan_is_full_host: true`. The agent sets this when the scan root is the entire host root, including the Docker bind-mount arrangement where both `scan_root` and `host_root` resolve to `/host`. Older agents and scoped directory scans default to incomplete coverage and never close findings outside their declared scope. Existing databases receive additive SQLite migrations; no finding history is deleted.

## 2. Configure server

Example (Linux shell):

```bash
export CVE_ADMIN_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export CVE_AGENT_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"

# Only networks you own or are explicitly authorized to assess:
export CVE_ALLOWED_CIDRS="10.20.0.0/24,10.30.5.10/32"
export CVE_MAX_TARGETS=256
export CVE_DB_PATH="/var/lib/linktelligence/cve.sqlite3"

cd gnn_prototype
python server.py
```

The default target allowlist is empty. External scans fail closed until `CVE_ALLOWED_CIDRS` is configured. Targets must be IP addresses or CIDRs; DNS names are intentionally rejected. Every address in the submitted range must be covered by the allowlist. Do not expose the API directly to the Internet; put it behind TLS and restrict network access.

For a service deployment, provide the same environment variables through the service manager/secret store rather than putting secrets in source control or command history. Use separate admin and agent keys. Rotate keys periodically.

## 3. External scan API

Check tool availability:

```bash
curl http://127.0.0.1:8000/api/v1/cve/health
```

Start an authorized scan:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/cve/network-scan \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $CVE_ADMIN_API_KEY" \
  -d '{"target":"10.20.0.15"}'
```

A small authorized subnet can be scanned the same way, for example `10.20.0.0/24`. The current default cap is 256 addresses per request. The response includes discovered hosts, open services, template findings, warnings and a persisted `report_id`.

Retrieve reports:

```bash
curl -H "X-API-Key: $CVE_ADMIN_API_KEY" \
  "http://127.0.0.1:8000/api/v1/cve/reports?limit=50"

curl -H "X-API-Key: $CVE_ADMIN_API_KEY" \
  "http://127.0.0.1:8000/api/v1/cve/reports/REPORT_UUID"
```

## 4. Install and run the internal host agent

Install Grype on each Linux endpoint. Grype scans directory/filesystem targets and matches discovered packages against its vulnerability database. The agent uses Grype's JSON output and sends normalized package/CVE metadata plus OS identity, architecture and listening TCP port numbers. For Debian/Ubuntu hosts it also runs read-only `apt-cache policy` against the mounted host's dpkg status and cached APT lists for up to 128 distinct Grype artifacts identified as Debian packages. Selection prioritizes the highest-severity findings rather than alphabetical package names. The report records requested/checked package counts and whether the sample was truncated. The default host scan excludes common Docker, containerd and Podman image-storage directories and the APT package archive cache (`/var/cache/apt/archives`) so container-layer packages and cached, not-installed `.deb` archives are not treated as host OS packages; scan exclusions are recorded in the report. It does not run `apt-get update`, `apt-get install` or any package-changing command. APT candidates reflect the host's local cache and do not prove that the package indexes are fresh.

- Grype installation: https://github.com/anchore/grype
- Scan target documentation: https://oss.anchore.com/docs/guides/vulnerability/scan-targets/

On the host:

```bash
python3 -m venv .venv
. .venv/bin/activate
# Copy/clone the cve_researcher package or install the Linktelligence agent package.
export LINKTELLIGENCE_SERVER_URL="https://linktelligence.example"
export LINKTELLIGENCE_CVE_API_KEY="the-agent-key"
python -m cve_researcher.agent --root /
```

Use a dedicated service account with the minimum filesystem access required by your policy. Scanning the full `/` filesystem gives broader package visibility; non-root execution may produce incomplete results. The agent uses the host operating system's CA trust store for HTTPS and does not provide an insecure TLS bypass.

Local dry run without uploading:

```bash
python -m cve_researcher.agent --root / --no-upload
```

The agent's default scan timeout is 30 minutes. Grype may need Internet access to update its vulnerability database; for isolated hosts, pre-populate/manage the Grype DB using your organization's approved offline process.

## 5. Draft-only Remediation Planner

The Platform API exposes administrator-authenticated endpoints for creating, listing and retrieving saved remediation plans:

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/v1/platform/remediation/plans` | Create a draft from selected open Grype findings belonging to one asset |
| GET | `/api/v1/platform/remediation/plans` | List saved plans |
| GET | `/api/v1/platform/remediation/plans/{plan_id}` | Retrieve one plan |

The Planner groups findings by package/version while retaining a separate assessment for every CVE. It distinguishes:

- `fix_available`: the host APT candidate satisfies a Grype-reported fixed-version threshold using Debian version comparison;
- `vendor_fix_pending`: a reviewed vendor/distribution advisory explicitly reports the package as vulnerable while the fix is not yet available for that release;
- `not_applicable`: a source-backed applicability rule excludes the asset's architecture/platform, or Grype explicitly reports a not-affected state;
- `unfixed`: Grype explicitly reports a `wont-fix` state;
- `unknown`: evidence is insufficient, the APT candidate is unavailable, the candidate is older than a reported fix, or Grype data conflicts with the installed version.

A package upgrade is only proposed when the Grype artifact is identified as a Debian package, the APT architecture matches the asset architecture, and the host dpkg installed version exactly matches the Grype installed version; only then can the APT candidate be compared with fixed-version evidence for every selected, applicable CVE in that package. Missing APT samples, non-dpkg artifacts, architecture mismatches and installed-version mismatches require manual review. Mixed or incomplete evidence never produces an APT upgrade proposal. Curated advisory snapshots are stored in `linktelligence_platform/advisories.py`, include source URLs and a review date, and are ignored after 90 days until reviewed again. These entries are not a live vendor-advisory feed.

Plans are persistent snapshots: a new Host Agent report updates asset metadata, but it does not rewrite existing plans. Create a new plan after the agent has sent fresh OS, architecture and APT metadata to refresh the assessment. Every plan remains `execution_enabled: false`; there is no package remediation executor in this version.

## 6. API routes

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/api/v1/cve/health` | none | Component and executable status |
| POST | `/api/v1/cve/network-scan` | admin key | External scan of an allowlisted IP/CIDR |
| POST | `/api/v1/cve/agent-reports` | agent key | Receive local Grype report |
| GET | `/api/v1/cve/reports` | admin key | List reports |
| GET | `/api/v1/cve/reports/{report_id}` | admin key | Retrieve a full report |

Auth header: `X-API-Key`. Set `CVE_ADMIN_API_KEY` and `CVE_AGENT_API_KEY` to different high-entropy values.

## Limitations and production hardening

- Nmap service banners can be incomplete or misleading; Nuclei findings and version observations should be verified before remediation.
- Nuclei checks discovered HTTP(S) services and only those TCP services with an explicitly configured service profile. Profiles without reviewed template files are reported as skipped. UDP discovery, file/code scans, and authenticated service audits are not included. It is not a replacement for a full authenticated network vulnerability-management platform.
- Grype coverage depends on package metadata and its current vulnerability database. It does not establish whether a runtime process is reachable or exploitable.
- The API currently executes one external scan synchronously in a FastAPI worker. For larger environments, move scans to a background job queue and isolate scanner workers.
- Before multi-tenant production use, add per-agent credentials/identity binding, report retention controls, database backups, audit logging, TLS termination, and rate limiting at the reverse proxy.
- Never scan third-party systems without explicit authorization.


## Run the unit tests

From the repository root, with the project's test dependencies installed:

```bash
python -m pytest -q cve_researcher/tests
```

These tests cover allowlist enforcement, scan-output parsing, Grype report normalization, and SQLite persistence. External Nmap/Nuclei/Grype scans are not executed by the unit tests.

### Скорости и трафик интерфейсов Linux

Host Agent при подготовке отчёта для корня хоста добавляет необязательный
`network_sample`. Сначала обновите API, затем агент. В сборке Docker
используется сеть хоста, в том числе для чтения счётчиков из sysfs.
При установке из sparse checkout включите каталог `lan_collector` для
доступа к общему модулю `interface_capacity.py`. Для максимума адаптера
нужен ethtool. Для проверки только локальной телеметрии из корня проекта
выполните `python3 -m cve_researcher.interface_traffic`. Эта команда не
отправляет данные и не создаёт трафик.

В WebUI откройте «Интерфейсы и трафик» в строке актива. API возвращает
последний замер в `metadata.network_sample`. Время `observed_at` относится
к концу выборки. Обновление происходит при следующем отчёте Host Agent.
Обновление данных APT и опрос исполнителя этот отчёт не создают.

Для приёма и передачи отдельно вычисляется разность счётчиков байтов,
умноженная на 8 и делённая на фактическое время в секундах и 1 000 000.
Окно около секунды общее для всех активных интерфейсов. Это краткая
выборка, скачки трафика между отчётами могут в неё не попасть.
Загрузка направления равна отношению скорости потока к текущей скорости
соединения. Если скорость неизвестна, показывается только поток в Мбит/с.
У виртуальных устройств скорость может отличаться от физического порта.
Не суммируйте трафик мостов и их портов. Сброс счётчика, смена ifindex
или недоступные счётчики дают пропуски. Метрики не подменяют данные рёбер GNN.
