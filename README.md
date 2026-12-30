# Husker Fleet

Husker Fleet schedules disposable virtual machines across a pool of workers. Use it to run a command in a fresh Linux guest, lease a sandbox over HTTP, or give a CI job a single-use runner. All three workloads share the same host limits for slots, CPUs, memory and optional disk reservations. [Husker](https://github.com/rvben/husker) provides the Linux and macOS VM runtime.

A controller on Linux or macOS keeps the queue in SQLite. An inventory describes what each host can run and which images each workload can use. The controller places queued work when capacity becomes available, records the outcome and cleans up the guest. Husker enforces a hard expiry on each guest. The Hyper-V companion uses an independent scheduled expiry task.

## Run your first job

From a source checkout, install the CLI with Rust and Cargo. The repository pins its toolchain for rustup.

```sh
cargo install --locked --path .
cp examples/direct.toml fleet.toml
husker-fleet --config fleet.toml check
```

The example describes one x64 Linux worker and a profile named `first-job`. You can explore the queue without a worker or credentials. To run the job on a real worker, first adjust the image paths and worker endpoint in `fleet.toml` as described below. Each submission saves its profile in the ledger.

Initialize a new ledger in a private directory. The state path must be absolute. Keep this terminal open for reading the result.

```sh
state=$(mktemp -d)
husker-fleet --state "$state" init
husker-fleet --state "$state" status
husker-fleet --state "$state" --config fleet.toml submit first-job --key hello -- /bin/uname -s
husker-fleet --state "$state" status
```

The first status prints `[]`. Submission prints a JSON lease containing its `id`. The next status shows the queued job. Repeating the same submission with the same key returns the same lease. Commands and arguments are stored in the ledger, so keep secrets out of them.

### Execute on a Linux worker

Use a Husker daemon with Firecracker, KVM, a bootable x64 Linux root filesystem and a matching kernel. The daemon must support hard expiry, readiness and guest session submissions. Point the example's `url` at its authenticated loopback listener or a local SSH tunnel. Supply its bearer token through `HUSKER_FLEET_WORKER_TOKEN` in the controller environment.

Prepare a trusted, unmounted ext4 root filesystem on the Linux worker. It needs a working init system, a compatible Husker guest agent, util-linux and the executable you intend to run. The helper creates the job account and writes the image marker to a new copy. Supply the trusted source image's expected SHA-256 digest and an output path whose parent directory already exists.

```sh
sudo deploy/prepare-sandbox-image.sh "$SOURCE_EXT4" "$SOURCE_SHA256" \
  /var/lib/husker/images/husker-fleet-direct.ext4 husker-fleet-direct-v1 job
```

Set `rootfs`, `kernel` and, if needed, `initrd` to the absolute paths visible to the daemon. If you changed the profile after queuing the example, cancel the queued lease with `husker-fleet --state "$state" cancel LEASE_ID` and submit again with a fresh request key.

From the terminal holding the state variable, check the worker and start the controller. Set `WORKER_TOKEN_FILE` to your protected local copy of the daemon token. The probe reads the worker's capabilities. The live controller boots the guest and executes the queued command.

```sh
export HUSKER_FLEET_WORKER_TOKEN="$(cat "$WORKER_TOKEN_FILE")"
husker-fleet --config fleet.toml probe
husker-fleet --config fleet.toml --state "$state" run --live &
controller_pid=$!
```

Read `status` until the lease reaches `finished`. Replace `LEASE_ID` with the submission's `id`.

```sh
husker-fleet --state "$state" status
husker-fleet --state "$state" job-result LEASE_ID
kill "$controller_pid"
```

A successful run reports `exit_code: 0`. The output events carry base64-encoded bytes. For `/bin/uname -s`, the guest writes `Linux` followed by a newline. A job that expired before the worker returned a result can have only a lease outcome in `status`.

## Discover local capacity and explain placement

Operators can inspect the inventory and the ledger without worker credentials.
These commands use the same state directory as the controller.

```sh
husker-fleet --config fleet.toml --state "$state" capacity --json
husker-fleet --state "$state" explain LEASE_ID
```

`capacity` reports worker budgets, usage and the estimated placement of each
configured profile if considered on its own. It does not probe workers, account
for other queued requests or reserve a slot. The controller checks worker
inventory before admission. `explain` and the Mission Control lease drawer show
the latest placement and up to 32 changes in scheduling decisions. Repeated
identical checks share one entry. `decisions_truncated` flags older omissions.
An empty history means Fleet has no recorded attempts for this request.
The history shows worker exclusions, budget limits, fallback profiles and
queue precedence when another reservation takes a slot. Image verification
happens during guest preflight. Older leases may lack that observation.

### Disk placement

Declare `disk_mib` on a worker for the space available to Fleet guests and
on a Linux or macOS profile for the writable space each copy needs. Leave
room for the OS, image copies and workloads outside this budget. A profile
without a disk declaration reserves no disk and cannot match a disk request.
A declared profile requires at least one host with sufficient disk, CPU and
memory together. The scheduler accounts for the full selected profile until
cleanup finishes. Guest preflight checks available space on `/`. The budget
does not resize an image or impose a filesystem quota.

For a shared worker also set `disk_report = "/run/fleet/worker.json"` on
the host. Supply an atomically replaced, controller-local file containing
`{"captured_at": 1767225600, "available_mib": 8192}` from a trusted collector.
Use the actual capture time in Unix seconds and usable space after subtracting
the worker's safety margin. Missing, invalid, future or older-than-120-second
observations block disk requests with `disk_unknown`. The smaller of the
observation and static budget applies, with all active reservations charged
conservatively. `capacity --json` exposes the configured limit, effective
`disk_budget_mib` and reserved amount. See [sandbox matching](docs/sandbox-api.md)
for CLI and API examples.

Workers can carry `labels` and hard `taints`; profiles choose workers with
`host_selector` and `tolerations`. A profile with `spread = true` prefers a
worker without another active lease of the same owner when one is available.
Profiles may name a `priority_class` from `[priority_classes]` instead of a
numeric `priority`. Placement prefers an eligible worker whose latest image
observation reports the profile digest `present` (`selection: "image_cached"`)
before comparing projected load. `[owner_limits."OWNER"]` with `max_active = N` caps active
leases per scheduler owner (API client ID, repository `owner/repo`, or profile
ID for anonymous/direct work); queued requests wait with placement reason
`owner_limit` until an active lease finishes, and never preempt warm standbys
to exceed the cap.

Real requests precede standby work. Fleet ranks requests by priority, then
by the owner's active reservations, then arrival order. When several workers
fit, Fleet tries to preserve capacity for queued requests pinned to one worker.
It then minimizes the largest projected fraction of slots, CPUs or memory in
use. Each `projected_load` pair gives that fraction's numerator and denominator.
When a queued request still cannot fit, Fleet preempts idle standby VMs and
then cancels claimed running sandboxes of strictly lower priority on a fitting
healthy worker; their outcome is `preempted`. Host-attributable provisioning
failures trip the temporary circuit breaker and five consecutive failures
quarantine the worker until `resume`. Set `auto_resume_quarantined_secs = N` to
probe a quarantined worker after that cooldown and clear quarantine/circuit
state when its inventory answers (drains remain in place). `drain HOST --deadline-secs N` also ends
remaining leases on that worker once the deadline passes (outcome `drained`);
`drain HOST --wait [--wait-timeout-secs N]` blocks until the live controller
has cleaned up every lease assigned to that host, for rolling maintenance
(default timeout 300 seconds). A plain `drain` clears any deadline. `resume`
clears drain, circuit and quarantine state.

Use `drain HOST --owner build-ops --reason "replace worker image"` to record
who will return the worker and why it is unavailable. Use a team or task
identifier and a short explanation without secrets. Both are self-reported.
`describe HOST --host` shows the active `drain_context`. The `audit` entry
survives resume. The drain, its deadline and the CLI audit entry commit together.

To require both fields for selected workers, put
`require_context = ["worker-a", "worker-b"]` in `drain-policy.toml` in the
private state directory. Manage this file alongside the inventory and restore
it separately from a ledger backup. These workers must be drained from the CLI.
Unattributed requests from the web and terminal dashboards are rejected.
Resume remains available from all three interfaces.

Linux profiles can replace `rootfs`/`kernel`/`initrd` with a digest-pinned
`image = "oci://registry/repo@sha256:..."` boot bundle (or an unsigned
`https://origin/path@sha256:...` archive, which cannot use `image_trust`),
optional `image_trust = "production"` worker policy and
`image_pull_timeout_secs` (30..=3600, default 300). The controller calls `POST /v1/images/ensure`
before creating a VM, polls `GET /v1/images/{digest}` at most once per
second, retries retryable worker failures with backoff, fails with bounded
`image_*` codes on terminal/policy/timeout errors, and passes
`image_digest`/`trust_policy` on VM creation. Warm leases wait the same way
without holding boot timeouts. Probe checks `capabilities.images == 1`, the
image routes in OpenAPI, `CreateVmRequest.image_digest`/`trust_policy`, and
`GET /v1/image-policies` for required profile policies. Build a deterministic
boot bundle tar and OCI manifest with `husker-fleet image bundle --rootfs ...
--kernel ... [--initrd ...] --marker ... --output bundle.tar --oci-manifest
bundle.oci.json --reference registry/repo`; it prints the pinned profile
`image` field and manifest digest. Operators can inspect caches with
`image status` (GET-only, paginated with a 10,000-entry safety cap), pre-pull
or recover failed state with `image ensure --profile P [--host H] [--retry]
--live`, and plan or delete unused images with `image prune --host H [--live]`
(the keep set includes configured profile digests and live leases on that
host; default is dry-run). Image health appears as `runner_fleet_image_present`
gauges and `image_missing`/`image_pull_stuck` alerts.

`describe LEASE_ID` and `describe HOST --host` report conditions
(`Scheduled`/`Ready` on leases, `Ready`/`Schedulable` on hosts), and the same
conditions appear in `status --json`, `explain`, `health` and the Sandbox API.
`enqueue` and `submit` accept `--dry-run` to validate a request without
writing the ledger. `restore BACKUP_DIR` initializes a new private state
directory from a verified `backup` snapshot, refusing existing destinations,
symlinks, corrupt files and unknown schema versions. `audit` prints the
bounded ledger audit log of API and operator mutations.

For equal scores, Fleet compares median time from running through cleanup
when each tied worker has at least three comparable completed direct jobs or
clean CI runner exits. It looks at the newest 256 ledger entries and excludes
runs older than 30 days. A clean runner exit says nothing about workflow
success. Host ID breaks any remaining tie. Standby and the isolated
`capacity` estimate use projected load and host ID alone.

Sandbox clients can discover their approved profiles and request an offline
Linux guest by requirements. For this example, enable the sample sandbox and
API client in `fleet.example.toml`, leave `egress_https` commented out and set
the API credentials. With the API and controller running, use

```sh
husker-fleet sandbox capacity
husker-fleet sandbox create --os linux --arch x64 --cpus 1 --memory 1G --wait
```

Use `--capability NAME` for tools declared by the image operator. The
[matching rules](docs/sandbox-api.md#match-a-sandbox) also apply to the MCP
tools `sandbox_capacity` and `sandbox_create`.

Use `husker-fleet sandbox explain ID` to see the enforcement mechanism and
filtered packet drops since readiness. The `https` profile label means
TCP port 443 on pinned IPv4 addresses. For offline dependency downloads,
operators can [grant individual packages](docs/sandbox-api.md#approved-packages)
that clients copy with `husker-fleet sandbox fetch ID NAME /tmp/archive`.
To [clone an approved Git bundle](docs/sandbox-api.md#offline-git-checkouts),
use `husker-fleet sandbox clone ID NAME /tmp/project`. Fleet keeps mirror
credentials outside the guest.

## Migrate a Linux profile to a boot bundle

Workers running Husker with the image-store contract (`capabilities.images == 1`)
can pull and verify a digest-pinned boot bundle instead of reading host paths.
Prepare the bootable root filesystem as before, then package the rootfs, kernel
and optional initrd into a deterministic tar and OCI manifest:

```sh
husker-fleet image bundle --rootfs /var/lib/husker/fleet-linux-v3/rootfs.ext4 \
  --kernel /var/lib/husker/kernels/vmlinux \
  --initrd /var/lib/husker/kernels/initramfs-x86_64-virt.gz \
  --marker fleet-linux-v3 --arch x64 --output fleet-linux-v3.tar \
  --oci-manifest fleet-linux-v3.oci.json \
  --reference registry.example/fleet/fleet-linux-v3
```

The command prints the OCI manifest digest and a ready-to-paste `image` field.
Publish and sign the artifact in one step with `image publish`. Create a PKCS#8
signing key once (`openssl genpkey -algorithm ed25519 -out release-signing.pem`,
or `-algorithm ec -pkeyopt ec_paramgen_curve:P-256` for ECDSA) and provide
registry credentials through environment variables: `FLEET_REGISTRY_TOKEN`, or
`FLEET_REGISTRY_USERNAME` and `FLEET_REGISTRY_PASSWORD`. The command pushes the
empty config, deterministic layer and OCI manifest, signs the manifest digest
with the cosign simple-signing payload, and uploads the signature artifact at
`sha256-<manifest-hex>.sig`:

```sh
FLEET_REGISTRY_USERNAME=... FLEET_REGISTRY_PASSWORD=... \
husker-fleet image publish \
  --oci-manifest fleet-linux-v3.oci.json --layer fleet-linux-v3.tar \
  --reference registry.example/fleet/fleet-linux-v3 \
  --sign-key release-signing.pem --sign-algorithm ed25519
```

The key algorithm must match the worker trust policy entry. Configure the
worker locally with the registry allowlist, credentials if needed, and the
named trust policy (never put keys or registry credentials in the Fleet
inventory):

```toml
[image_store]
allowed_registries = ["registry.example"]

[image_store.trust_policies.production]
[[image_store.trust_policies.production.keys]]
subject = "release-bot"
issuer = "local-ci"
algorithm = "ed25519"
public_key = "0123...64-lowercase-hex-chars"
```

Restart the worker, then change a Linux profile from `rootfs`/`kernel`/`initrd`
to the pinned reference and policy:

```toml
[[profiles]]
id = "private-linux"
# Keep the previous path-based profile under another ID during migration.
image = "oci://registry.example/fleet/fleet-linux-v3@sha256:..."
image_trust = "production"
image_pull_timeout_secs = 300
# remaining public metadata fields unchanged
```

Validate and pre-pull before switching workload IDs: `probe` must report
`image_api: true`, the policy in `image_policies` and no
`image_policy_missing`; `husker-fleet image ensure --profile private-linux
--live` must return `present`, and `image status` must show the policy check
`verified`. A legacy path-based profile can coexist on the same worker until
the new profile has completed its trial; after retiring it, wait out the
configured age and run `image prune --host HOST --live`. Unsigned `https://`
archives work for air-gapped origins without `image_trust`; they cannot be
combined with a named trust policy.

## Persistent build caches

Linux direct and CI profiles may set `cache_volume = "NAME"` to attach a named
Husker persistent volume to each lease. Pre-create the volume on every worker
that serves the profile, with the same name, for example:

```sh
husker volume create fleet-linux-cache --size 20G
```

The Husker guest agent auto-mounts `/dev/vdb` at `/data`; jobs can point
`CARGO_HOME`, package caches or Docker data at `/data`. Volume writes are
flushed and unmounted during normal teardown. A volume can be attached to only
one VM at a time, so Fleet serializes leases sharing the same `cache_volume`
per host with placement reason `cache_volume_busy`; different hosts keep
independent caches under the same name and can run concurrently. Configure the
cache path inside the guest through the job environment or runner setup.

Cache volumes are writable and persist across leases. Use them only for
profiles whose jobs belong to the same trust boundary, use distinct volumes
for untrusted or dependency jobs, and never set `cache_volume` on sandbox
profiles or repository discovery templates (validation rejects both).

## Add a local worker

Point `onboard` at a trusted worker over HTTPS or a private loopback tunnel.
Set the worker token in the named environment variable. Choose the CPU,
memory and slot budgets you want Fleet to use.

```sh
husker-fleet --config fleet.toml onboard --id linux-extra \
  --url http://127.0.0.1:27777 --token-env FLEET_EXTRA_TOKEN \
  --arch x64 --slots 2 --cpus 4 --memory-mib 8192 --json
```

Fleet reads health, the API schema and VM inventory. It checks the required
VM lifecycle operations and reports optional daemon, sandbox and image
capabilities plus the worker OpenAPI `info.version` as `api_version` when
advertised (informational; compatibility stays capability-based). For hosts
serving image profiles it also requires the image store routes, worker
`capabilities.images == 1`, `CreateVmRequest.image_digest`/`trust_policy`,
and reports `image_policies`/`image_policy_missing` from
`GET /v1/image-policies`. Missing daemon flags are null. Supply `--arch` when a Linux daemon omits
architecture. Apple VZ requires arm64 and Hyper-V requires x64.
Omit `--json` to print just the proposed `[[hosts]]` block. The command
does not edit inventory or allocate VMs. Review the block, add it to
`fleet.toml`, prepare the images and include the worker ID in the appropriate
profiles' `hosts` lists. Run `husker-fleet --config fleet.toml check` and
`husker-fleet --config fleet.toml probe` before using the worker.

## Adapt standby capacity

Set `warm_pool = 3` and optionally `adaptive_warm_pool = true` on a profile
to keep up to three pre-booted, preflight-verified standby guests. Sandboxes
claim through the API. Filtered claims recheck the live rules before readiness.
Direct and CI profiles claim a guest when a
matching `submit`/`enqueue`/discovery request arrives, then start the command
or mint the runner registration. A CI standby never registers early. Standby
guests are not started as jobs until claimed, respect `priority` and host
budgets, and are rotated before they fall below half of `lifetime_secs`
(minimum 120 seconds) remaining. The adaptive target follows the largest number
of admitted requests arriving in any 60 seconds of the last 15 minutes. Claims
count at claim time. Unclaimed standby creation never counts as demand. The
target falls to zero after an idle window. Worker budgets, real demand and
failure backoff still constrain replenishment. Without the adaptive flag,
`warm_pool` stays a fixed target. `warm_pool` cannot be set on a repository
discovery template profile.

Compare `warm_pool_target` with `warm_pool` in the health report or use the
`runner_fleet_warm_pool_target` and `runner_fleet_warm_pool_ready` gauges.

## Plan local capacity

Open **Capacity** in Mission Control or read the same history as JSON.
These commands only read the local ledger. They use seven days by default
and accept whole hours or days from `1h` through `90d`.

```sh
husker-fleet --state "$state" insights --since 7d
husker-fleet --state "$state" bottlenecks
husker-fleet --state "$state" simulate --host linux-pilot --add-memory 4096
```

`insights` groups reservations by worker, profile and architecture. Busy time
counts each second with at least one reservation once. Slot, vCPU and memory
totals count concurrent reservations separately, including standby and
cleanup, clipped to the window. They measure reserved resources. Guest activity is not sampled.

Queue samples measure time from request to reservation for requests made in
the window. A warm claim has zero wait. Standby creation supplies no sample.
A null queue means no samples. `pending` includes older requests still waiting.
`unreserved` counts requests in the window that ended or were cancelled before
reservation. Incomplete records are counted separately and excluded, so
estimates can miss overlapping work.

`bottlenecks` compares each second of wait with reservations on the assigned
worker using the budget saved at placement. Several limits can apply at once.
Unexplained time can include queue priority, worker health or scheduling
delays. Fleet infers these causes from the ledger.

`simulate` adds the specified MiB to each saved budget on one worker. It
estimates how much sooner reservations could start if memory alone blocked
them immediately before admission. Earlier reservations get first use of the
extra capacity, including requests queued before the window. Worker choices,
standby allocations and finish times stay fixed. The result estimates total
queue time saved and the worker's new wait percentiles. It changes no settings.

## Sandboxes and CI

- **Linux sandboxes.** Configure a sandbox profile and an API client with a token, profile allowlist and lease quota (`max_sandboxes`, optional `max_cpus` and `max_memory_mib`). Run `husker-fleet api` and the live controller against the same inventory and ledger (or run `husker-fleet up --live` to launch controller, Sandbox API, Mission Control UI and `/metrics` together). Clients use `husker-fleet sandbox create`, `exec`, `cp` (files or directories with `--recursive`), `run` (one-liner create/sync/exec/pull/rm), `shell` and `rm`. Run `husker-fleet sandbox schema` for machine-readable commands and exit codes. Sandboxes expose `conditions`, `GET /v1/watch` streams list changes, and ended sandboxes can report `preempted` or `drained`. Set `warm_pool = N` on a sandbox profile to keep pre-booted, preflight-verified standby VMs ready for sub-100ms leasing, and `priority = 0..100` (or `priority_class`) to prioritize interactive workloads over batch CI. The API listens on loopback, so publish it through an HTTPS reverse proxy. The guest VM is the isolation boundary. [Sandbox API reference](docs/sandbox-api.md) · [Example inventory](fleet.example.toml)
- **Built-in MCP server.** Run `husker-fleet mcp` (using `FLEET_API_URL` and `FLEET_API_TOKEN`) to expose sandbox creation, command execution, file read/write, renewal and teardown directly to AI coding agents over JSON-RPC 2.0 stdio.
- **Mission Control Web UI, `top` TUI & rich CLI.** Run `husker-fleet --state "$state" --config fleet.toml ui` for a single-binary loopback web console (host rack allocation blades with labels, taints, quarantine, drain deadlines and conditions, real-time lifecycle swimlanes, slide-over lease inspector with conditions, an Activity view of the ledger audit log, drain/resume/cancel controls, Daylight/Night Ops themes, live SSE stream, and Prometheus `/metrics`), or `husker-fleet --state "$state" top` for an interactive terminal dashboard with host labels/taints/conditions and selected-lease conditions. UI and TUI mutations are recorded in the durable audit log with actor `ui` or `tui`. On shared or multi-user hosts, set `HUSKER_FLEET_UI_TOKEN` in the UI process environment to require authentication (Bearer token or session cookie via `/api/auth`) for all API endpoints and `/metrics`. `status`, `health`, `probe` and `doctor` automatically format human-readable tables on a TTY and emit pure JSON when piped or given `--json`.
- **Diagnostics & image preparation.** Run `husker-fleet --config fleet.toml --state "$state" doctor` for actionable checks across config, ledger permissions, tokens and worker health, and `husker-fleet image build` to verify/prepare an ext4 rootfs image and generate a ready-to-paste `[[profiles]]` snippet.
- **GitHub Actions.** Configure a repository-scoped profile, guest image and runner labels. The controller registers a single-use runner. When GitHub no longer gives jobs to the runner release in the guest image, the lease ends as `runner_failed` with the failure `runner_version_refused`. Windows guests report only `runner_failed`. With automatic profiles and `run --live --discover`, queued jobs in configured private repositories can trigger provisioning. With `[repository_discovery]`, every private repository the GitHub App can read gets a profile from each of up to six templates. Templates on the same guest platform need different labels. An explicit profile replaces the templates it shares a platform and a label with. Examples cover Linux, Apple Virtualization on ARM64 macOS and the companion Hyper-V worker on Windows. [GitHub App](deploy/fleet.app.example.toml) · [macOS](deploy/fleet.macos.example.toml) · [Windows](deploy/fleet.windows.example.toml)
- **Gitea Actions.** Configure the Gitea origin, repository, API and registration token variables, and controller-side registrar executable. Jobs run in a disposable Linux guest. [Gitea inventory](deploy/fleet.gitea.example.toml)

On a Windows worker, place `hyperv-worker.ps1`, `powershell-broker.ps1` and `guest-job.ps1` beside `husker-fleet-windows-worker.exe`. The worker takes an absolute path to its local JSON configuration and listens on loopback. Provision a separate scheduled task that runs `hyperv-worker.ps1 -Config CONFIG.json -Operation expire` at startup and every minute under the worker's service identity. Verify expiry with the controller stopped before admitting jobs. [Worker implementation](windows-worker/src/main.rs) · [Host and guest scripts](deploy/windows)

Existing compatible images keep the guest marker path `/etc/runner-fleet-image`. Environment variable names for worker credentials are configurable. The sandbox client defaults to `FLEET_API_URL` and `FLEET_API_TOKEN`. It accepts HTTPS endpoints and loopback HTTP.

A guest has 120 seconds to become ready on Linux, 480 seconds on macOS, and 600 seconds on Windows. Set `--linux-boot-timeout HOST=SECONDS` on `run` or `tick` if a worker needs a different Linux boot window. Repeat the flag for additional hosts. The window is measured from the start of the VM lifetime and cannot extend the guest lifetime. A guest that is too slow to finish the image check is checked again within the same window; a guest whose image fails the check is rejected at once.

## GitHub-hosted overflow

For trusted jobs that can run on either platform, choose a runner before
GitHub queues the job. The [example workflow](examples/overflow.yml) keeps
both labels in the workflow. The router returns a boolean. It never moves,
cancels or repeats an existing job. Keep delivery, signing, network-dependent
checks and Fleet smoke tests on their dedicated runners.

Fleet prefers its own workers. It considers overflow when every compatible
worker is offline, drained, quarantined or behind an open circuit, or when
a still-valid automatic request for the same profile has already waited
at least `queue_secs`. A busy worker alone does not trigger spending.
The queue test uses existing demand, so the first job in a burst can still
wait. New decisions return to Fleet as workers recover and queues clear.
The [GitHub App example](deploy/fleet.app.example.toml) enables recovery
probes after five minutes. Operator drains remain in force.

1. Run the controller with `--live --discover`. Copy the
   [overflow policy](examples/overflow.toml) outside the checkout. Give each
   eligible job a unique name, matching repository, automatic GitHub profile
   and separate random token. For example, generate 32 bytes with
   `openssl rand -hex 32`. Store the token as a repository secret. Put only its
   lowercase SHA-256 digest in the policy, hashing the token text without
   a trailing newline. Keep the monthly limit at zero to observe decisions.
2. Start the router with access to the controller ledger. Restart it after
   policy edits. Expose only `POST /v1/github/route` through an HTTPS proxy.
   Set `FLEET_ROUTE_HOST` to its hostname, without scheme or path.
3. Copy the [Python helper](examples/fleet-route.py) and the `fleet-route`
   Make target into the consuming repository. Adapt the example workflow
   for trusted pushes. Use a separate decision for each job and matrix leg.
   The example uses a GitHub-hosted routing job, which can itself consume
   minutes. An existing trusted prerequisite can run the same step.
   A failed request, stale controller heartbeat or missing decision leaves
   the Fleet label in place. A partial rerun cannot reuse a hosted decision
   from a different attempt.

```sh
husker-fleet --state "$state" overflow --policy /etc/husker-fleet/overflow.toml
# In another terminal
husker-fleet --state "$state" overflow-report
```

The report groups decisions by job and reason for the current UTC month.
Each hosted decision reserves `reserve_cents` once per job, run ID and attempt.
Set it to cover the full job timeout at the applicable runner rate, rounded
up. All jobs share `monthly_limit_cents`. Insufficient budget keeps the job
on Fleet. Reservations include cancelled and short jobs and exclude the
routing step. They bound the router's allocations. Check actual charges
and set account spending limits separately in GitHub.

## Development

Install OpenSSL with the `openssl` executable on your PATH, then run `make check` from the repository root. The test suite creates temporary signing keys. To exercise a direct job through the controller against a local test worker, including result retrieval after a restart, use the focused test below.

```sh
cargo test --locked --test http_contract direct_job_and_ci_share_a_slot_and_direct_result_survives_restart
```

Husker Fleet is distributed under the [MIT license](LICENSE).
