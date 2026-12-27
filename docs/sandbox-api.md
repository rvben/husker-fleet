# Sandbox API

A sandbox is a disposable Linux guest that stays up for its lease and takes
commands and files from the client that leased it. It is meant for agent
workspaces and other interactive, short-lived compute. Sandboxes use the same
queue, host limits, placement, hard expiry, cancellation and restart recovery
as CI runners and direct jobs.

A client holds only its own API token. It never receives a Husker credential
and is not told which host serves it. Most clients can use the
[`husker-fleet sandbox` commands](#the-client-commands) and skip the HTTP
details; `husker-fleet sandbox schema` describes them for a program.

- [Set up a profile and a client](#set-up-a-profile-and-a-client)
- [Run and publish the API](#run-and-publish-the-api)
- [Requests](#requests)
- [Errors](#errors)
- [How a sandbox ends](#how-a-sandbox-ends)
- [The client commands](#the-client-commands)
- [What the operator sees](#what-the-operator-sees)
- [Trust and limits](#trust-and-limits)

## Set up a profile and a client

Declare a sandbox profile and the clients that may lease it in the inventory:

```toml
[[profiles]]
id = "agent-box"
sandbox = true
hosts = ["linux-pilot"]
rootfs = "/var/lib/husker/images/agent-box.ext4"
kernel = "/var/lib/husker/kernels/vmlinux"
cpus = 1
memory_mib = 1024
lifetime_secs = 3600
renew_secs = 300
runner_user = "agent"
image_marker = "agent-box-v1"
# Networking is one of three modes, each needing a Firecracker host:
#   neither key           no network
#   egress_https          IPv4 pins for these names on TCP 443
#   public_egress_deny    routed public IPv4, excluding these site WAN addresses
egress_https = ["api.example.com"]

[[api_clients]]
id = "agents"
token_env = "FLEET_API_TOKEN_AGENTS"
profiles = ["agent-box"]
max_sandboxes = 4
# Optional quotas across all of this client's queued and live sandboxes:
# max_cpus = 4
# max_memory_mib = 8192
```

- `lifetime_secs` is the hard limit of a lease.
- With `renew_secs`, a sandbox also ends when its client has not renewed it
  for that many seconds, so an abandoned sandbox frees its capacity long
  before the lifetime. Renewing never extends the lifetime.
- With `warm_pool` (requires `lifetime_secs >= 300`, and available on sandbox,
  direct and CI profiles without being set on discovery templates), the
  controller keeps up to that many pre-booted, preflight-verified standby VMs
  ready. A filtered warm claim returns `starting` until the controller
  verifies its pins and reads a new counter baseline. A
  claimed warm VM is guaranteed to have at least half of `lifetime_secs`
  (minimum 120 seconds) remaining; older warm VMs are rotated out and never
  handed to clients. Real demand preempts idle warm VMs when capacity is tight.
- `priority` (`0..=100`, default `50`) or a named `priority_class` from
  `[priority_classes]` orders queued admission alongside per-client fair
  share. A higher-priority request can preempt a lower-priority claimed
  sandbox; the preempted sandbox ends with outcome `preempted`.
- `spread = true` prefers a host without another active sandbox of the same
  client when one is available. `host_selector` and `tolerations` restrict
  placement to matching labeled and untainted hosts.
- `max_sandboxes`, `max_cpus` and `max_memory_mib` bound the queued and live
  sandboxes one client may hold, by count and by the sum of profile CPUs and
  memory across profiles. Matching requests skip profiles that would exceed
  a quota; a named profile that would exceed it returns `quota_exceeded`.
- A profile sets `egress_https` or `public_egress_deny`, not both. With
  `public_egress_deny`, the host must confirm the exact exclusions before the
  sandbox becomes `ready`.

The image needs the `/etc/runner-fleet-image` marker matching `image_marker`,
an unprivileged `runner_user`, `/usr/sbin/runuser`, `/usr/bin/env` and
`/bin/chown`. It must boot by itself: a root filesystem that Husker imported
from an OCI image has no init system of its own, so its guest reports ready
and then cannot start a command. Start from a root filesystem with an init
system and let the helper add the marker and the user to a copy:

```sh
sudo deploy/prepare-sandbox-image.sh \
  SOURCE.ext4 SOURCE_SHA256 /var/lib/husker/images/agent-box.ext4 agent-box-v1 agent
```

It refuses an image without an init system, `runuser`, `env` or `chown`,
never changes the source, and prints the digest of the result.
`husker-fleet probe` fails when a host assigned to a sandbox profile lacks
Husker's session cancel or file routes. Hosts serving `egress_https` profiles
also need the VM egress inspection route. Upgrade those Husker workers before
Fleet, then check `filtered_egress_api` with `husker-fleet probe`.

## Run and publish the API

Run the API next to the live controller. It is a separate process that shares
the inventory and the state directory. Its environment needs the Husker token
variable of every host that serves a sandbox profile and the token variable of
every API client:

```sh
husker-fleet --config fleet.toml --state /var/lib/husker-fleet api --listen 127.0.0.1:8788
```

The listener must be a loopback address. To reach it from other machines, put
an HTTPS reverse proxy in front:

- [`deploy/caddy.api.example`](../deploy/caddy.api.example) passes only the
  API routes, does not buffer output streams and caps the request body.
- [`deploy/husker-fleet-api.service`](../deploy/husker-fleet-api.service)
  runs the API under systemd with its own credential file.

`GET /healthz` answers 200 without a token while the process is up.

Client tokens need at least 32 bytes, and every client needs a token of its
own: the API does not start while two clients share one, and a token that two
clients come to share later is refused for both. The inventory is read on
every request, so removing a client revokes its access without a restart.

## Requests

Every request carries `Authorization: Bearer <token>`. Bodies and answers are
JSON. A client sees only its own sandboxes; another client's ID answers
`not_found`.

| Request | Effect |
| --- | --- |
| `GET /v1/capacity` | List this client's approved sandbox profiles and their estimated availability. |
| `POST /v1/sandboxes` | Supply a key and either a profile name or requirements. Repeating a key with the same request returns the same lease. |
| `GET /v1/sandboxes` | The client's queued and live sandboxes. |
| `GET /v1/sandboxes/{id}` | One sandbox, see below. |
| `GET /v1/sandboxes/{id}/events` | Server-Sent Events (`text/event-stream`) pushing sandbox state transitions until `ready`, `ending`, or `ended`. |
| `GET /v1/watch` | Server-Sent Events pushing this client's non-terminal sandbox list (a JSON array) whenever it changes, for at most 60 seconds; reconnect to continue. |
| `DELETE /v1/sandboxes/{id}` | Release it. The controller destroys the guest within about a second. |
| `POST /v1/sandboxes/{id}/renew` | Say the sandbox is still in use. With `renew_secs` it then lasts that long again, up to its lifetime; without, nothing changes. |
| `POST /v1/sandboxes/{id}/exec` `{"command", "key"?, "working_dir"?, "env"?, "timeout_secs"?}` | Start a command as `runner_user`. Returns its `id`. Repeating a `key` starts nothing new. |
| `GET /v1/sandboxes/{id}/exec/{exec}?after=<cursor>` | The command's state, exit code and the output events after the cursor. |
| `GET /v1/sandboxes/{id}/exec/{exec}/stream?after=<cursor>` | The same output as a stream, sent as the command produces it. |
| `POST /v1/sandboxes/{id}/exec/{exec}/cancel` | Cancel the command. |
| `POST /v1/sandboxes/{id}/files/write` `{"path", "data", "mode"?, "append"?}` | Write base64 `data`. The file is then owned by `runner_user`. |
| `POST /v1/sandboxes/{id}/files/read` `{"path", "offset"?, "len"?}` | Read base64 `data`, with `size` and `total_size`. |
| `GET /v1/sandboxes/{id}/egress` | Explain the ready sandbox's network and counted drops. |
| `POST /v1/sandboxes/{id}/packages` `{"package","path","clone"?}` | Fetch a named archive, or set `clone` to true to check out a Git bundle. |

### Inspect egress

`sandbox capacity` includes the permitted package names, configured
destinations and `enforcement`. The existing `network` labels remain available.

| Network | Enforcement | Meaning |
| --- | --- | --- |
| offline | offline | No guest NIC. |
| https | pinned_ipv4_tcp_443 | TCP 443 to IPv4 addresses resolved before boot, plus gateway ARP and configured DNS. The guest verifies TLS. |
| public | public_ipv4_with_exclusions | Public IPv4 subject to the worker's exclusions. |

For a ready sandbox, run `husker-fleet sandbox explain ID` or call
`sandbox_explain` over MCP. Filtered guests report the pinned rules and
`denied_packets` from `baseline_at` through `observed_at`. Each retransmission
counts. Background processes share the guest, so a change cannot identify
a command or a hostname. A changed counter generation or a missing baseline
makes the count null. Offline and public profiles also return null. An
unverifiable live filter returns 503. Recreating the VM refreshes its pins.

### Approved packages

An offline guest can receive dependencies without a network connection.
Place a grant under its `[[profiles]]` entry. Each grant names one exact
archive. Obtain its SHA-256 from the trusted release before enabling it.

```toml
[profiles.packages.wheel]
url = "https://mirror.example.com/tool-1.0-py3-none-any.whl"
sha256 = "<replace with 64 lowercase hex characters>"
token_env = "FLEET_PACKAGE_READ"
```

```sh
husker-fleet sandbox fetch "$id" wheel /tmp/tool-1.0-py3-none-any.whl
```

The equivalent MCP tool is `sandbox_fetch` with `id`, `package` and `path`.
Choose a directory writable by the guest job account. The guest needs
`sha256sum` and `mv` supporting `-T`. Fleet checks the download before
transferring it, then the job account verifies the staged file and renames
it over the destination. An interrupted transfer can leave a hidden
`.fleet-*.part` file until the sandbox is destroyed.

Grant only files that every client of the profile may read. Fleet issues
one GET per request. Set the optional bearer token on the Fleet API host.
Use a read-only token scoped to the mirror. URLs with credentials, queries
or fragments are rejected. Only a tokenless mirror on the literal loopback
address may use plain HTTP. Fleet ignores ambient proxies and refuses
redirects. Limits are 64 packages per profile, 16 MiB per archive, four
concurrent downloads per API process and 80 seconds for delivery.

A package must match both the lease snapshot and the current client and
profile grants. Adding or changing one requires a new lease. Removing one
revokes future transfers. A missing grant returns `package_not_allowed`;
upstream failures return `package_unavailable` and invalid bytes return
`package_digest_mismatch`. Audit events record the name and guest path.
Clients never supply upstream URLs, HTTP headers or credentials.

### Offline Git checkouts

From a trusted checkout of an approved private repository, create a
self-contained bundle and review the history reachable from HEAD. Everyone
with access to the profile can read **all objects in the bundle**, including
old revisions. Publish only history they are authorized to read.

```sh
git bundle create project.bundle HEAD
git bundle verify project.bundle
sha256sum project.bundle
```

Serve the file on the authenticated mirror and add a package grant named
`project` using its HTTPS URL and SHA-256 as above. The existing 16 MiB limit
applies. Use a Linux guest with Git, grep, mktemp and GNU coreutils.

```sh
husker-fleet sandbox clone "$id" project /tmp/project
husker-fleet sandbox exec "$id" -- /usr/bin/git -C /tmp/project rev-parse HEAD
```

The MCP tool is `sandbox_clone` with `id`, `package` and `path`. The client
receives the grant name, destination path and bundle digest. Fleet clones
as the job user, verifies HEAD and removes the local origin before moving
the checkout to a new directory. Existing paths are refused. A bundle
containing only the HEAD ref produces a detached checkout. The guest can
edit its copy. It has no upstream connection or push credentials. Submodules
and Git LFS objects are not fetched. To refresh the checkout, publish a new
bundle, update its grant and create a new lease.

### Match a sandbox

`husker-fleet sandbox capacity` lists profile IDs, OS, architecture, CPU and
memory allocations, disk reservations, capabilities, network mode, lifetime
and renewal window. A null `disk_mib` means the profile makes no disk guarantee.
Availability is a ledger estimate. `warm` means a standby is ready to claim,
`fits` means the profile fits a worker's current reservation budget and
`queued` means no worker currently fits. Each profile is evaluated independently.
The API omits host IDs, paths and other clients' profiles. Client quotas,
concurrent requests and the controller's live inventory checks can affect the
result.

Send `{"profile":"agent-box","key":"build-1"}` to choose a specific profile,
including one with network access. To match an offline profile, send a request
like this to `POST /v1/sandboxes`.

```json
{
  "key": "build-2",
  "requirements": {
    "os": "linux",
    "architecture": "x64",
    "cpus": 1,
    "memory_mib": 1024,
    "disk_mib": 4096,
    "capabilities": ["rust"]
  }
}
```

Supply at least one requirement. OS and architecture are exact, CPUs, memory and disk
are positive minimums, and every requested capability must be present. The CLI
accepts `--arch x64` or `--arch arm64`, `--memory 1024` or `--memory 1G`,
`--disk 4096` or `--disk 4G`, and
repeatable `--capability` flags. Operators declare features such as
`capabilities = ["rust"]` on a sandbox profile after verifying the image.
These declarations do not install software or grant permissions.

Both `sandbox create` and `sandbox run` take a profile or the same set of
requirements. A missing disk declaration cannot satisfy a disk minimum.
Use repeated `--push LOCAL:/absolute/guest/path` arguments with `run` for
individual files. Uploads run after directory sync and before the command.
The parent directory must exist and support writes by the guest user.
For workers with request limits, `--transfer-delay-ms 700` waits 700 ms
before each 1 MiB chunk across sync, pushes and pulls (default 0). This
limits one client to about 86 chunks per minute. Allow for transfer time
when choosing the lease lifetime.

```sh
husker-fleet sandbox run --os linux --arch x64 --cpus 2 --memory 1G --disk 4G \
  --push ./input:/home/runner/input --pull /home/runner/output:./output \
  -- /bin/cp /home/runner/input /home/runner/output
```

Fleet prefers a claimable standby, then a profile that fits, then a queued
profile. Ties favor less memory, fewer CPUs, smaller disk reservations and finally the first profile ID in
lexical order. While queued, the same lease can switch to another approved
offline profile matching all requirements if its initial choice cannot run.
Read the profile on the ready lease for the actual selection. A named profile
stays fixed. Reusing the key with different requirements or switching request
modes returns `key_conflict`. Order within the capability list does not matter.

### A sandbox

A sandbox has `id`, `profile`, `key`, `created_at` and a `state`:

| `state` | Meaning |
| --- | --- |
| `queued` | Waiting for capacity. |
| `starting` | Placed on a host; the guest is booting. |
| `ready` | Takes commands and files. |
| `ending` | Released, expired or failed; the guest is being destroyed. |
| `ended` | Gone. |

`expires_at` appears once the sandbox is placed and is the earlier of its
lifetime and its renewal window. `outcome` appears once it is ending, and
`failure` when it could not be provisioned. `conditions` is an array with
`Scheduled` (`Assigned`, `Queued` or `Unplaced`) and `Ready` (`Running`,
`Queued`, `Starting`, `Ending` or `Ended`) conditions, each carrying
`type`, `status` (`True` or `False`), `reason`, `message` and
`last_transition_at`. Commands and files are accepted only while the state
is `ready`; otherwise the answer is `sandbox_not_ready`.

The controller acts on a new or released sandbox within about a quarter of a
second and looks again every half second while a guest is being created, so a
sandbox is ready soon after its guest has booted.

### Commands

`command` is an argument list starting with an absolute guest path. No shell
is implied; use `["/bin/sh", "-c", "..."]` for shell syntax.

| Field | Rule |
| --- | --- |
| `command` | At most 129 arguments and 16384 bytes in total. |
| `key` | Optional, at most 64 characters. Repeating it returns the command it already started. |
| `working_dir` | Optional absolute guest path. |
| `env` | At most 64 variables and 32768 bytes. Set for the command only, after the switch to `runner_user`. With an `env`, the command path may not contain `=`. |
| `timeout_secs` | At most the profile lifetime. Defaults to 600, or to the lifetime where that is shorter. |

Output arrives as ordered events with a `stream` of `stdout` or `stderr` and
base64 `data`. Poll with `after` set to the previous `next_cursor` until the
state is no longer `running` and `has_more` is false. A true
`output_truncated` means the host kept less output than the command wrote.

The stream sends one JSON object per line (`application/x-ndjson`): each
output event as it arrives, then one closing line with `state`, `exit_code`,
`output_truncated`, `next_cursor` and `has_more`. A stream follows a command
for at most 60 seconds. When the closing line still says `running`, or says
`{"error", "next_cursor"}` because the host stopped answering, reconnect with
`after` set to its `next_cursor`. At most 16 streams are open at once; a
further one answers `unavailable`.

### Files

A path is an absolute guest path of at most 4096 bytes. A call carries at
most 1 MiB of content: send a larger file in chunks with `append`, and read
one with `offset` and `len`. A read without `len` returns at most 1 MiB;
every read carries `total_size`, so compare it with what you have and read
on. `mode` sets the permission bits of a written file.

Husker's own file path and size policy on each host still applies.

## Errors

A refused request answers with a JSON object holding a stable `error` code.
It never includes a host response.

| Status | `error` | Meaning |
| --- | --- | --- |
| 400 | `invalid_request` | The body, a field or a limit is wrong. |
| 401 | `unauthorized` | No client has this token, or two clients share it. |
| 403 | `profile_not_allowed` | The profile does not exist or is not this client's. |
| 403 | `path_not_allowed` | The host's file policy refuses this path. |
| 404 | `not_found` | No such sandbox or command for this client. |
| 409 | `key_conflict` | The key already names a different sandbox request. |
| 409 | `sandbox_not_ready` | The sandbox is not in state `ready`. |
| 409 | `conflict` | The host saw this command key with a different command. |
| 413 | `too_large` | The host's size policy refuses this transfer. |
| 422 | `no_matching_profile` | No approved offline profile satisfies all requirements. |
| 422 | `guest_refused` | The guest could not do it: no such file, a directory, a symlink in the path, a missing parent directory. Host and guest are healthy. |
| 429 | `quota_exceeded` | The request would exceed the client's `max_sandboxes`, `max_cpus` or `max_memory_mib` quota. |
| 502 | `host_unavailable` | The host or the guest could not be reached or gave no usable answer. |
| 503 | `unavailable` | The API is busy or its ledger is; retry. |

## How a sandbox ends

| `outcome` | When |
| --- | --- |
| `released` | The client deleted it. |
| `expired` | Its lifetime or its renewal window passed. |
| `preempted` | A higher-priority request needed its capacity. |
| `drained` | An operator drain deadline ended it. |
| `sandbox_vm_stopped` | Its guest stopped. |
| `sandbox_vm_replaced` | The guest under its name is no longer the one Fleet created. |
| `failed` | It never became ready. |

A failed sandbox carries a `failure` code:

| `failure` | Meaning |
| --- | --- |
| `create_rejected` | The host refused to create the guest, for example a network mode it does not offer. |
| `image_check_failed` | The guest booted, but its image lacks the marker, the user or a required program. |
| `egress_unverified` | The worker could not confirm the requested live IPv4 and TCP policy for this VM. Check the worker version and firewall rules. |
| `boot_timed_out` | The guest did not become ready, or did not finish the image check, in time. |
| `image_digest_mismatch` | The pulled boot bundle did not match its pinned digest or file digests. |
| `image_manifest_invalid` | The boot bundle manifest was missing, malformed or an unsupported schema. |
| `image_trust_denied` | The worker trust policy rejected the image or policy is unavailable. |
| `image_pull_failed` | Registry authentication failed, the repository or digest was not found, or the image pull failed terminally. |
| `image_unavailable` | The worker image API was missing or unavailable, the reference, authentication or route was refused, or create found the image absent. |
| `image_pull_timed_out` | Image pull or policy verification exceeded `image_pull_timeout_secs`. |
| `provisioning_failed` | Anything else; the operator's `status` output has the lease. |

The first four and `image_digest_mismatch`, `image_manifest_invalid`,
`image_trust_denied` and `image_pull_failed` need an operator fix (profile,
worker configuration, credentials or image state); retrying with a new key
meets the same result until that changes. `image_unavailable` covers both
worker/profile configuration problems (missing image API, refused reference,
authentication or route) and transient worker state such as an image absent at
create after a prune race or repeated status 404 after restart: fix the
configuration if it persists, otherwise retry. `image_pull_timed_out` may
succeed on a new attempt if the pull completes within the budget.

## The client commands

`husker-fleet sandbox` is a client of this API, for a person or a program on
any machine that holds a client token. It needs no inventory and no state:

```sh
export FLEET_API_URL=https://fleet.example.com FLEET_API_TOKEN=...
id=$(husker-fleet sandbox create agent-box --wait | jq -r .id)
husker-fleet sandbox cp ./task.tar "$id:/home/agent/task.tar"
husker-fleet sandbox exec "$id" --cwd /home/agent -- /bin/sh -c 'tar xf task.tar && ./run.sh'
husker-fleet sandbox cp "$id:/home/agent/result.json" ./result.json
husker-fleet sandbox rm "$id"
```

`ls`, `show` and `renew` cover the rest of the API. Every command but `exec`
prints one JSON value. A failure prints `{"error", "status"}` on standard
error and exits 125, including a missing or invalid API address or token
(`api_url_missing`, `api_url_invalid`, `token_missing`).

`exec` writes the command's output to its own standard output and standard
error as the command produces it and reconnects when a stream ends.

| Exit code | Meaning |
| --- | --- |
| the command's own | The command ran to its end. |
| 124 | The command ended without an exit code: timed out or cancelled. |
| 125 | Fleet could not start or follow it. |
| 129 | Hangup (`SIGHUP`, `run`); the command was cancelled and non-kept sandbox released. |
| 130 | Interrupted (`SIGINT`); the command was cancelled (and non-kept `run` sandbox released). |
| 143 | Terminated (`SIGTERM`, `run`); the command was cancelled and non-kept sandbox released. |

When the host kept less output than the command wrote, the last line on
standard error is `{"warning": "output_truncated"}`.

`cp` copies one file of any size in either direction. A file copied in keeps
its permission bits and is owned by `runner_user`. A file copied out gets the
permissions of any new local file and appears only once it is complete; when
it is written to in the sandbox while it is copied, `cp` fails with
`remote_file_changed` and leaves nothing behind. Directories are not copied;
send an archive and unpack it with `exec`.

The token is sent only over HTTPS, or to an API on the same machine. It is
never sent on to a redirect, and an API on the same machine is reached
without any proxy from the environment.

## What the operator sees

The operator commands `status` and `cancel` cover sandbox leases like any
other. `husker-fleet health` counts the unfinished sandboxes by state and the
retained failures by code, and times the interval from request to ready. Its
metrics output carries `runner_fleet_sandboxes{state}` and
`runner_fleet_sandbox_failures{failure}`.

The API writes an audit record for every action a client takes on a sandbox,
one JSON object per line on standard error:

```json
{"at":1796903657,"audit":"exec","client":"agents","sandbox":"<id>","program":"/bin/sh","exec":"<id>","result":"ok"}
```

`audit` is `create`, `renew`, `release`, `exec`, `exec_cancel`, `file_read`
or `file_write`. `result` is `ok` or the error code the client got. A record
also names the `profile`, the command's `program` and `exec` ID, or the file
`path`. It never holds command arguments, environment values or file content.
Requests that are refused before they reach a sandbox, and reads of state and
output, are not recorded. The API also appends the same records to the
ledger's bounded audit table (newest 10,000 entries); `husker-fleet audit`
prints them together with operator mutations such as `enqueue`, `submit`,
`cancel`, `drain`, `resume` and `resolve`.

`husker-fleet describe ID` prints a lease with its conditions, placement and
timestamps; `describe HOST --host` prints a host's budgets, labels, taints,
drain, quarantine and circuit state with `Ready` and `Schedulable`
conditions. Mission Control's Activity view shows the same recent audit
entries, host blades display labels, taints, quarantine and drain deadlines,
and the lease inspector shows conditions. Draining, resuming and cancelling
from the UI or TUI also record audit entries with actor `ui` or `tui`.

## Trust and limits

The guest is the isolation boundary, not `runner_user`. Commands run as that
user, but the file routes act as root inside the guest: a client can read and
replace any file in its own sandbox. Put nothing in a sandbox image that its
clients may not see.

Not supported for sandboxes: macOS and Windows guests, unrestricted NAT
networking, inbound ports and stored secrets.
