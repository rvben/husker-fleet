(() => {
  const state = {
    snapshot: null,
    metricsText: "",
    view: "overview",
    filter: "active",
    search: "",
    metricsFilter: "",
    selectedLeaseId: null,
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  let csrfToken = document.querySelector('meta[name="husker-csrf"]')?.content || "";

  async function refreshCsrfToken() {
    try {
      const res = await fetch("/", { cache: "no-store" });
      if (!res.ok) return false;
      const html = await res.text();
      const match = html.match(/<meta\s+name="husker-csrf"\s+content="([^"]+)"/i);
      if (match && match[1]) {
        csrfToken = match[1];
        const meta = document.querySelector('meta[name="husker-csrf"]');
        if (meta) meta.setAttribute("content", csrfToken);
        return true;
      }
    } catch (_) {}
    return false;
  }

  function fmtDur(secs) {
    if (secs === null || secs === undefined) return "-";
    const s = Math.max(0, Math.floor(secs));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    if (h > 0) return `${h}h ${String(m).padStart(2, "0")}m`;
    if (m > 0) return `${m}m ${String(r).padStart(2, "0")}s`;
    return `${r}s`;
  }

  function fmtMem(usedMib, totalMib) {
    if (totalMib >= 1024) {
      const fmtG = (mib) => {
        const g = mib / 1024;
        return Number.isInteger(g) ? String(g) : g.toFixed(1).replace(/\.0$/, "");
      };
      return `${fmtG(usedMib)}/${fmtG(totalMib)} GiB`;
    }
    return `${usedMib}/${totalMib} MiB`;
  }

  function leaseKind(l) {
    if (l.key && l.key.startsWith("warm:")) return "warm";
    if (l.profile && l.profile.sandbox) return "sandbox";
    if (l.profile && l.profile.direct) return "direct";
    return "ci";
  }

  function endsAt(l) {
    if (l.deadline && l.renew_by) return Math.min(l.deadline, l.renew_by);
    return l.deadline || l.renew_by || null;
  }

  function toast(msg) {
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = msg;
    $("#toast-region").appendChild(el);
    setTimeout(() => el.remove(), 3200);
  }

  async function postAction(url, label) {
    try {
      let res = await fetch(url, {
        method: "POST",
        headers: {
          "X-Husker-UI": "1",
          "X-Husker-CSRF": csrfToken,
        },
      });
      // If the UI process restarted, its per-process CSRF token rotated:
      // refresh the token once and retry cleanly without requiring page reload.
      if (res.status === 403 && await refreshCsrfToken()) {
        res = await fetch(url, {
          method: "POST",
          headers: {
            "X-Husker-UI": "1",
            "X-Husker-CSRF": csrfToken,
          },
        });
      }
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || `HTTP ${res.status}`);
      }
      toast(label);
      await fetchSnapshot();
    } catch (err) {
      toast(`Action failed: ${err.message}`);
    }
  }

  function renderTopbar(snap) {
    const r = snap.health;
    const leases = snap.leases || [];
    const active = leases.filter((l) => l.phase !== "finished").length;
    const queued = leases.filter((l) => l.phase === "queued" && !l.cancelled).length;
    const warm = Object.values(r.warm_pool || {}).reduce((a, b) => a + b, 0);
    const p50 = r.timings?.sandbox_request_to_ready?.count > 0
      ? fmtDur(r.timings.sandbox_request_to_ready.p50_seconds)
      : "-";

    const pill = $("#fleet-status-pill");
    pill.textContent = r.status === "ok" ? "Healthy" : `Degraded (${r.alerts.length})`;
    pill.className = `status-pill ${r.status === "ok" ? "is-ok" : "is-degraded"}`;

    $("#stat-active").textContent = String(active);
    $("#stat-queued").textContent = String(queued);
    $("#stat-warm").textContent = String(warm);
    $("#stat-p50").textContent = p50;
    $("#stat-oldest").textContent = fmtDur(r.oldest_queue_seconds);

    $("#nav-active-count").textContent = String(active);
    const alertBadge = $("#nav-alert-count");
    alertBadge.textContent = String(r.alerts.length);
    alertBadge.classList.toggle("has-alerts", r.alerts.length > 0);
  }

  function renderRack(snap) {
    const grid = $("#rack-grid");
    const hosts = snap.health.hosts || [];
    const leases = (snap.leases || []).filter((l) => l.phase !== "finished");
    const hostMeta = new Map((snap.hosts || []).map((h) => [h.id, h]));

    const html = hosts.length === 0
      ? `<div class="panel empty-state"><strong>No worker hosts observed yet</strong>Start <code>husker-fleet run --live</code> or <code>husker-fleet up</code> to observe host inventory and capacity.</div>`
      : hosts.map((h) => {
          const meta = hostMeta.get(h.host);
          const platform = meta ? `${meta.backend} · ${meta.architecture}` : "worker";
          const held = leases.filter((l) => l.host && l.host.id === h.host);

          const schedulable = (h.conditions || []).find((c) => c.type === "Schedulable");
          const statusTitle = schedulable ? `${schedulable.reason}: ${schedulable.message}` : "";
          const drainDeadline = h.drain_deadline
            ? ` · ${new Date(h.drain_deadline * 1000).toISOString().slice(5, 16).replace("T", " ")} UTC`
            : "";
          const statusBadge = h.quarantined
            ? `<span class="badge badge-err" title="${esc(statusTitle)}">Quarantined</span>`
            : h.circuit_open
              ? `<span class="badge badge-err" title="${esc(statusTitle)}">Circuit Open</span>`
              : h.drained
                ? `<span class="badge badge-warn" title="${esc(statusTitle)}">Drained${esc(drainDeadline)}</span>`
                : h.reachable === true
                  ? `<span class="badge badge-ok" title="${esc(statusTitle)}">Online</span>`
                  : h.reachable === false
                    ? `<span class="badge badge-err" title="${esc(statusTitle)}">Offline</span>`
                    : `<span class="badge badge-muted" title="${esc(statusTitle)}">Pending</span>`;
          const tags = [];
          if (meta) {
            for (const [key, value] of Object.entries(meta.labels || {})) {
              tags.push(`<span class="badge badge-muted">${esc(key)}=${esc(value)}</span>`);
            }
            for (const taint of meta.taints || []) {
              tags.push(`<span class="badge badge-warn">taint:${esc(taint.key)}${taint.value ? `=${esc(taint.value)}` : ""}</span>`);
            }
          }

          const slotBlocks = [];
          for (let i = 0; i < Math.max(h.slots_total, held.length); i++) {
            const lease = held[i];
            if (!lease) {
              slotBlocks.push(`<div class="slot-block" title="Free slot"></div>`);
            } else {
              const kind = leaseKind(lease);
              slotBlocks.push(
                `<div class="slot-block is-${kind}" title="${esc(lease.profile.id)} (${esc(lease.phase)})"></div>`
              );
            }
          }

          const bar = (label, used, total, valueText) => {
            const pct = total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;
            const cls = pct >= 90 ? "is-high" : pct >= 70 ? "is-warn" : "";
            const shown = valueText || `${used}/${total}`;
            return `
              <div class="bar-cell">
                <div class="bar-top"><span>${label}</span><strong>${shown}</strong></div>
                <div class="bar-track"><div class="bar-fill ${cls}" style="width:${pct}%"></div></div>
              </div>`;
          };

          const actionBtn = (h.drained || h.quarantined)
            ? `<button class="btn btn-secondary btn-sm" data-host-resume="${esc(h.host)}" data-host-action="${esc(h.host)}" type="button">${h.quarantined ? "Lift quarantine" : "Resume"}</button>`
            : `<button class="btn btn-secondary btn-sm" data-host-drain="${esc(h.host)}" data-host-action="${esc(h.host)}" type="button">Drain</button>`;

          return `
            <article class="host-blade">
              <div class="host-head">
                <div class="host-title">
                  <span class="host-name">${esc(h.host)}</span>
                  <span class="host-platform">${esc(platform)}</span>
                </div>
                <div class="host-controls">
                  ${statusBadge}
                  ${actionBtn}
                </div>
              </div>
              ${tags.length ? `<div class="host-tags">${tags.join("")}</div>` : ""}
              <div class="slot-strip" aria-label="Slot allocation">${slotBlocks.join("")}</div>
              <div class="host-bars">
                ${bar("Slots", h.slots_used, h.slots_total)}
                ${bar("vCPU", h.cpus_used, h.cpus_total)}
                ${bar("Memory", h.memory_mib_used, h.memory_mib_total, fmtMem(h.memory_mib_used, h.memory_mib_total))}
              </div>
            </article>`;
        }).join("");

    if (grid.dataset.lastHtml === html) {
      return;
    }
    const active = document.activeElement;
    const focusedHost = active && grid.contains(active) ? active.dataset?.hostAction : null;
    grid.dataset.lastHtml = html;
    grid.innerHTML = html;
    if (focusedHost) {
      const nextBtn = Array.from(grid.querySelectorAll("[data-host-action]"))
        .find((el) => el.dataset.hostAction === focusedHost);
      if (nextBtn) nextBtn.focus({ preventScroll: true });
    }
  }

  function renderSwimlanes(snap) {
    const container = $("#swimlane-container");
    const now = snap.health.observed_at || Math.floor(Date.now() / 1000);
    const leases = [...(snap.leases || [])]
      .sort((a, b) => {
        const aTerm = a.phase === "finished" ? 1 : 0;
        const bTerm = b.phase === "finished" ? 1 : 0;
        if (aTerm !== bTerm) return aTerm - bTerm;
        return (b.enqueued_at || 0) - (a.enqueued_at || 0);
      })
      .slice(0, 12);

    if (leases.length === 0) {
      container.innerHTML = `<div class="empty-state"><strong>No leases in the ledger yet</strong>Submit a direct job, lease a sandbox, or enable discovery to watch VM lifecycles here.</div>`;
      return;
    }

    const maxSpan = Math.max(
      10,
      ...leases.map((l) => {
        const end = l.finished_at || now;
        return Math.max(1, end - (l.enqueued_at || end));
      })
    );

    container.innerHTML = leases.map((l) => {
      const t0 = l.enqueued_at || now;
      const tEnd = l.finished_at || now;
      const tRes = l.reserved_at || (l.phase === "queued" ? tEnd : t0);
      const tRun = l.running_since || (l.phase === "running" ? tEnd : null);

      const qDur = Math.max(0, tRes - t0);
      const bootEnd = tRun || (l.failed_at || tEnd);
      const bDur = Math.max(0, bootEnd - tRes);
      const rDur = tRun ? Math.max(0, tEnd - tRun) : 0;

      const pct = (d) => Math.max(d > 0 ? 2 : 0, Math.min(100, (d / maxSpan) * 100));
      const kind = leaseKind(l);
      const endTs = endsAt(l);
      const ttlLabel = l.phase === "finished"
        ? (l.outcome || "finished")
        : endTs
          ? `${fmtDur(endTs - now)} left`
          : l.phase;

      return `
        <div class="swimlane-row" data-inspect-lease="${esc(l.id)}">
          <div class="swimlane-label">
            <span class="swimlane-profile">${esc(l.profile.id)}</span>
            <span class="swimlane-sub">${esc(l.id.slice(0, 8))} · ${esc(l.host ? l.host.id : "unplaced")}</span>
          </div>
          <div class="swimlane-track" title="Queued ${fmtDur(qDur)} · Boot ${fmtDur(bDur)} · Active ${fmtDur(rDur)}">
            ${qDur > 0 ? `<div class="seg-queue" style="width:${pct(qDur)}%"></div>` : ""}
            ${bDur > 0 ? `<div class="${l.failed_at && !tRun ? "seg-fail" : "seg-boot"}" style="width:${pct(bDur)}%"></div>` : ""}
            ${rDur > 0 ? `<div class="seg-run ${kind === "sandbox" ? "is-sandbox" : ""}" style="width:${pct(rDur)}%"></div>` : ""}
          </div>
          <div class="swimlane-ttl">${esc(ttlLabel)}</div>
        </div>`;
    }).join("");
  }

  function phaseBadge(phase, cancelled) {
    if (cancelled && phase !== "finished") return `<span class="badge badge-warn">cancelling</span>`;
    if (phase === "running") return `<span class="badge badge-ok">running</span>`;
    if (phase === "finished") return `<span class="badge badge-muted">finished</span>`;
    if (phase === "cleaning") return `<span class="badge badge-warn">cleaning</span>`;
    return `<span class="badge badge-info">${esc(phase)}</span>`;
  }

  function renderLeases(snap) {
    const tbody = $("#leases-tbody");
    const now = snap.health.observed_at || Math.floor(Date.now() / 1000);
    const q = state.search.trim().toLowerCase();

    const filtered = (snap.leases || [])
      .filter((l) => {
        if (state.filter === "active" && l.phase === "finished") return false;
        if (state.filter === "sandbox" && !(l.profile && l.profile.sandbox)) return false;
        if (state.filter === "warm" && !(l.key && l.key.startsWith("warm:"))) return false;
        if (state.filter === "issues" && !(l.issue || l.failure || l.outcome === "failed")) return false;
        if (!q) return true;
        const hay = [l.id, l.key, l.profile?.id, l.host?.id, l.client, l.phase, l.issue, l.outcome]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        return hay.includes(q);
      })
      .sort((a, b) => {
        const at = a.phase === "finished" ? 1 : 0;
        const bt = b.phase === "finished" ? 1 : 0;
        if (at !== bt) return at - bt;
        return (b.enqueued_at || 0) - (a.enqueued_at || 0);
      });

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="9"><div class="empty-state"><strong>No matching leases</strong>Adjust the filter or search query.</div></td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map((l) => {
      const kind = leaseKind(l);
      const kindBadge = kind === "sandbox"
        ? `<span class="badge badge-sandbox">SANDBOX</span>`
        : kind === "warm"
          ? `<span class="badge badge-info">WARM</span>`
          : kind === "direct"
            ? `<span class="badge badge-warn">DIRECT</span>`
            : `<span class="badge badge-muted">CI</span>`;
      const endTs = endsAt(l);
      const ttl = l.phase === "finished" ? "-" : endTs ? fmtDur(endTs - now) : "pending";
      const detail = l.issue || l.failure || l.outcome || (l.client ? `client:${l.client}` : l.key);
      const cancelBtn = l.phase !== "finished" && !l.cancelled
        ? `<button class="btn btn-danger btn-sm" data-cancel-lease="${esc(l.id)}" type="button">Cancel</button>`
        : "";

      return `
        <tr data-inspect-lease="${esc(l.id)}">
          <td class="mono col-nowrap">${esc(l.id.slice(0, 8))}</td>
          <td class="col-nowrap">${kindBadge}</td>
          <td class="col-nowrap"><strong>${esc(l.profile.id)}</strong></td>
          <td class="mono col-nowrap">${esc(l.host ? l.host.id : "-")}</td>
          <td class="col-nowrap">${phaseBadge(l.phase, l.cancelled)}</td>
          <td class="mono col-num">${esc(l.profile.priority ?? 50)}</td>
          <td class="mono col-num">${esc(ttl)}</td>
          <td class="col-detail" title="${esc(detail)}">${esc(detail)}</td>
          <td class="col-actions col-nowrap">${cancelBtn}</td>
        </tr>`;
    }).join("");
  }

  function renderAlerts(snap) {
    const r = snap.health;
    const panel = $("#alerts-panel");
    $("#alerts-summary").textContent = r.alerts.length === 0
      ? "All operational checks passing"
      : `${r.alerts.length} active alert${r.alerts.length === 1 ? "" : "s"}`;

    const leaseIds = new Set((snap.leases || []).map((l) => l.id));
    if (r.alerts.length === 0) {
      panel.innerHTML = `<div class="empty-state"><strong>No active operational alerts</strong>Controller heartbeat, host reachability, cleanup pipelines and queues are clear.</div>`;
    } else {
      panel.innerHTML = r.alerts.map((a) => {
        const inspectAttr = leaseIds.has(a.target) ? ` data-inspect-lease="${esc(a.target)}"` : "";
        const clickCls = inspectAttr ? " is-clickable" : "";
        const hint = inspectAttr ? " · click to inspect" : "";
        return `
        <div class="alert-row${clickCls}"${inspectAttr}>
          <div>
            <div class="alert-code">${esc(a.code)}</div>
            <div class="alert-target">target: ${esc(a.target)}${hint}</div>
          </div>
          <span class="badge badge-err">Active</span>
        </div>`;
      }).join("");
    }

    const tbody = $("#timings-tbody");
    const entries = Object.entries(r.timings || {});
    tbody.innerHTML = entries.map(([stage, t]) => `
      <tr>
        <td class="mono">${esc(stage)}</td>
        <td class="mono col-num">${t.count}</td>
        <td class="mono col-num">${t.count ? fmtDur(t.p50_seconds) : "-"}</td>
        <td class="mono col-num">${t.count ? fmtDur(t.p95_seconds) : "-"}</td>
        <td class="mono col-num">${t.count ? fmtDur(t.max_seconds) : "-"}</td>
      </tr>`).join("");
  }

  function formatMetricsHtml(text) {
    if (!text) return `<span class="m-comment">(no matching metric lines)</span>`;
    return text.split("\n").map((line) => {
      if (line.startsWith("#")) {
        return `<span class="m-comment">${esc(line)}</span>`;
      }
      const m = line.match(/^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?(\s+)(.+)$/);
      if (!m) return esc(line);
      return `<span class="m-name">${esc(m[1])}</span>${m[2] ? `<span class="m-labels">${esc(m[2])}</span>` : ""}${m[3]}<span class="m-val">${esc(m[4])}</span>`;
    }).join("\n");
  }

  function renderMetrics() {
    const q = state.metricsFilter.trim().toLowerCase();
    const text = state.metricsText || "";
    const filtered = q
      ? text.split("\n").filter((line) => line.toLowerCase().includes(q)).join("\n")
      : text;
    $("#metrics-pre").innerHTML = formatMetricsHtml(filtered);
  }

  function placementSummary(lease) {
    if (!lease.placement) return "No recorded decision";
    return Object.entries(lease.placement).map(([id, candidate]) => {
      const load = candidate.projected_load;
      const score = load ? ` (${Math.round(100 * load[0] / load[1])}% projected)` : "";
      return `${id}: ${candidate.reason.replaceAll("_", " ")}${score}`;
    }).join(" · ");
  }

  const schedulingHints = {
    host_inventory_unavailable: "Check worker connectivity and credentials.",
    untracked_fleet_vm: "Reconcile the worker inventory with the ledger.",
    drained: "Check the drain before returning this worker to service.",
    quarantined: "Lift the quarantine with Resume after fixing the worker.",
    circuit_open: "Check worker failures before retrying.",
    host_label_mismatch: "Check the host labels against the profile host_selector.",
    tainted: "Add a matching toleration or remove the host taint.",
    owner_spread: "Another eligible worker is free of this owner's leases.",
    owner_limit: "This owner has reached its max_active lease limit.",
    cache_volume_busy: "Another active lease on this worker is using the same cache volume.",
    warm_claim: "Claimed a ready pre-warmed standby guest.",
    memory_backoff: "The worker refused memory. Wait for backoff or reduce the request.",
    insufficient_memory: "Review memory requests and available capacity.",
    insufficient_cpu: "Review CPU requests and available capacity.",
    no_slots: "Check running leases and pending cleanup.",
    macos_limit: "Check for another eligible Mac.",
    incompatible: "Verify the guest platform and worker backend.",
    unknown_host: "Check the profile's allowed workers.",
    image_check_failed: "Verify the guest image, marker and runner account.",
    egress_unverified: "Run husker-fleet probe and check the worker’s live egress rules before retrying.",
    boot_timed_out: "Check guest boot logs and the worker timeout.",
    image_digest_mismatch: "Verify the published bundle and its pinned digest.",
    image_manifest_invalid: "Rebuild the bundle with a supported manifest schema.",
    image_trust_denied: "Check the worker trust policy and image signature.",
    image_pull_failed: "Check registry credentials and the pinned image reference.",
    image_unavailable: "Check the worker image API and whether the image was pruned.",
    image_pull_timed_out: "Check registry speed, worker image store and pull budget.",
    demand_revalidation_pending: "Waiting for a fresh job observation.",
  };

  function decisionHistory(lease) {
    const entries = [];
    function add(at, label, details = "") {
      const stamp = at > 0 ? new Date(at * 1000).toISOString().slice(5,19).replace("T"," ") : "n/a";
      entries.push(`<li><time class="mono">${esc(stamp)}</time><div><strong>${esc(label)}</strong>${details}</div></li>`);
    }
    const decisions = lease.decisions || [];
    if (lease.enqueued_at > 0) add(lease.enqueued_at, lease.claimed_at || leaseKind(lease) === "warm" ? "Standby queued" : "Queued");
    for (const event of decisions) {
      const selected = Object.values(event.placement).some(c => c.reason === "selected");
      const groups = [[event.profile,event.placement], ...Object.entries(event.alternatives || {})];
      const details = groups.map(([profile, workers]) => {
        const lines = Object.entries(workers).map(([id,c]) => {
          const order = c.precedence ? ` (${c.precedence.replaceAll("_"," ")} took precedence)` : "";
          const median = c.median_seconds == null ? "" : ` · median ${fmtDur(c.median_seconds)}`;
          const hint = c.reason === "selected" && c.selection ? ` · ${c.selection.replaceAll("_"," ")}` : "";
          return `<div>${esc(id)} · ${esc(c.reason.replaceAll("_"," ") + order + median + hint)}</div>`;
        });
        return `${groups.length > 1 ? esc(profile) : ""}${lines.join("")}`;
      });
      add(event.at, `${selected ? "Reserved" : "Waiting"} · ${event.profile} · priority ${event.priority}`, details.join(""));
    }
    if (!decisions.length && lease.reserved_at) add(lease.reserved_at, "Reserved");
    if (lease.image_verified_at) add(lease.image_verified_at, "Image preflight passed");
    if (lease.claimed_at) add(lease.claimed_at, "Standby claimed");
    if (lease.failure) add(lease.failed_at, lease.failure.replaceAll("_"," "));
    if (lease.finished_at) add(lease.finished_at, "Finished");
    const reasons = [lease.failure, lease.issue];
    if (lease.phase === "queued" && !lease.cancelled) {
      reasons.push(...Object.values(lease.placement || {}).map(c => c.reason));
    }
    const hints = [...new Set(reasons.map(key => schedulingHints[key]).filter(Boolean))];
    const note = lease.decisions_truncated ? "Showing the last 32 decisions." : decisions.length ? "" : "No scheduling history recorded.";
    return `<h3>Scheduling history <small>UTC</small></h3>
      ${note ? `<p>${note}</p>` : ""}<ol>${entries.join("")}</ol>
      ${hints.map(hint => `<p>${esc(hint)}</p>`).join("")}`;
  }

  function conditionsSummary(lease) {
    const list = lease.conditions || [];
    return list.length
      ? list.map((c) => `${c.type}: ${c.status} (${c.reason})`).join(" · ")
      : "-";
  }

  function drawerFields(lease) {
    return [
      ["phase", "Phase", lease.phase],
      ["conditions", "Conditions", conditionsSummary(lease)],
      ["host", "Host", lease.host ? `${lease.host.id} (${lease.host.backend})` : "unplaced"],
      ["placement", "Placement", placementSummary(lease)],
      ["key", "Key", lease.key],
      ["client", "Client", lease.client || "-"],
      ["resources", "Resources", `${lease.profile.cpus} vCPU · ${lease.profile.memory_mib} MiB`],
      ["lifetime", "Lifetime", fmtDur(lease.profile.lifetime_secs)],
      ["vm_id", "VM ID", lease.vm_id || "-"],
      ["outcome", "Outcome", lease.outcome || "-"],
      ["failure", "Failure", lease.failure || "-"],
      ["issue", "Issue", lease.issue || "-"],
    ];
  }

  function openDrawer(leaseId) {
    const isSame = state.selectedLeaseId === leaseId && $("#lease-drawer").classList.contains("is-open");
    state.selectedLeaseId = leaseId;
    const lease = (state.snapshot?.leases || []).find((l) => l.id === leaseId);
    if (!lease) {
      if (isSame) {
        const notice = $("#drawer-gone");
        if (notice) notice.hidden = false;
      }
      return;
    }
    $("#drawer-title").textContent = `${lease.profile.id} (${leaseKind(lease)})`;
    $("#drawer-phase").innerHTML = phaseBadge(lease.phase, lease.cancelled);
    $("#drawer-id").textContent = lease.id;
    const fields = drawerFields(lease);
    const canCancel = lease.phase !== "finished" && !lease.cancelled;

    // Patch in-place when already open for the same lease so `<details>` open
    // state and keyboard focus are preserved across live SSE ticks.
    if (isSame && $("#drawer-kv")) {
      const notice = $("#drawer-gone");
      if (notice) notice.hidden = true;
      for (const [key, , val] of fields) {
        const el = $(`[data-kv="${key}"]`);
        if (el) el.textContent = String(val);
      }
      const btn = $("#drawer-cancel-btn");
      if (btn) btn.hidden = !canCancel;
      $("#drawer-history").innerHTML = decisionHistory(lease);
      const raw = $("#drawer-raw");
      if (raw) raw.textContent = JSON.stringify(lease, null, 2);
      return;
    }

    $("#drawer-body").innerHTML = `
      <div class="badge badge-warn" id="drawer-gone" hidden>Lease is no longer in the live window</div>
      <section id="drawer-history">${decisionHistory(lease)}</section>
      <div class="kv-grid" id="drawer-kv">
        ${fields.map(([k, label, v]) => `<div class="kv-k">${esc(label)}</div><div class="kv-v mono" data-kv="${esc(k)}">${esc(v)}</div>`).join("")}
      </div>
      <button class="btn btn-danger" id="drawer-cancel-btn" data-cancel-lease="${esc(lease.id)}" type="button" ${canCancel ? "" : "hidden"}>Cancel Lease</button>
      <details>
        <summary style="cursor:pointer;color:var(--ink-muted);font-size:12.5px;">Raw ledger record</summary>
        <pre class="metrics-pre" id="drawer-raw" style="margin-top:8px;">${esc(JSON.stringify(lease, null, 2))}</pre>
      </details>`;
    $("#lease-drawer").classList.add("is-open");
    $("#lease-drawer").setAttribute("aria-hidden", "false");
    $("#drawer-backdrop")?.classList.add("is-open");
    $("#drawer-backdrop")?.setAttribute("aria-hidden", "false");
  }

  function closeDrawer() {
    state.selectedLeaseId = null;
    $("#lease-drawer").classList.remove("is-open");
    $("#lease-drawer").setAttribute("aria-hidden", "true");
    $("#drawer-backdrop")?.classList.remove("is-open");
    $("#drawer-backdrop")?.setAttribute("aria-hidden", "true");
  }

  function renderAudit(snap) {
    const tbody = $("#audit-tbody");
    if (!tbody) return;
    const entries = [...(snap.audit || [])].reverse();
    const summary = $("#audit-summary");
    if (entries.length === 0) {
      summary.textContent = "No audited mutations yet";
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">API, CLI, UI and TUI mutations appear here in the ledger audit log.</td></tr>`;
      return;
    }
    summary.textContent = `${entries.length} recent entries · newest first`;
    const core = new Set(["audit", "at", "actor", "client", "result", "profile", "key", "lease", "sandbox", "host"]);
    tbody.innerHTML = entries.map((entry) => {
      const stamp = entry.at > 0 ? new Date(entry.at * 1000).toISOString().slice(5, 19).replace("T", " ") : "n/a";
      const target = entry.sandbox || entry.lease || entry.host || entry.profile || "-";
      const detail = Object.entries(entry)
        .filter(([key]) => !core.has(key))
        .map(([key, value]) => `${key}=${typeof value === "string" ? value : JSON.stringify(value)}`)
        .join(" ");
      return `<tr>
        <td class="mono col-nowrap">${esc(stamp)}</td>
        <td class="col-nowrap"><strong>${esc(entry.audit || "-")}</strong></td>
        <td class="col-nowrap">${esc(entry.actor || entry.client || "-")}</td>
        <td class="mono col-nowrap">${esc(target)}</td>
        <td class="col-nowrap">${esc(entry.result || "ok")}</td>
        <td class="col-detail" title="${esc(detail)}">${esc(detail || "-")}</td>
      </tr>`;
    }).join("");
  }

  function renderAll() {
    if (!state.snapshot) return;
    renderTopbar(state.snapshot);
    renderRack(state.snapshot);
    renderSwimlanes(state.snapshot);
    renderLeases(state.snapshot);
    renderAlerts(state.snapshot);
    renderAudit(state.snapshot);
    if (state.selectedLeaseId) openDrawer(state.selectedLeaseId);
  }

  let authPrompted = false;
  let authCancelled = false;

  async function authenticatePrompt() {
    if (authPrompted || authCancelled) return false;
    authPrompted = true;
    const token = window.prompt("Mission Control requires HUSKER_FLEET_UI_TOKEN:");
    authPrompted = false;
    if (!token) {
      authCancelled = true;
      if (eventSource) {
        eventSource.close();
        eventSource = null;
      }
      const dot = $("#stream-dot");
      const label = $("#stream-label");
      if (dot) dot.className = "pulse-dot is-down";
      if (label) label.textContent = "Auth required (click Refresh)";
      return false;
    }
    let res = await fetch("/api/auth", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Husker-UI": "1",
        "X-Husker-CSRF": csrfToken,
      },
      body: JSON.stringify({ token }),
    });
    if (res.status === 403 && await refreshCsrfToken()) {
      res = await fetch("/api/auth", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Husker-UI": "1",
          "X-Husker-CSRF": csrfToken,
        },
        body: JSON.stringify({ token }),
      });
    }
    if (res.ok) {
      toast("Authenticated");
      return true;
    }
    toast("Invalid UI token");
    return false;
  }

  async function fetchSnapshot() {
    const res = await fetch("/api/snapshot");
    if (res.status === 401) {
      if (await authenticatePrompt()) {
        await fetchSnapshot();
        connectStream();
      }
      return;
    }
    if (!res.ok) return;
    state.snapshot = await res.json();
    renderAll();
  }

  const planning = {range: "7d", group: "hosts", data: null, request: null};
  const causes = {
    memory: "Memory", slots: "Slots", cpu: "CPU", macos_limit: "macOS limit",
    multiple: "Several limits", unexplained: "Unexplained",
  };

  function renderHistoryTable() {
    const data = planning.data;
    const group = planning.group;
    $("#history-name").textContent = $("#history-group .is-active").textContent;
    $("#history-rows").innerHTML = data[group].map(row => {
      const q = row.queue;
      const share = 100 * row.busy_seconds / (data.observed_at - data.since);
      const worker = group === "hosts" && q;
      const name = worker
        ? `<button type="button" class="history-pick" data-worker="${esc(row.name)}">${esc(row.name)}</button>`
        : esc(row.name);
      return `<tr>
        <td>${name}</td>
        <td><div class="history-share"><meter min="0" max="100" value="${share}" aria-label="Busy percentage"></meter>${share.toFixed(1)}%</div></td>
        <td class="col-num">${(row.cpu_seconds / 3600).toFixed(1)}</td>
        <td class="col-num">${(row.memory_mib_seconds / 3686400).toFixed(1)}</td>
        <td class="col-num">${q?.count ?? 0}</td>
        <td class="col-num">${fmtDur(q?.p50_seconds)}</td>
        <td class="col-num">${fmtDur(q?.p95_seconds)}</td>
        <td class="col-num">${fmtDur(q?.sum_seconds)}</td>
      </tr>`;
    }).join("");
  }

  function renderWorker() {
    const row = planning.data.hosts.find(r => r.name === $("#history-host").value);
    $("#history-detail").hidden = !row?.queue;
    $("#history-result").textContent = "";
    if (!row?.queue) return;
    const sum = row.queue.sum_seconds;
    const bars = Object.entries(row.wait).filter(([,n]) => n > 0).sort((a,b) => b[1] - a[1])
      .map(([key,n]) => `<div class="cause-row">
        <span>${esc(causes[key])}</span>
        <div class="cause-track"><div class="cause-fill cause-${key}" style="width:${100*n/sum}%"></div></div>
        <span>${fmtDur(n)}</span>
      </div>`).join("");
    $("#history-wait").innerHTML = `
      <p>${fmtDur(sum)} total wait across ${row.queue.count} reservations</p>
      ${bars || "<p>No queue delay recorded.</p>"}
      <p>${esc(row.recommendation || "")}</p>`;
  }

  async function fetchHistory(simulate = false) {
    planning.request?.abort();
    const request = new AbortController();
    planning.request = request;
    const params = new URLSearchParams({since: planning.range});
    const picker = $("#history-host");
    const result = $("#history-result");
    const status = $("#history-status");
    const content = $("#history-content");
    if (simulate) {
      params.set("host", picker.value);
      params.set("add_memory", $("#history-memory").value);
      result.textContent = "Replaying reservations…";
    } else {
      content.hidden = true;
      status.textContent = "Reading reservation history…";
    }
    try {
      const res = await fetch(`/api/insights?${params}`, {signal:request.signal, cache:"no-store"});
      if (!res.ok) {
        const target = simulate ? result : status;
        target.textContent = res.status === 422 ? "No samples for this worker. Refresh the history."
          : "History unavailable. Check access and refresh.";
        return;
      }
      const data = await res.json();
      if (request.signal.aborted) return;
      planning.data = data;
      const q = data.total.queue;
      const stats = q ? `${q.count} measured · p50 ${fmtDur(q.p50_seconds)} · p95 ${fmtDur(q.p95_seconds)}`
        : "No measured waits in this window";
      status.textContent = `${stats} · ${data.pending} pending · ${data.unreserved} unreserved · ${data.incomplete} incomplete · ${new Date(data.observed_at * 1000).toISOString().slice(11,19)} UTC`;
      content.hidden = data.hosts.length === 0;
      const chosen = picker.value;
      const available = data.hosts.filter(r => r.queue);
      picker.replaceChildren(...available.map(r => new Option(r.name, r.name)));
      if (available.some(r => r.name === chosen)) picker.value = chosen;
      renderWorker();
      renderHistoryTable();
      if (data.simulation) {
        const s = data.simulation;
        result.innerHTML = `<strong>${fmtDur(s.saved_seconds)} less total wait</strong>
          <span>${s.earlier_reservations} of ${s.observed.count} could start earlier</span>
          <span>p95 wait &nbsp; ${fmtDur(s.observed.p95_seconds)} → ${fmtDur(s.estimated.p95_seconds)}</span>`;
      }
    } catch (error) {
      if (!request.signal.aborted) {
        const target = simulate ? result : status;
        target.textContent = "Could not load capacity history. Refresh to retry.";
      }
    }
  }

  function chooseHistoryWorker() {
    planning.request?.abort();
    renderWorker();
  }

  $("#history-host").addEventListener("change", chooseHistoryWorker);
  $("#history-rows").addEventListener("click", event => {
    const button = event.target.closest("[data-worker]");
    if (!button) return;
    $("#history-host").value = button.dataset.worker;
    chooseHistoryWorker();
    $("#history-host").focus();
    $("#history-detail").scrollIntoView({block:"nearest"});
  });
  $("#memory-model").addEventListener("submit", event => {
    event.preventDefault();
    fetchHistory(true);
  });
  $("#history-memory").addEventListener("input", () => {
    planning.request?.abort();
    $("#history-result").textContent = "";
  });
  for (const key of ["range","group"]) {
    $$(`#view-planning [data-${key}]`).forEach(btn => btn.addEventListener("click", () => {
      planning[key] = btn.dataset[key];
      for (const sibling of btn.parentElement.children) {
        sibling.classList.toggle("is-active", sibling === btn);
        sibling.setAttribute("aria-pressed", String(sibling === btn));
      }
      if (key === "range") fetchHistory();
      else renderHistoryTable();
    }));
  }

  async function fetchMetrics() {
    const res = await fetch("/metrics");
    if (!res.ok) return;
    state.metricsText = await res.text();
    renderMetrics();
  }

  let eventSource = null;

  function connectStream() {
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
    const dot = $("#stream-dot");
    const label = $("#stream-label");
    const es = new EventSource("/api/events");
    eventSource = es;
    let authCheckTimer = null;
    es.onopen = () => {
      if (authCheckTimer) {
        clearTimeout(authCheckTimer);
        authCheckTimer = null;
      }
      dot.className = "pulse-dot is-live";
      label.textContent = "Live stream";
      // Refresh CSRF token on reconnect in case the UI server restarted.
      refreshCsrfToken();
    };
    es.onmessage = (ev) => {
      try {
        state.snapshot = JSON.parse(ev.data);
        renderAll();
      } catch (_) {}
    };
    es.onerror = () => {
      dot.className = "pulse-dot is-down";
      label.textContent = "Reconnecting…";
      // EventSource does not auto-retry after non-200 responses (e.g. 401 after
      // token rotation or 503 too_many_streams): probe /api/snapshot and reopen
      // the stream if EventSource transitioned to CLOSED.
      if (!authCheckTimer && !authCancelled) {
        authCheckTimer = setTimeout(async () => {
          authCheckTimer = null;
          try {
            await fetchSnapshot();
          } catch (_) {
            // Network/probe error: still attempt to reopen the closed stream.
          }
          if (!authCancelled && eventSource === es && es.readyState === EventSource.CLOSED) {
            connectStream();
          }
        }, 2000);
      }
    };
  }

  function updateClock() {
    const d = new Date();
    $("#utc-clock").textContent = d.toISOString().slice(11, 19) + " UTC";
  }

  // Navigation
  $$(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.view = btn.dataset.view;
      $$(".nav-item").forEach((b) => b.classList.toggle("is-active", b === btn));
      $$(".view").forEach((v) => v.classList.toggle("is-active", v.id === `view-${state.view}`));
      if (state.view === "metrics") fetchMetrics();
      if (state.view === "planning") fetchHistory();
    });
  });

  // Theme toggle
  $("#theme-toggle").addEventListener("click", () => {
    const root = document.documentElement;
    const next = root.dataset.theme === "night" ? "daylight" : "night";
    root.dataset.theme = next;
    localStorage.setItem("husker-fleet-theme", next);
    $("#theme-label").textContent = next === "night" ? "Daylight" : "Night Ops";
  });

  const savedTheme = localStorage.getItem("husker-fleet-theme");
  if (savedTheme === "night") {
    document.documentElement.dataset.theme = "night";
    $("#theme-label").textContent = "Daylight";
  }

  // Filters & search
  $$("#lease-filters .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.filter = btn.dataset.filter;
      $$("#lease-filters .seg-btn").forEach((b) => b.classList.toggle("is-active", b === btn));
      if (state.snapshot) renderLeases(state.snapshot);
    });
  });

  $("#lease-search").addEventListener("input", (e) => {
    state.search = e.target.value;
    if (state.snapshot) renderLeases(state.snapshot);
  });

  $("#metrics-filter").addEventListener("input", (e) => {
    state.metricsFilter = e.target.value;
    renderMetrics();
  });

  $("#copy-metrics-btn").addEventListener("click", async () => {
    await navigator.clipboard.writeText(state.metricsText);
    toast("Copied Prometheus metrics");
  });

  $("#refresh-btn").addEventListener("click", () => {
    authCancelled = false;
    fetchSnapshot();
    if (!eventSource) connectStream();
    if (state.view === "metrics") fetchMetrics();
    if (state.view === "planning") fetchHistory();
  });

  $("#drawer-close").addEventListener("click", closeDrawer);
  $("#drawer-backdrop")?.addEventListener("click", closeDrawer);

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeDrawer();
  });

  // Delegated actions
  document.addEventListener("click", (e) => {
    const drain = e.target.closest("[data-host-drain]");
    if (drain) {
      e.stopPropagation();
      const host = drain.dataset.hostDrain;
      postAction(`/api/hosts/${encodeURIComponent(host)}/drain`, `Drained host ${host}`);
      return;
    }
    const resume = e.target.closest("[data-host-resume]");
    if (resume) {
      e.stopPropagation();
      const host = resume.dataset.hostResume;
      postAction(`/api/hosts/${encodeURIComponent(host)}/resume`, `Resumed host ${host}`);
      return;
    }
    const cancel = e.target.closest("[data-cancel-lease]");
    if (cancel) {
      e.stopPropagation();
      const id = cancel.dataset.cancelLease;
      if (!window.confirm(`Cancel lease ${id.slice(0, 8)}? Its guest VM will be destroyed.`)) {
        return;
      }
      postAction(`/api/leases/${encodeURIComponent(id)}/cancel`, `Cancellation requested for ${id.slice(0, 8)}`);
      return;
    }
    const inspect = e.target.closest("[data-inspect-lease]");
    if (inspect) {
      openDrawer(inspect.dataset.inspectLease);
    }
  });

  updateClock();
  setInterval(updateClock, 1000);
  fetchSnapshot();
  connectStream();
})();
