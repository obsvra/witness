/* Witness Local Web UI — Zero-Dependency Frontend */
"use strict";

const EXAMPLES = {
  shipping:
    "Compute a tiered shipping fee: free for orders >= 100 dollars, flat 10 dollars under 100 dollars.",
  split:
    "Split a payment of N cents evenly across k recipients so no money is lost and no one is shorted.",
  order:
    "Transition an OrderState (Pending, Paid, Cancelled) given amountPaid and orderTotal: Cancelled stays Cancelled, Paid stays Paid, and Pending becomes Paid once amountPaid >= orderTotal.",
};

function _consumeOwnerTokenFromUrl() {
  const params = new URLSearchParams(window.location.search);
  const tok = params.get("token");
  if (tok && tok.trim()) {
    sessionStorage.setItem("witness-owner-token", tok.trim());
    params.delete("token");
    const qs = params.toString();
    const cleanUrl = window.location.pathname + (qs ? `?${qs}` : "") + window.location.hash;
    window.history.replaceState(null, "", cleanUrl);
  }
  return sessionStorage.getItem("witness-owner-token") || null;
}

const state = {
  activeSessionId: null,
  activeSessionStatus: null,
  activeSessionUpdatedAt: null,
  lastPolledStatus: null,
  refreshingViews: false,
  refreshQueued: false,
  refreshSeq: 0,
  pollTimer: null,
  pollToken: 0,
  batchPollTimer: null,
  pendingKey: null,
  decisions: {}, // index -> { finding_id, verdict: 'accept'|'reject'|'defer'|null, note: string }
  ambiguityAnswers: {},
  lastRepoMarkdown: null,
  inspectorContent: "",
  triageResult: null,
  ownerToken: _consumeOwnerTokenFromUrl(),
  reviewToken: new URLSearchParams(window.location.search).get("review_token") || null,
  scopedContext: null,
  actor: localStorage.getItem("witness-reviewer-actor") || "",
  shareBatchId: null,
  shareBatchName: null,
};

const STATUS_META = {
  queued: ["QUEUED", "neutral"],
  running: ["RUNNING", "info"],
  drafting: ["DRAFTING", "info"],
  ready_for_critique: ["DRAFT READY", "info"],
  critiquing: ["CRITIQUING", "info"],
  batch_waiting: ["CLOUD BATCH", "info"],
  awaiting_ambiguities: ["CLARIFY", "warn"],
  awaiting_confirmation: ["YOUR REVIEW", "warn"],
  awaiting_ratification: ["RATIFY LOCK", "warn"],
  conflict_resolution: ["CONFLICT", "danger"],
  locked: ["LOCKED", "info"],
  proving: ["PROVING", "info"],
  completed: ["VERIFIED", "verified"],
  failed: ["FAILED", "danger"],
  cancelled: ["CANCELLED", "neutral"],
};

function formatStatusPill(status, overrideLabel = null) {
  const [defaultLabel, cls] = STATUS_META[status] || [status || "UNKNOWN", "neutral"];
  const label = overrideLabel || defaultLabel;
  return `<span class="status-pill ${esc(cls)}">${esc(label)}</span>`;
}

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (state.reviewToken) {
    headers["X-Witness-Review-Token"] = state.reviewToken;
  } else if (state.ownerToken) {
    headers["X-Witness-Owner-Token"] = state.ownerToken;
  }
  const res = await fetch(path, {
    ...options,
    headers,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

/* -------------------------------------------------------------------------
 * Navigation & Health
 * ------------------------------------------------------------------------- */
function switchTab(tabName) {
  $$(".tab").forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  $$(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });
  if (tabName === "repo") {
    loadRepoDashboard();
  }
  if (tabName === "batch") {
    refreshAllViews();
  }
}

async function loadHealth() {
  try {
    const info = await api("/api/health");
    const badge = $("#health-badge");
    if (info.dafny_available) {
      badge.textContent = "Dafny Verifier Ready";
      badge.className = "status-pill verified";
    } else {
      badge.textContent = "Dafny Missing (run install-toolchain.sh)";
      badge.className = "status-pill warn";
    }
  } catch {
    const badge = $("#health-badge");
    badge.textContent = "Server Offline";
    badge.className = "status-pill danger";
  }
}

/* -------------------------------------------------------------------------
 * Code / Artifact Inspector Drawer
 * ------------------------------------------------------------------------- */
async function openInspector(relPath) {
  try {
    const data = await api(`/api/file?path=${encodeURIComponent(relPath)}`);
    state.inspectorContent = data.content || "";
    const lines = state.inspectorContent.split("\n").length;
    $("#inspector-title").textContent = data.path;
    $("#inspector-meta").textContent = `${lines} line(s)`;
    $("#inspector-code").textContent = state.inspectorContent;
    $("#inspector-backdrop").classList.remove("hidden");
    $("#inspector-drawer").classList.remove("hidden");
  } catch (err) {
    alert(`Could not open ${relPath}: ${err.message}`);
  }
}

function closeInspector() {
  $("#inspector-backdrop").classList.add("hidden");
  $("#inspector-drawer").classList.add("hidden");
}

/* -------------------------------------------------------------------------
 * Adversarial Interview Workspace
 * ------------------------------------------------------------------------- */
async function startInterview() {
  const requirement = $("#requirement-input").value.trim();
  const errEl = $("#composer-error");
  errEl.textContent = "";
  if (!requirement) {
    errEl.textContent = "Enter a plain-English requirement first.";
    return;
  }

  const buildTargets = [];
  if ($("#opt-target-py").checked) buildTargets.push("py");
  if ($("#opt-target-ts").checked) buildTargets.push("ts");
  if ($("#opt-target-rs") && $("#opt-target-rs").checked) buildTargets.push("rs");
  if ($("#opt-target-go") && $("#opt-target-go").checked) buildTargets.push("go");
  if ($("#opt-target-cs") && $("#opt-target-cs").checked) buildTargets.push("cs");
  if ($("#opt-target-java") && $("#opt-target-java").checked) buildTargets.push("java");

  const payload = {
    requirement,
    critique_mode: $("#opt-critique-mode").value,
    max_rounds: Number($("#opt-max-rounds").value),
    two_step: $("#opt-two-step").checked,
    export_tests: $("#opt-export-tests").checked,
    build_targets: buildTargets,
  };

  $("#start-interview-btn").disabled = true;
  try {
    const session = await api("/api/sessions", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    state.activeSessionId = session.id;
    state.activeSessionStatus = null;
    state.activeSessionUpdatedAt = null;
    state.pendingKey = null;
    state.decisions = {};
    state.ambiguityAnswers = {};
    renderSession(session);
    startPolling(session.id);
    refreshAllViews();
  } catch (err) {
    errEl.textContent = err.message;
    $("#start-interview-btn").disabled = false;
  }
}

function startPolling(sessionId) {
  stopPolling();
  state.lastPolledStatus = null;
  const token = ++state.pollToken;

  const scheduleNext = () => {
    if (token !== state.pollToken || state.activeSessionId !== sessionId) return;
    state.pollTimer = setTimeout(poll, 700);
  };

  const poll = async () => {
    state.pollTimer = null;
    if (token !== state.pollToken || state.activeSessionId !== sessionId) return;
    try {
      const actorSuffix = !state.reviewToken && state.actor ? `?actor=${encodeURIComponent(state.actor)}` : "";
      const session = await api(`/api/sessions/${sessionId}${actorSuffix}`);
      if (token !== state.pollToken || state.activeSessionId !== sessionId) return;
      const statusChanged = state.lastPolledStatus !== session.status;
      state.lastPolledStatus = session.status;
      renderSession(session);
      const parked = [
        "completed",
        "failed",
        "cancelled",
        "awaiting_ambiguities",
        "awaiting_confirmation",
        "awaiting_ratification",
        "conflict_resolution",
      ].includes(session.status);
      if (statusChanged || parked) {
        refreshAllViews();
      }
      if (parked) {
        stopPolling();
        $("#start-interview-btn").disabled = false;
        if (session.status === "completed" && !state.reviewToken) {
          loadRepoDashboard();
        }
        return;
      }
      scheduleNext();
    } catch {
      stopPolling();
      $("#start-interview-btn").disabled = false;
    }
  };
  poll();
}

function stopPolling() {
  state.pollToken += 1;
  if (state.pollTimer) {
    clearTimeout(state.pollTimer);
    state.pollTimer = null;
  }
}

function updateStepper(session) {
  const steps = $$("#pipeline-stepper .step");
  const status = session.status;
  const hasContract = Boolean(session.contract_summary);
  let activeIdx = 0;
  if (status === "completed") activeIdx = 4;
  else if (status === "proving" || status === "locked") activeIdx = 3;
  else if (
    status === "failed" &&
    (session.failure_status === "proof_failed" || Boolean(session.lock_path))
  ) {
    activeIdx = 3;
  } else if (
    status === "awaiting_confirmation" ||
    status === "awaiting_ratification" ||
    status === "awaiting_ambiguities" ||
    status === "conflict_resolution"
  ) {
    activeIdx = 2;
  } else if (status === "queued" || status === "drafting") {
    activeIdx = 0;
  } else if (status === "critiquing" || status === "ready_for_critique" || status === "batch_waiting" || hasContract) {
    activeIdx = 1;
  } else {
    activeIdx = 0;
  }

  steps.forEach((el, idx) => {
    el.classList.remove("active", "done", "failed");
    if (idx < activeIdx) el.classList.add("done");
    else if (idx === activeIdx) {
      if (status === "failed") el.classList.add("failed");
      else if (status !== "cancelled") el.classList.add("active");
    }
  });
}

function syncSessionChipsInDom(sessionId, status) {
  if (!sessionId || !status) return;
  const escapedId = CSS.escape(String(sessionId));
  const pillHtml = formatStatusPill(status);
  const rowPill = document.querySelector(`.session-row[data-sid="${escapedId}"] .status-pill`);
  if (rowPill) rowPill.outerHTML = pillHtml;
  const batchPill = document.querySelector(`tr[data-session-row="${escapedId}"] .status-pill`);
  if (batchPill) batchPill.outerHTML = pillHtml;
}

function renderSession(session) {
  if (
    state.activeSessionId === session.id &&
    typeof session.updated_at === "number" &&
    typeof state.activeSessionUpdatedAt === "number" &&
    session.updated_at < state.activeSessionUpdatedAt
  ) {
    return;
  }
  syncSessionChipsInDom(session.id, session.status);
  if (state.activeSessionId === session.id || !state.activeSessionId) {
    state.activeSessionStatus = session.status;
    state.activeSessionUpdatedAt = session.updated_at ?? null;
  }
  $("#session-stage-card").classList.remove("hidden");
  const terminal = ["completed", "failed", "cancelled"].includes(session.status);
  $("#cancel-session-btn").classList.toggle("hidden", terminal);
  $("#retry-session-btn").classList.toggle("hidden", session.status !== "failed");
  $("#start-interview-btn").disabled = !terminal && session.batch_id == null;

  const badge = $("#session-status-badge");
  const [label, cls] = STATUS_META[session.status] || [session.status, "neutral"];
  badge.textContent = label;
  badge.className = `status-pill ${cls}`;

  const contract = session.contract_summary;
  $("#session-method-title").textContent = contract
    ? contract.signature
    : session.label || "Synthesizing formal contract…";

  const reqEl = $("#session-requirement-text");
  if (reqEl) {
    if (session.requirement) {
      reqEl.textContent = session.requirement;
      reqEl.classList.remove("hidden");
    } else {
      reqEl.classList.add("hidden");
    }
  }

  $("#session-stage-message").textContent = session.stage_message || "";
  $("#session-round-pill").textContent = `Round ${Math.max(1, session.current_round)} / ${session.max_rounds}`;
  $("#session-elapsed").textContent = `${session.elapsed_seconds.toFixed(1)}s`;

  updateStepper(session);

  // Collapsible formal contract drawer
  const drawer = $("#contract-details");
  if (contract && contract.raw_dfy) {
    drawer.classList.remove("hidden");
    $("#contract-meta-pill").textContent = `${contract.requires_count} requires · ${contract.ensures_count} ensures`;
    $("#contract-raw-dfy").textContent = contract.raw_dfy;
  } else {
    drawer.classList.add("hidden");
  }

  // Event log
  const logEl = $("#event-log");
  if (session.events && session.events.length) {
    logEl.innerHTML = session.events
      .map(
        (ev) => `
        <div class="event-item ${esc(ev.kind)}">
          <span class="mono muted">${ev.elapsed.toFixed(1)}s</span>
          <span>${esc(ev.message)}</span>
        </div>`
      )
      .join("");
    logEl.scrollTop = logEl.scrollHeight;
  }

  // Ambiguities panel
  const ambPanel = $("#ambiguities-panel");
  if (session.status === "awaiting_ambiguities" && session.pending_ambiguities.length) {
    ambPanel.classList.remove("hidden");
    const ambKey = `amb:${session.id}:${session.pending_ambiguities.map((q) => q.question_id).join(",")}`;
    if (state.pendingKey !== ambKey) {
      state.pendingKey = ambKey;
      state.ambiguityAnswers = {};
      renderAmbiguityCards(session.pending_ambiguities);
    }
  } else {
    ambPanel.classList.add("hidden");
  }

  // Findings confirmation panel
  const findPanel = $("#findings-panel");
  if (session.status === "awaiting_confirmation" && session.pending_findings.length) {
    findPanel.classList.remove("hidden");
    const fKey = `find:${session.id}:r${session.current_round}:${session.pending_findings.length}:${state.actor || ""}`;
    if (state.pendingKey !== fKey) {
      state.pendingKey = fKey;
      state.decisions = {};
      renderFindingCards(session.pending_findings);
    }
  } else {
    findPanel.classList.add("hidden");
  }

  // Conflict resolution panel
  const confPanel = $("#conflict-panel");
  if (confPanel) {
    if (session.status === "conflict_resolution" && (session.conflicts || []).length) {
      confPanel.classList.remove("hidden");
      renderConflictCards(session);
    } else {
      confPanel.classList.add("hidden");
    }
  }

  // Explicit ratification panel (zero-finding rounds)
  const ratPanel = $("#ratification-panel");
  if (ratPanel) {
    if (session.status === "awaiting_ratification") {
      ratPanel.classList.remove("hidden");
      $("#ratification-summary").textContent =
        (contract && (contract.raw_dfy || contract.signature)) || session.requirement;
    } else {
      ratPanel.classList.add("hidden");
    }
  }

  // Round history
  const histPanel = $("#history-panel");
  if (session.round_history && session.round_history.length) {
    histPanel.classList.remove("hidden");
    $("#history-list").innerHTML = session.round_history
      .map(
        (r) => `
        <div class="history-round">
          <div class="stage-title-row">
            <strong>Round ${r.round}</strong>
            <span class="badge">${r.accepted_count} accepted · ${r.rejected_count} rejected</span>
          </div>
          ${r.items
            .map(
              (it) => `
              <div class="history-item">
                <span class="status-pill ${it.accepted ? "verified" : "danger"}">${it.accepted ? "Accepted" : "Rejected"}</span>
                <span class="mono small"> ${esc(it.headline)}</span>
                ${it.note ? `<div class="muted small">Note: “${esc(it.note)}”</div>` : ""}
              </div>`
            )
            .join("")}
        </div>`
      )
      .join("");
  } else {
    histPanel.classList.add("hidden");
  }

  // Result panel
  const resPanel = $("#result-panel");
  if (session.status === "completed" && session.result) {
    resPanel.classList.remove("hidden");
    const r = session.result;
    $("#result-method-name").textContent = `${r.method_name} — Mathematically Proven`;
    $("#result-summary-line").textContent = `Confirmed in ${r.rounds} round(s) (${r.accepted_count} example(s) accepted), verified in ${r.attempts} proof attempt(s).`;
    $("#result-lock-hash").textContent = `sha256:${String(r.lock_hash || "").slice(0, 16)}`;

    const exportsEl = $("#result-exports");
    exportsEl.innerHTML = (r.exports || [])
      .map(
        (ex) => `
        <div class="export-box">
          <div class="export-box-title">
            <span>${esc(ex.target.toUpperCase())} Export</span>
            <button type="button" class="link-btn" data-inspect="${esc(ex.wrapper_path)}">Inspect</button>
          </div>
          <pre class="code-block">${esc(ex.import_snippet || ex.wrapper_path)}</pre>
        </div>`
      )
      .join("");

    const artifacts = [
      ["Verified Proof (.dfy)", r.dfy_path],
      ["Locked Spec (.json)", r.lock_path],
      r.test_path ? ["Boundary Tests (.dfy)", r.test_path] : null,
      ...(r.exports || []).flatMap((ex) => [
        ex.wrapper_path ? [`${ex.target.toUpperCase()} Wrapper`, ex.wrapper_path] : null,
        ex.types_path ? ["TypeScript Types (.d.ts)", ex.types_path] : null,
      ]),
    ].filter(Boolean);

    $("#result-artifacts").innerHTML = artifacts
      .map(
        ([lbl, path]) =>
          `<button type="button" class="btn btn-ghost btn-sm" data-inspect="${esc(path)}">${esc(lbl)}</button>`
      )
      .join("");
  } else {
    resPanel.classList.add("hidden");
  }

  // Error panel
  const errPanel = $("#error-panel");
  if (session.status === "failed" && session.error) {
    errPanel.classList.remove("hidden");
    $("#error-detail").textContent = session.error;
  } else {
    errPanel.classList.add("hidden");
  }
}

function renderAmbiguityCards(questions) {
  const container = $("#ambiguities-list");
  container.innerHTML = questions
    .map((q) => {
      state.ambiguityAnswers[q.question_id] = q.default_assumption || q.options[0] || "";
      const opts = q.options
        .map(
          (opt, idx) => `
          <label class="ambiguity-option">
            <input type="radio" name="amb-${esc(q.question_id)}" value="${esc(opt)}" ${
              opt === state.ambiguityAnswers[q.question_id] || idx === 0 ? "checked" : ""
            } />
            <span>${esc(opt)}</span>
          </label>`
        )
        .join("");
      return `
        <div class="finding-card">
          <div class="finding-headline">${esc(q.question)}</div>
          <div class="ambiguity-options" data-qid="${esc(q.question_id)}">${opts}</div>
        </div>`;
    })
    .join("");

  container.querySelectorAll("input[type='radio']").forEach((radio) => {
    radio.addEventListener("change", (e) => {
      const qid = e.target.closest(".ambiguity-options").dataset.qid;
      state.ambiguityAnswers[qid] = e.target.value;
    });
  });
}

function renderFindingCards(findings) {
  const container = $("#findings-list");
  findings.forEach((f) => {
    state.decisions[f.index] = {
      finding_id: f.finding_id || null,
      verdict: f.verdict || null,
      note: f.note || "",
      pin: Boolean(f.pin),
    };
  });

  const badgeLabel = {
    symbolic: "Z3 Symbolic Attack",
    concrete: "Verified Concrete Witness",
    scope: "Scope / Assumption Check",
  };

  container.innerHTML = findings
    .map((f) => {
      const d = state.decisions[f.index];
      const cardCls =
        d.verdict === "accept"
          ? "accepted"
          : d.verdict === "reject"
          ? "rejected"
          : d.verdict === "defer"
          ? "deferred"
          : "";
      const qp = f.quorum_progress || {};
      const assigned = f.assigned_to || [];
      const priorResps = f.responses || [];
      const showMulti = assigned.length > 0 || (qp.required && qp.required > 1) || priorResps.length > 0;
      const multiMetaHtml = showMulti
        ? `<div class="finding-multi-meta">
            ${assigned.length ? `<span class="badge">Assigned: ${esc(assigned.join(", "))}</span>` : ""}
            ${qp.required ? `<span class="badge">Quorum: ${qp.accepted || 0}/${qp.required}</span>` : ""}
            ${priorResps
              .map(
                (r) =>
                  `<span class="status-pill ${r.verdict === "accept" ? "verified" : r.verdict === "reject" ? "danger" : "neutral"}">${esc(r.respondent_id)}: ${esc(r.verdict)}</span>`
              )
              .join(" ")}
          </div>`
        : "";
      const decisionQuestion = (f.presentation && f.presentation.decision_question) || f.question || "Does this behavior match your intent?";
      return `
      <div class="finding-card ${cardCls}" data-idx="${f.index}">
        <div class="finding-top">
          <div class="finding-headline">${esc(f.headline)}</div>
          <span class="badge ${esc(f.source)}">${esc(badgeLabel[f.source] || f.category)}</span>
        </div>
        <p class="finding-concern"><strong>Why Witness flagged this:</strong> ${esc(f.human_concern)}</p>
        ${multiMetaHtml}
        <div class="finding-actions">
          <strong class="finding-question">${esc(decisionQuestion)}</strong>
          <div class="toggle-pair">
            <button type="button" class="choice-btn accept ${d.verdict === "accept" ? "selected" : ""}" data-action="accept" data-idx="${f.index}">Yes — Matches Intent</button>
            <button type="button" class="choice-btn reject ${d.verdict === "reject" ? "selected" : ""}" data-action="reject" data-idx="${f.index}">No — Change Spec</button>
            <button type="button" class="choice-btn defer ${d.verdict === "defer" ? "selected" : ""}" data-action="defer" data-idx="${f.index}">Defer</button>
          </div>
        </div>
        ${
          f.output
            ? `<div class="accept-pin-wrap ${d.verdict === "accept" ? "" : "hidden"}" data-pin-wrap="${f.index}">
                <label class="checkbox-pill small">
                  <input type="checkbox" class="pin-example-check" data-idx="${f.index}" ${d.pin ? "checked" : ""} />
                  <span>Pin exact output in spec${f.output_unique === false ? " (recommended — multiple outputs allowed)" : ""}</span>
                </label>
              </div>`
            : ""
        }
        <div class="reject-note-wrap ${d.verdict === "reject" ? "" : "hidden"}" data-note-wrap="${f.index}">
          <input
            type="text"
            class="reject-note-input"
            data-idx="${f.index}"
            value="${esc(d.note)}"
            placeholder="Optional: explain what should happen instead (e.g. '$0 cart should have $0 shipping')"
          />
        </div>
      </div>`;
    })
    .join("");

  container.querySelectorAll(".choice-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.idx);
      const verdict = btn.dataset.action;
      state.decisions[idx].verdict = verdict;

      const card = container.querySelector(`.finding-card[data-idx="${idx}"]`);
      card.classList.toggle("accepted", verdict === "accept");
      card.classList.toggle("rejected", verdict === "reject");
      card.classList.toggle("deferred", verdict === "defer");
      card.querySelector(".choice-btn.accept").classList.toggle("selected", verdict === "accept");
      card.querySelector(".choice-btn.reject").classList.toggle("selected", verdict === "reject");
      const deferBtn = card.querySelector(".choice-btn.defer");
      if (deferBtn) deferBtn.classList.toggle("selected", verdict === "defer");

      const pinWrap = card.querySelector(`[data-pin-wrap="${idx}"]`);
      if (pinWrap) pinWrap.classList.toggle("hidden", verdict !== "accept");
      const noteWrap = card.querySelector(`[data-note-wrap="${idx}"]`);
      noteWrap.classList.toggle("hidden", verdict !== "reject");
      if (verdict === "reject") {
        noteWrap.querySelector("input").focus();
      }
      updateDecisionProgress(findings.length);
    });
  });

  container.querySelectorAll(".pin-example-check").forEach((chk) => {
    chk.addEventListener("change", () => {
      const idx = Number(chk.dataset.idx);
      state.decisions[idx].pin = Boolean(chk.checked);
    });
  });

  container.querySelectorAll(".reject-note-input").forEach((inp) => {
    inp.addEventListener("input", () => {
      const idx = Number(inp.dataset.idx);
      state.decisions[idx].note = inp.value;
    });
  });

  updateDecisionProgress(findings.length);
}

function updateDecisionProgress(total) {
  const vals = Object.values(state.decisions);
  const finalized = vals.filter((d) => d.verdict === "accept" || d.verdict === "reject").length;
  const touched = vals.filter((d) => d.verdict !== null).length;
  const deferred = vals.filter((d) => d.verdict === "defer").length;
  const extra = deferred ? ` · ${deferred} deferred` : "";
  $("#decision-progress").textContent = `${finalized} / ${total} reviewed${extra}`;
  $("#submit-decisions-btn").disabled = finalized < total;
  const saveBtn = $("#save-progress-btn");
  if (saveBtn) {
    saveBtn.classList.toggle("hidden", touched === 0 || finalized === total);
  }
}

function renderConflictCards(session) {
  const container = $("#conflict-list");
  if (!container) return;
  const conflicts = session.conflicts || [];
  const canResolve = session.can_resolve_conflicts !== false;
  container.innerHTML = conflicts
    .map((c) => {
      const votesHtml = (c.responses || [])
        .map((r) => {
          const pillCls = r.verdict === "accept" ? "verified" : r.verdict === "reject" ? "danger" : "neutral";
          return `
            <div class="conflict-vote-row">
              <span class="status-pill ${pillCls}">${esc(r.verdict)}</span>
              <strong class="mono">${esc(r.respondent_id)}</strong>
              <span class="badge">${esc(r.role || "reviewer")}</span>
              ${r.note ? `<span class="muted">“${esc(r.note)}”</span>` : ""}
            </div>`;
        })
        .join("");

      const actionHtml = canResolve
        ? `<div class="ratify-controls">
             <input type="text" class="reject-note-input" data-resolve-note="${esc(c.finding_id)}" placeholder="Optional arbiter rationale note" />
             <div class="toolbar-actions">
               <button type="button" class="btn btn-primary btn-sm" data-resolve-fid="${esc(c.finding_id)}" data-resolve-verdict="accept">Resolve: Accept</button>
               <button type="button" class="btn btn-ghost btn-sm" data-resolve-fid="${esc(c.finding_id)}" data-resolve-verdict="reject">Resolve: Reject (Redraft)</button>
             </div>
           </div>`
        : `<div class="muted small">Awaiting arbitration by ${esc((session.policy && session.policy.arbiter) || "owner")}.</div>`;

      return `
        <div class="conflict-card">
          <div class="finding-top">
            <div class="finding-headline">${esc(c.headline)}</div>
            <span class="status-pill danger">Disagreement</span>
          </div>
          <p class="finding-concern">${esc(c.human_concern)}</p>
          <div class="conflict-votes">${votesHtml}</div>
          ${actionHtml}
        </div>`;
    })
    .join("");

  container.querySelectorAll("[data-resolve-fid]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const fid = btn.dataset.resolveFid;
      const verdict = btn.dataset.resolveVerdict;
      const noteInp = container.querySelector(`[data-resolve-note="${fid}"]`);
      resolveConflictFinding(fid, verdict, noteInp ? noteInp.value.trim() : "");
    });
  });
}

async function resolveConflictFinding(findingId, verdict, note) {
  if (!state.activeSessionId) return;
  try {
    const body = { resolutions: [{ finding_id: findingId, verdict, note: note || null }] };
    if (!state.reviewToken && state.actor) body.actor = state.actor;
    const session = await api(`/api/sessions/${state.activeSessionId}/resolve`, {
      method: "POST",
      body: JSON.stringify(body),
    });
    state.pendingKey = null;
    renderSession(session);
    startPolling(session.id);
    refreshAllViews();
  } catch (err) {
    alert(`Conflict resolution failed: ${err.message}`);
  }
}

async function submitDecisions(allowPartial = false) {
  if (!state.activeSessionId) return;
  const entries = Object.entries(state.decisions).filter(([, val]) =>
    allowPartial ? val.verdict !== null : val.verdict === "accept" || val.verdict === "reject"
  );
  const decisions = entries.map(([idx, val]) => ({
    index: Number(idx),
    ...(val.finding_id ? { finding_id: val.finding_id } : {}),
    verdict: val.verdict,
    accepted: val.verdict === "accept",
    note: val.note || "",
    ...(val.verdict === "accept" && val.pin ? { pin: true } : {}),
  }));

  $("#submit-decisions-btn").disabled = true;
  try {
    const payload = { decisions, allow_partial: allowPartial };
    if (!state.reviewToken && state.actor) payload.actor = state.actor;
    const session = await api(`/api/sessions/${state.activeSessionId}/decisions`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (!allowPartial) {
      state.pendingKey = null;
    }
    renderSession(session);
    startPolling(session.id);
    refreshAllViews();
  } catch (err) {
    alert(`Failed to submit decisions: ${err.message}`);
    $("#submit-decisions-btn").disabled = false;
  }
}

async function submitRatification(approve) {
  if (!state.activeSessionId) return;
  const note = ($("#ratify-note-input") && $("#ratify-note-input").value.trim()) || "";
  if (!approve && !note) {
    alert("Provide a brief note describing what should change before requesting a redraft.");
    return;
  }
  try {
    const payload = { approve, note };
    if (!state.reviewToken && state.actor) payload.actor = state.actor;
    const session = await api(`/api/sessions/${state.activeSessionId}/ratify`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    state.pendingKey = null;
    renderSession(session);
    startPolling(session.id);
    refreshAllViews();
  } catch (err) {
    alert(`Failed to ratify session: ${err.message}`);
  }
}

async function retrySession() {
  if (!state.activeSessionId) return;
  try {
    const session = await api(`/api/sessions/${state.activeSessionId}/retry`, {
      method: "POST",
      body: JSON.stringify({}),
    });
    state.pendingKey = null;
    renderSession(session);
    startPolling(session.id);
    refreshAllViews();
  } catch (err) {
    alert(`Retry failed: ${err.message}`);
  }
}

async function submitAmbiguities() {
  if (!state.activeSessionId) return;
  $("#submit-ambiguities-btn").disabled = true;
  try {
    const payload = { answers: state.ambiguityAnswers };
    if (!state.reviewToken && state.actor) payload.actor = state.actor;
    const session = await api(`/api/sessions/${state.activeSessionId}/ambiguities`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    state.pendingKey = null;
    renderSession(session);
    startPolling(session.id);
    refreshAllViews();
  } catch (err) {
    alert(`Failed to submit clarifications: ${err.message}`);
  } finally {
    $("#submit-ambiguities-btn").disabled = false;
  }
}

async function cancelSession() {
  if (!state.activeSessionId) return;
  try {
    const session = await api(`/api/sessions/${state.activeSessionId}/cancel`, {
      method: "POST",
      body: JSON.stringify({}),
    });
    renderSession(session);
    stopPolling();
    refreshAllViews();
  } catch (err) {
    alert(err.message);
  }
}

async function openSessionInInterview(sid) {
  switchTab("interview");
  state.activeSessionId = sid;
  state.activeSessionStatus = null;
  state.activeSessionUpdatedAt = null;
  state.pendingKey = null;
  const actorSuffix = !state.reviewToken && state.actor ? `?actor=${encodeURIComponent(state.actor)}` : "";
  const snap = await api(`/api/sessions/${sid}${actorSuffix}`);
  renderSession(snap);
  if (!["completed", "failed", "cancelled"].includes(snap.status)) {
    startPolling(sid);
  } else {
    stopPolling();
  }
  refreshAllViews();
}

async function refreshAllViews() {
  if (state.refreshingViews) {
    state.refreshQueued = true;
    return;
  }
  state.refreshingViews = true;
  const seq = ++state.refreshSeq;
  try {
    if (state.reviewToken) {
      await loadInbox(seq);
    } else {
      await Promise.all([
        loadSessionsList(seq),
        loadInbox(seq),
        loadOrchestratorOverview(seq),
        loadBatches(seq),
        loadWaves(seq),
      ]);
    }
  } finally {
    state.refreshingViews = false;
    if (state.refreshQueued) {
      state.refreshQueued = false;
      refreshAllViews();
    }
  }
}

async function loadSessionsList(seq = undefined) {
  try {
    const data = await api("/api/sessions");
    if (seq !== undefined && seq < state.refreshSeq) return;
    const list = $("#sessions-list");
    if (!data.sessions || !data.sessions.length) {
      list.innerHTML = `<div class="muted small">No sessions yet in this run.</div>`;
      return;
    }
    list.innerHTML = data.sessions
      .map(
        (s) => `
        <button type="button" class="session-row ${s.id === state.activeSessionId ? "active" : ""}" data-sid="${esc(s.id)}">
          <div class="session-row-title">
            <span>${esc(s.method_name || s.id)}</span>
            ${formatStatusPill(s.status)}
          </div>
          <div class="muted small">${esc(s.requirement.slice(0, 72))}${s.requirement.length > 72 ? "…" : ""}</div>
        </button>`
      )
      .join("");
    list.querySelectorAll(".session-row").forEach((btn) => {
      btn.addEventListener("click", () => openSessionInInterview(btn.dataset.sid));
    });

    if (state.activeSessionId) {
      const cur = data.sessions.find((s) => s.id === state.activeSessionId);
      if (cur) {
        const shouldSyncSnapshot =
          cur.status !== state.activeSessionStatus ||
          (typeof cur.updated_at === "number" &&
            (state.activeSessionUpdatedAt === null || cur.updated_at >= state.activeSessionUpdatedAt) &&
            cur.updated_at !== state.activeSessionUpdatedAt);
        if (shouldSyncSnapshot) {
          const actorSuffix = !state.reviewToken && state.actor ? `?actor=${encodeURIComponent(state.actor)}` : "";
          const snap = await api(`/api/sessions/${cur.id}${actorSuffix}`);
          if (state.activeSessionId === cur.id) {
            renderSession(snap);
          }
        }
        const activeComputeStates = [
          "queued",
          "running",
          "drafting",
          "ready_for_critique",
          "critiquing",
          "batch_waiting",
          "locked",
          "proving",
        ];
        if (activeComputeStates.includes(cur.status) && state.pollTimer === null) {
          startPolling(cur.id);
        }
      }
    }
  } catch {
    // ignore transient poll errors
  }
}

/* -------------------------------------------------------------------------
 * Batch Queue, Stage [0] Triage & Unified Inbox
 * ------------------------------------------------------------------------- */
async function loadInbox(seq = undefined) {
  try {
    const query = !state.reviewToken && state.actor ? `?actor=${encodeURIComponent(state.actor)}` : "";
    const data = await api(`/api/inbox${query}`);
    if (seq !== undefined && seq < state.refreshSeq) return;
    const pill = $("#inbox-count-pill");
    if (pill) pill.textContent = String(data.count || 0);

    const list = $("#inbox-list");
    if (!list) return;
    if (!data.items || !data.items.length) {
      list.innerHTML = `<div class="muted small">Inbox clear — no sessions awaiting review.</div>`;
      return;
    }

    const statusLabel = {
      awaiting_ambiguities: "Clarify Ambiguities",
      awaiting_confirmation: "Review Edge Cases",
      awaiting_ratification: "Ratify Contract",
      conflict_resolution: "Resolve Conflict",
    };

    list.innerHTML = data.items
      .map((s) => {
        const title = (s.contract_summary && s.contract_summary.method_name) || s.method_name || s.id;
        const countTag = s.pending_count ? ` (${s.pending_count})` : "";
        const pillCls = s.status === "conflict_resolution" ? "danger" : "warn";
        return `
          <div class="inbox-card">
            <div>
              <div class="stage-title-row">
                <span class="status-pill ${pillCls}">${esc(statusLabel[s.status] || s.status)}${esc(countTag)}</span>
                <strong class="mono">${esc(title)}</strong>
                <span class="badge">Round ${Math.max(1, s.current_round)}/${s.max_rounds}</span>
              </div>
              <div class="muted small">${esc(s.requirement.slice(0, 140))}${s.requirement.length > 140 ? "…" : ""}</div>
            </div>
            <button type="button" class="btn btn-primary btn-sm" data-open-session="${esc(s.id)}">Review</button>
          </div>`;
      })
      .join("");
  } catch {
    // ignore transient poll errors
  }
}

async function loadOrchestratorOverview(seq = undefined) {
  const card = $("#orchestrator-card");
  if (!card || state.reviewToken) return;
  try {
    const data = await api("/api/review/overview");
    if (seq !== undefined && seq < state.refreshSeq) return;
    const matrix = data.stakeholder_matrix || [];
    const deferred = data.deferred_feed || [];
    const conflicts = data.conflicts_feed || [];
    const hasAny = matrix.length || deferred.length || conflicts.length;
    card.classList.toggle("hidden", !hasAny);
    if (!hasAny) return;

    $("#orch-stakeholder-count").textContent = `${matrix.length} reviewer(s)`;
    $("#orch-deferred-count").textContent = `${deferred.length} deferred`;
    $("#orch-conflict-count").textContent = `${conflicts.length} conflict(s)`;

    const matrixWrap = $("#orch-matrix-wrap");
    if (matrix.length) {
      const rows = matrix
        .map(
          (r) => `
          <tr>
            <td class="mono"><strong>${esc(r.display_name || r.respondent_id)}</strong></td>
            <td class="mono small">${esc(r.role || "reviewer")}</td>
            <td>${r.assigned_total}</td>
            <td>${r.decided_count}</td>
            <td>${r.pending_count ? `<span class="badge concrete">${r.pending_count}</span>` : "0"}</td>
            <td>${r.deferred_count || 0}</td>
          </tr>`
        )
        .join("");
      matrixWrap.innerHTML = `
        <h4 class="orch-heading">Stakeholder Progress Matrix</h4>
        <div class="table-wrap">
          <table class="repo-table">
            <thead><tr><th>Respondent</th><th>Role</th><th>Assigned</th><th>Decided</th><th>Pending</th><th>Deferred</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
    } else {
      matrixWrap.innerHTML = "";
    }

    const defWrap = $("#orch-deferred-wrap");
    if (deferred.length) {
      defWrap.innerHTML =
        `<h4 class="orch-heading">Deferred Questions Feed</h4>` +
        deferred
          .map(
            (d) => `
            <div class="inbox-card">
              <div>
                <div class="stage-title-row">
                  <span class="status-pill neutral">DEFERRED</span>
                  <strong class="mono">${esc(d.method_name)}</strong>
                  <span class="badge mono">${esc(d.display_name || d.respondent_id)}</span>
                  ${d.reason_code ? `<span class="badge">${esc(d.reason_code)}</span>` : ""}
                </div>
                <div class="small">${esc(d.headline)}</div>
                ${d.note ? `<div class="muted small">“${esc(d.note)}”</div>` : ""}
              </div>
              <button type="button" class="btn btn-ghost btn-sm" data-open-session="${esc(d.session_id)}">Open Session</button>
            </div>`
          )
          .join("");
    } else {
      defWrap.innerHTML = "";
    }

    const confWrap = $("#orch-conflicts-wrap");
    if (conflicts.length) {
      confWrap.innerHTML =
        `<h4 class="orch-heading">Side-by-Side Arbiter Conflicts</h4>` +
        conflicts
          .map((c) => {
            const renderVotes = (votes, emptyMsg) =>
              votes.length
                ? votes
                    .map(
                      (v) =>
                        `<div class="arbiter-vote"><strong class="mono">${esc(v.respondent_id)}</strong> (${esc(v.role || "reviewer")})${v.reason_code ? ` <span class="badge">${esc(v.reason_code)}</span>` : ""}${v.note ? `<div class="small muted">${esc(v.note)}</div>` : ""}</div>`
                    )
                    .join("")
                : `<div class="small muted">${emptyMsg}</div>`;
            const noteId = `arb-note-${c.session_id}-${c.finding_id}`;
            return `
              <div class="arbiter-conflict-card">
                <div class="stage-title-row">
                  <span class="status-pill danger">CONFLICT</span>
                  <strong class="mono">${esc(c.method_name)}</strong>
                  <span class="small">${esc((c.presentation && c.presentation.card_title) || c.headline)}</span>
                </div>
                <div class="arbiter-diff-grid">
                  <div class="arbiter-side arbiter-side-accept">
                    <div class="small mono"><strong>YES — MATCHES INTENT (${c.accept_votes.length})</strong></div>
                    ${renderVotes(c.accept_votes, "No accept votes.")}
                  </div>
                  <div class="arbiter-side arbiter-side-reject">
                    <div class="small mono"><strong>NO — CHANGE SPEC (${c.reject_votes.length})</strong></div>
                    ${renderVotes(c.reject_votes, "No reject votes.")}
                  </div>
                </div>
                <div class="composer-actions" style="margin-top:8px;">
                  <input id="${esc(noteId)}" type="text" class="text-input text-input-sm" style="flex:1;" placeholder="Optional binding arbiter note..." />
                  <button type="button" class="btn btn-primary btn-sm" data-arbiter-resolve="accept" data-arb-sid="${esc(c.session_id)}" data-arb-fid="${esc(c.finding_id)}" data-arb-note="${esc(noteId)}">Bind: Yes</button>
                  <button type="button" class="btn btn-ghost btn-sm" data-arbiter-resolve="reject" data-arb-sid="${esc(c.session_id)}" data-arb-fid="${esc(c.finding_id)}" data-arb-note="${esc(noteId)}">Bind: No</button>
                </div>
              </div>`;
          })
          .join("");
    } else {
      confWrap.innerHTML = "";
    }
  } catch {
    // ignore transient poll errors
  }
}

async function loadBatches(seq = undefined) {
  try {
    const data = await api("/api/batches");
    if (seq !== undefined && seq < state.refreshSeq) return;
    const pill = $("#inbox-count-pill");
    if (pill && data.inbox_count !== undefined) {
      pill.textContent = String(data.inbox_count);
    }
    const list = $("#batches-list");
    if (!list) return;
    if (!data.batches || !data.batches.length) {
      list.innerHTML = `<div class="muted small">No batches created yet. Use the form on the right to queue one.</div>`;
      return;
    }

    list.innerHTML = data.batches
      .map((b) => {
        const c = b.counts || {};
        const rows = (b.items || [])
          .map((item) => {
            const name = item.method_name || item.id;
            const res = item.result || {};
            const actions = [];
            if (["awaiting_ambiguities", "awaiting_confirmation", "awaiting_ratification", "conflict_resolution"].includes(item.status)) {
              actions.push(
                `<button type="button" class="btn btn-primary btn-sm" data-open-session="${esc(item.id)}">Review</button>`
              );
            } else {
              actions.push(
                `<button type="button" class="btn btn-ghost btn-sm" data-open-session="${esc(item.id)}">View</button>`
              );
            }
            if (item.status === "failed") {
              actions.push(
                `<button type="button" class="btn btn-ghost btn-sm" data-retry-session="${esc(item.id)}">Retry</button>`
              );
            }
            if (item.lock_path) {
              actions.push(
                `<button type="button" class="link-btn" data-inspect="${esc(item.lock_path)}">Lock</button>`
              );
            }
            if (res.dfy_path) {
              actions.push(
                `<button type="button" class="link-btn" data-inspect="${esc(res.dfy_path)}">Proof</button>`
              );
            }
            return `
              <tr data-session-row="${esc(item.id)}">
                <td class="mono"><strong>${esc(name)}</strong></td>
                <td>${formatStatusPill(item.status)}</td>
                <td class="mono small">r${item.current_round}/${item.max_rounds}</td>
                <td class="small muted">${esc(item.stage_message || "")}</td>
                <td class="right"><div class="action-group">${actions.join(" ")}</div></td>
              </tr>`;
          })
          .join("");

        return `
          <div class="batch-card">
            <div class="batch-card-head">
              <div>
                <div class="stage-title-row">
                  <strong class="mono">${esc(b.name)}</strong>
                  <span class="badge mono">${esc(b.id)}</span>
                </div>
                <div class="batch-counts">
                  <span class="badge">total: ${c.total || 0}</span>
                  <span class="badge concrete">review: ${c.awaiting_human || 0}</span>
                  <span class="badge">queued/active: ${(c.queued || 0) + (c.computing || 0)}</span>
                  <span class="badge">locked: ${c.locked || 0}</span>
                  <span class="badge">verified: ${c.completed || 0}</span>
                  <span class="badge">failed: ${c.failed || 0}</span>
                </div>
              </div>
              <div class="toolbar-actions">
                <button type="button" class="btn btn-ghost btn-sm" data-share-batch="${esc(b.id)}" data-share-name="${esc(b.name)}">Share Link</button>
                ${
                  c.locked
                    ? `<button type="button" class="btn btn-ghost btn-sm" data-run-batch="${esc(b.id)}" data-prove-only="true">Prove Locked (${c.locked})</button>`
                    : ""
                }
                <button type="button" class="btn btn-ghost btn-sm" data-run-batch="${esc(b.id)}">Run Workers</button>
              </div>
            </div>
            <div class="table-wrap">
              <table class="repo-table">
                <thead>
                  <tr>
                    <th>Function</th>
                    <th>Status</th>
                    <th>Round</th>
                    <th>Stage</th>
                    <th class="right">Actions</th>
                  </tr>
                </thead>
                <tbody>${rows}</tbody>
              </table>
            </div>
          </div>`;
      })
      .join("");
  } catch {
    // ignore transient poll errors
  }
}

async function runBatchTriage() {
  const errEl = $("#batch-composer-error");
  errEl.textContent = "";
  const raw = $("#batch-requirements-input").value.trim();
  if (!raw) {
    errEl.textContent = "Paste a feature description to analyze.";
    return;
  }
  const btn = $("#batch-run-triage-btn");
  btn.disabled = true;
  btn.textContent = "Analyzing Stage 0…";
  try {
    const res = await api("/api/triage", {
      method: "POST",
      body: JSON.stringify({ requirement: raw }),
    });
    state.triageResult = res;
    const preview = $("#batch-triage-preview");
    preview.classList.remove("hidden");
    const coreHtml = (res.verifiable_core || []).length
      ? res.verifiable_core
          .map(
            (c, idx) => `
          <label class="triage-core-item">
            <input type="checkbox" class="triage-core-check" data-core-idx="${idx}" checked />
            <div>
              <strong class="mono">${esc(c.name)}</strong> — ${esc(c.summary)}
              <div class="muted small">${esc(c.requirement)}</div>
            </div>
          </label>`
          )
          .join("")
      : `<div class="muted small">No pure verifiable core components found.</div>`;
    const shellHtml = (res.unprovable_requirements || []).length
      ? `<div class="triage-shell-item"><strong>Excluded Effectful Shell:</strong> ${res.unprovable_requirements
          .map((s) => esc(s.name))
          .join(", ")}</div>`
      : "";
    preview.innerHTML = coreHtml + shellHtml;
  } catch (err) {
    errEl.textContent = err.message;
  } finally {
    btn.disabled = false;
    btn.textContent = "Analyze Core (Stage 0)";
  }
}

async function createBatchFromUI() {
  const errEl = $("#batch-composer-error");
  errEl.textContent = "";
  const triageMode = $("#batch-triage-toggle") && $("#batch-triage-toggle").checked;
  const name = ($("#batch-name-input").value || "").trim() || "ui-batch";

  let items = [];
  if (triageMode) {
    if (!state.triageResult) {
      errEl.textContent = "Click 'Analyze Core (Stage 0)' first to extract core components.";
      return;
    }
    const checked = $$(".triage-core-check:checked");
    checked.forEach((cb) => {
      const comp = (state.triageResult.verifiable_core || [])[Number(cb.dataset.coreIdx)];
      if (comp) items.push({ label: comp.name, requirement: comp.requirement });
    });
  } else {
    const raw = $("#batch-requirements-input").value.trim();
    items = raw
      .split(/\n\s*\n+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  if (!items.length) {
    errEl.textContent = "Add at least one requirement before queueing.";
    return;
  }

  $("#batch-create-btn").disabled = true;
  try {
    const defaultsPayload = {
      critique_mode: $("#batch-critique-mode").value,
      max_rounds: Number($("#batch-max-rounds").value),
      two_step: $("#batch-two-step").checked,
      auto_prove: !$("#batch-lock-only").checked,
    };
    const quorumVal = Number(($("#batch-quorum-input") && $("#batch-quorum-input").value) || 1);
    if (quorumVal > 1) defaultsPayload.quorum = quorumVal;
    const arbiterVal = ($("#batch-arbiter-input") && $("#batch-arbiter-input").value.trim()) || "";
    if (arbiterVal) defaultsPayload.arbiter = arbiterVal;
    const rawResp = ($("#batch-respondents-input") && $("#batch-respondents-input").value.trim()) || "";
    if (rawResp) {
      defaultsPayload.respondents = rawResp
        .split(/\n+/)
        .map((s) => s.trim())
        .filter(Boolean);
    }
    const rawRouting = ($("#batch-routing-input") && $("#batch-routing-input").value.trim()) || "";
    if (rawRouting) {
      const routing = {};
      rawRouting
        .split(/\n+/)
        .map((s) => s.trim())
        .filter((s) => s.includes("="))
        .forEach((line) => {
          const [cat, targets] = line.split("=", 2);
          const list = targets
            .split(",")
            .map((t) => t.trim())
            .filter(Boolean);
          if (cat.trim() && list.length) routing[cat.trim().toUpperCase()] = list;
        });
      if (Object.keys(routing).length) defaultsPayload.category_routing = routing;
    }

    await api("/api/batches", {
      method: "POST",
      body: JSON.stringify({
        name,
        items,
        source: triageMode ? "triage" : "ui",
        defaults: defaultsPayload,
      }),
    });
    $("#batch-requirements-input").value = "";
    state.triageResult = null;
    $("#batch-triage-preview").classList.add("hidden");
    refreshAllViews();
  } catch (err) {
    errEl.textContent = err.message;
  } finally {
    $("#batch-create-btn").disabled = false;
  }
}

/* -------------------------------------------------------------------------
 * Review Packets & Scoped Review Links (Phase 3)
 * ------------------------------------------------------------------------- */
async function exportReviewPacketUI() {
  try {
    const query = state.actor ? `?for=${encodeURIComponent(state.actor)}` : "";
    const pkt = await api(`/api/review/export${query}`);
    const blob = new Blob([JSON.stringify(pkt, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `witness-review-packet${state.actor ? `-${state.actor}` : ""}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch (err) {
    alert(`Export failed: ${err.message}`);
  }
}

async function exportReviewHtmlUI() {
  try {
    const query = state.actor
      ? `?format=html&for=${encodeURIComponent(state.actor)}`
      : "?format=html";
    const headers = {};
    if (state.ownerToken) headers["X-Witness-Owner-Token"] = state.ownerToken;
    const res = await fetch(`/api/review/export${query}`, { headers });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    const htmlText = await res.text();
    const blob = new Blob([htmlText], { type: "text/html;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `witness-review-deck${state.actor ? `-${state.actor}` : ""}.html`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch (err) {
    alert(`Offline HTML export failed: ${err.message}`);
  }
}

async function importReviewPacketFile(file) {
  if (!file) return;
  try {
    const text = await file.text();
    const packet = JSON.parse(text);
    const body = { packet };
    if (state.actor) body.actor = state.actor;
    const report = await api("/api/review/import", {
      method: "POST",
      body: JSON.stringify(body),
    });
    alert(
      `Imported packet: ${report.applied_decisions} decision(s), ${report.applied_resolutions} resolution(s), ${report.stale_skipped.length} stale skipped.`
    );
    refreshAllViews();
  } catch (err) {
    alert(`Import failed: ${err.message}`);
  }
}

async function openShareLinkCard(batchId, batchName) {
  state.shareBatchId = batchId || null;
  state.shareBatchName = batchName || null;
  const card = $("#share-link-card");
  if (!card) return;
  card.classList.remove("hidden");
  $("#share-target-badge").textContent = batchName ? `${batchName} (${batchId})` : "All Inbox";
  $("#share-created-wrap").classList.add("hidden");
  await loadReviewTokens();
}

async function loadReviewTokens() {
  const list = $("#share-tokens-list");
  if (!list) return;
  try {
    const data = await api("/api/review/tokens");
    const tokens = (data.tokens || []).filter(
      (t) => !state.shareBatchId || !t.batch_id || t.batch_id === state.shareBatchId
    );
    if (!tokens.length) {
      list.innerHTML = `<div class="muted small">No active scoped links yet.</div>`;
      return;
    }
    list.innerHTML = tokens
      .map(
        (t) => `
        <div class="token-row">
          <div>
            <strong class="mono">${esc(t.respondent.id)}</strong>
            <span class="badge">${esc(t.respondent.role)}</span>
            ${t.can_resolve_conflicts ? `<span class="badge concrete">arbiter</span>` : ""}
            <span class="muted small mono">${esc(t.token.slice(0, 14))}…</span>
          </div>
          <button type="button" class="btn btn-ghost btn-sm" data-revoke-token="${esc(t.token)}">Revoke</button>
        </div>`
      )
      .join("");
  } catch {
    list.innerHTML = "";
  }
}

async function createReviewTokenUI() {
  const actor = ($("#share-actor-input").value || "").trim();
  if (!actor) {
    alert("Enter a Respondent ID first.");
    return;
  }
  try {
    const expSel = $("#share-expiry-select");
    const blindChk = $("#share-blind-check");
    const expiresDays = expSel ? Number(expSel.value) : 7;
    const res = await api("/api/review/tokens", {
      method: "POST",
      body: JSON.stringify({
        actor,
        role: ($("#share-role-input").value || "reviewer").trim(),
        categories: ($("#share-cats-input").value || "").trim(),
        batch_id: state.shareBatchId,
        can_resolve_conflicts: Boolean($("#share-arbiter-check").checked),
        expires_days: expiresDays > 0 ? expiresDays : null,
        blind_votes: blindChk ? Boolean(blindChk.checked) : true,
      }),
    });
    $("#share-created-wrap").classList.remove("hidden");
    $("#share-created-url").value = res.url;
    const prevLink = $("#share-open-preview-link");
    if (prevLink) prevLink.href = res.url;
    $("#share-actor-input").value = "";
    await loadReviewTokens();
  } catch (err) {
    alert(`Failed to create link: ${err.message}`);
  }
}

async function initReviewMode() {
  try {
    const ctx = await api("/api/review/context");
    if (ctx.scoped) {
      state.scopedContext = ctx;
      const resp = ctx.respondent || {};
      $("#scoped-banner").classList.remove("hidden");
      $("#scoped-reviewer-label").textContent = `Reviewing as ${resp.display_name || resp.id} (${resp.role || "reviewer"})`;
      $("#scoped-scope-meta").textContent = ctx.can_resolve_conflicts
        ? " · Scoped Review Link (Conflict Arbiter)"
        : " · Scoped Review Link";
      // Hide admin-only navigation and controls in scoped reviewer mode
      const composer = $("#composer-card");
      if (composer) composer.classList.add("hidden");
      const recentCard = $("#recent-sessions-card");
      if (recentCard) recentCard.classList.add("hidden");
      const batchesCard = $("#active-batches-card");
      if (batchesCard) batchesCard.classList.add("hidden");
      const batchSidebar = $(".batch-sidebar");
      if (batchSidebar) batchSidebar.classList.add("hidden");
      const repoTab = $('.tab[data-tab="repo"]');
      if (repoTab) repoTab.classList.add("hidden");
      const packetExp = $("#packet-export-btn");
      if (packetExp) packetExp.classList.add("hidden");
      const packetImp = $("#packet-import-btn");
      if (packetImp) packetImp.classList.add("hidden");
      const actorWrap = $(".reviewer-actor-wrap");
      if (actorWrap) actorWrap.classList.add("hidden");
      const wavesCard = $("#waves-card");
      if (wavesCard) wavesCard.classList.add("hidden");
      switchTab("batch");
      return true;
    }
  } catch (err) {
    if (state.reviewToken) {
      $("#scoped-banner").classList.remove("hidden");
      $("#scoped-reviewer-label").textContent = "Invalid or Revoked Review Link";
      $("#scoped-scope-meta").textContent = ` — ${err.message}`;
      return true;
    }
  }
  return false;
}

/* -------------------------------------------------------------------------
 * Cloud Provider Batch Waves (Phase 4)
 * ------------------------------------------------------------------------- */
async function loadWaves(seq = undefined) {
  const list = $("#waves-list");
  if (!list) return;
  try {
    const data = await api("/api/waves");
    if (seq !== undefined && seq < state.refreshSeq) return;
    const waves = data.waves || [];
    if (!waves.length) {
      list.innerHTML = `<div class="muted small">No cloud batch waves submitted yet.</div>`;
      return;
    }
    const statusCls = {
      submitted: "info",
      running: "info",
      collected: "verified",
      failed: "danger",
      cancelled: "neutral",
    };
    list.innerHTML = waves
      .map((w) => {
        const isActive = w.status === "submitted" || w.status === "running";
        const sumTxt = w.summary ? ` · ${esc(JSON.stringify(w.summary))}` : "";
        return `
          <div class="token-row">
            <div>
              <span class="status-pill ${statusCls[w.status] || "neutral"}">${esc(w.status)}</span>
              <strong class="mono">${esc(w.id)}</strong>
              <span class="badge">${esc(w.provider)}</span>
              <span class="badge">${esc(w.stage)}</span>
              <span class="muted small mono">${esc(w.model)} · ${(w.items || []).length} item(s)${sumTxt}</span>
            </div>
            <div class="toolbar-actions">
              ${
                isActive
                  ? `<button type="button" class="btn btn-primary btn-sm" data-collect-wave="${esc(w.id)}">Collect / Poll</button>
                     <button type="button" class="btn btn-ghost btn-sm" data-cancel-wave="${esc(w.id)}">Cancel</button>`
                  : ""
              }
            </div>
          </div>`;
      })
      .join("");
  } catch {
    // ignore transient poll errors
  }
}

async function submitWaveUI() {
  const btn = $("#wave-submit-btn");
  if (btn) btn.disabled = true;
  try {
    const body = {
      stage: ($("#wave-stage-select") && $("#wave-stage-select").value) || "auto",
    };
    const prov = ($("#wave-provider-select") && $("#wave-provider-select").value) || "";
    if (prov) body.provider = prov;
    await api("/api/waves/submit", { method: "POST", body: JSON.stringify(body) });
    refreshAllViews();
  } catch (err) {
    alert(`Wave submit failed: ${err.message}`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* -------------------------------------------------------------------------
 * Repo Verification Dashboard
 * ------------------------------------------------------------------------- */
async function loadRepoDashboard() {
  try {
    const data = await api("/api/repo");
    renderRepoDashboard(data);
  } catch (err) {
    $("#repo-table-body").innerHTML = `<tr><td colspan="6" class="error-inline">${esc(err.message)}</td></tr>`;
  }
}

async function runRepoVerify() {
  const btn = $("#verify-all-btn");
  btn.disabled = true;
  btn.textContent = "Verifying incrementally…";
  try {
    const data = await api("/api/repo/verify", { method: "POST", body: JSON.stringify({}) });
    renderRepoDashboard(data);
  } catch (err) {
    alert(`Verification failed: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Verify All (Incremental)";
  }
}

async function triggerRepoBuild(dfyPath, target) {
  const banner = $("#repo-build-banner");
  banner.className = "build-banner";
  banner.classList.remove("hidden");
  banner.textContent = `Verifying and compiling ${dfyPath} → ${target.toUpperCase()}…`;
  try {
    const res = await api("/api/repo/build", {
      method: "POST",
      body: JSON.stringify({ dfy_path: dfyPath, target }),
    });
    const inspectLinks = [
      res.wrapper_path
        ? `<button type="button" class="link-btn" data-inspect="${esc(res.wrapper_path)}">Inspect ${esc(res.wrapper_path)}</button>`
        : "",
      res.types_path
        ? ` · <button type="button" class="link-btn" data-inspect="${esc(res.types_path)}">Inspect ${esc(res.types_path)}</button>`
        : "",
    ].join("");
    banner.innerHTML = `
      <div><strong>VERIFIED &amp; EXPORTED (${esc(target.toUpperCase())}):</strong> ${inspectLinks}</div>
      ${res.import_snippet ? `<pre class="code-block">${esc(res.import_snippet)}</pre>` : ""}
    `;
  } catch (err) {
    banner.className = "build-banner error";
    banner.textContent = `Build failed: ${err.message}`;
  }
}

function renderDepGraph(functions, edges) {
  const wrap = $("#depgraph-wrap");
  const svg = $("#depgraph-svg");
  if (!functions.length) {
    wrap.classList.add("hidden");
    return;
  }
  wrap.classList.remove("hidden");

  const nodeW = 190;
  const nodeH = 44;
  const gapX = 28;
  const padX = 16;
  const padY = 22;

  const positions = new Map();
  functions.forEach((fn, i) => {
    positions.set(fn.name, { x: padX + i * (nodeW + gapX), y: padY });
  });

  const width = Math.max(600, padX * 2 + functions.length * (nodeW + gapX) - gapX);
  const height = edges.length ? 116 : 86;
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);

  const cs = getComputedStyle(document.documentElement);
  const cVerified = cs.getPropertyValue("--verified").trim() || "#0b6375";
  const cRefuted = cs.getPropertyValue("--refuted").trim() || "#b8391a";
  const cUnknown = cs.getPropertyValue("--unknown").trim() || "#855700";
  const cBorder = cs.getPropertyValue("--border-strong").trim() || "#141a22";
  const cAccent = cs.getPropertyValue("--accent").trim() || "#2445a3";
  const cSurface = cs.getPropertyValue("--surface-raised").trim() || "#e3e8e3";
  const cInk = cs.getPropertyValue("--ink").trim() || "#141a22";
  const cMuted = cs.getPropertyValue("--ink-muted").trim() || "#57616a";

  const colorFor = (v) =>
    v === "VERIFIED" ? cVerified : v === "REFUTED" ? cRefuted : v === "UNKNOWN" ? cUnknown : cBorder;

  const edgeSvg = edges
    .map((e) => {
      const a = positions.get(e.from);
      const b = positions.get(e.to);
      if (!a || !b) return "";
      const x1 = a.x + nodeW / 2;
      const y1 = a.y + nodeH;
      const x2 = b.x + nodeW / 2;
      const y2 = b.y + nodeH;
      const cy = height - 10;
      return `<path d="M ${x1} ${y1} Q ${(x1 + x2) / 2} ${cy} ${x2} ${y2}" fill="none" stroke="${cAccent}" stroke-width="1.6" marker-end="url(#arrow)" />`;
    })
    .join("");

  const nodesSvg = functions
    .map((fn) => {
      const p = positions.get(fn.name);
      const stroke = colorFor(fn.verdict);
      return `
        <g class="dag-node" data-inspect="${esc(fn.impl_path)}" style="cursor:pointer">
          <rect x="${p.x}" y="${p.y}" width="${nodeW}" height="${nodeH}" rx="0" fill="${cSurface}" stroke="${stroke}" stroke-width="1.6" />
          <text x="${p.x + 12}" y="${p.y + 19}" fill="${cInk}" font-size="12" font-weight="700" font-family="JetBrains Mono, ui-monospace, monospace">${esc(fn.name)}</text>
          <text x="${p.x + 12}" y="${p.y + 34}" fill="${cMuted}" font-size="10" font-family="JetBrains Mono, ui-monospace, monospace">${esc(fn.verdict)}${fn.from_cache ? " [CACHED]" : ""}</text>
        </g>`;
    })
    .join("");

  svg.innerHTML = `
    <defs>
      <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 0 L 10 5 L 0 10 z" fill="${cAccent}" />
      </marker>
    </defs>
    ${edgeSvg}
    ${nodesSvg}
  `;
}

function renderRepoDashboard(data) {
  state.lastRepoData = data;
  const s = data.summary || {};
  $("#repo-count-pill").textContent = String(data.functions.length);
  $("#m-total").textContent = String(s.total ?? data.functions.length);
  $("#m-verified").textContent = String(s.verified_count ?? 0);
  $("#m-cached").textContent = String(s.cached_count ?? 0);
  $("#m-failed").textContent = String((s.refuted_count ?? 0) + (s.unknown_count ?? 0));
  $("#m-elapsed").textContent = s.exit_code === null ? "—" : `${Number(s.elapsed_seconds || 0).toFixed(2)}s`;

  $("#repo-manifest-subtitle").textContent = data.manifest_path
    ? `Manifest: ${data.manifest_path} · Repo: ${data.repo_root}`
    : `Auto-discovered src/*.dfy · Repo: ${data.repo_root}`;

  state.lastRepoMarkdown = data.markdown_summary || null;
  $("#copy-md-btn").classList.toggle("hidden", !state.lastRepoMarkdown);

  renderDepGraph(data.functions, data.edges || []);

  const tbody = $("#repo-table-body");
  if (!data.functions.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted">No functions found in witness.toml or src/*.dfy.</td></tr>`;
    return;
  }

  const pillClass = (v) =>
    v === "VERIFIED" ? "verified" : v === "REFUTED" ? "danger" : v === "UNKNOWN" ? "warn" : "neutral";

  tbody.innerHTML = data.functions
    .map((fn) => {
      const reasons = (fn.change_reasons || []).length
        ? fn.change_reasons.map((r) => `<span class="badge">${esc(r)}</span>`).join(" ")
        : fn.from_cache
        ? `<span class="badge">unchanged</span>`
        : `<span class="muted small">—</span>`;
      const cacheBadge = fn.from_cache ? `<span class="badge concrete">cached</span> ` : "";
      return `
        <tr>
          <td>
            <div class="mono"><strong>${esc(fn.name)}</strong></div>
            ${fn.depends_on.length ? `<div class="muted small">depends on: ${esc(fn.depends_on.join(", "))}</div>` : ""}
          </td>
          <td><span class="status-pill ${pillClass(fn.verdict)}">${esc(fn.verdict)}</span></td>
          <td>${cacheBadge}${reasons}</td>
          <td class="mono small">${fn.verdict === "UNCHECKED" ? "—" : `${Number(fn.elapsed_seconds).toFixed(2)}s`}</td>
          <td>
            <button type="button" class="link-btn" data-inspect="${esc(fn.impl_path)}">${esc(fn.impl_path)}</button>
            ${
              fn.spec_path
                ? `<br /><button type="button" class="link-btn" data-inspect="${esc(fn.spec_path)}">${esc(fn.spec_path)}</button>`
                : ""
            }
          </td>
          <td class="right">
            <div class="action-group">
              <button type="button" class="btn btn-ghost btn-sm" data-build-dfy="${esc(fn.impl_path)}" data-target="py">Py</button>
              <button type="button" class="btn btn-ghost btn-sm" data-build-dfy="${esc(fn.impl_path)}" data-target="ts">TS</button>
              <button type="button" class="btn btn-ghost btn-sm" data-build-dfy="${esc(fn.impl_path)}" data-target="rs">Rust</button>
              <button type="button" class="btn btn-ghost btn-sm" data-build-dfy="${esc(fn.impl_path)}" data-target="go">Go</button>
              <button type="button" class="btn btn-ghost btn-sm" data-build-dfy="${esc(fn.impl_path)}" data-target="cs">C#</button>
              <button type="button" class="btn btn-ghost btn-sm" data-build-dfy="${esc(fn.impl_path)}" data-target="java">Java</button>
            </div>
          </td>
        </tr>`;
    })
    .join("");
}

/* -------------------------------------------------------------------------
 * Event Wiring
 * ------------------------------------------------------------------------- */
function applyTheme(theme) {
  const resolved = theme === "night" ? "night" : "paper";
  document.documentElement.setAttribute("data-theme", resolved);
  localStorage.setItem("witness-theme", resolved);
  const btn = $("#theme-toggle-btn");
  if (btn) btn.textContent = resolved === "paper" ? "Night" : "Paper";
  if (state.lastRepoData) {
    renderDepGraph(state.lastRepoData.functions, state.lastRepoData.edges || []);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  applyTheme(localStorage.getItem("witness-theme") || "paper");
  const themeBtn = $("#theme-toggle-btn");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") || "paper";
      applyTheme(cur === "paper" ? "night" : "paper");
    });
  }

  $$(".tab").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));

  $$(".chip[data-example]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("#requirement-input").value = EXAMPLES[btn.dataset.example] || "";
      $("#requirement-input").focus();
    });
  });

  $("#start-interview-btn").addEventListener("click", startInterview);
  $("#cancel-session-btn").addEventListener("click", cancelSession);
  if ($("#retry-session-btn")) {
    $("#retry-session-btn").addEventListener("click", retrySession);
  }
  $("#submit-decisions-btn").addEventListener("click", () => submitDecisions(false));
  if ($("#save-progress-btn")) {
    $("#save-progress-btn").addEventListener("click", () => submitDecisions(true));
  }
  $("#submit-ambiguities-btn").addEventListener("click", submitAmbiguities);
  if ($("#ratify-lock-btn")) {
    $("#ratify-lock-btn").addEventListener("click", () => submitRatification(true));
  }
  if ($("#ratify-redraft-btn")) {
    $("#ratify-redraft-btn").addEventListener("click", () => submitRatification(false));
  }

  if ($("#batch-triage-toggle")) {
    $("#batch-triage-toggle").addEventListener("change", (e) => {
      const on = e.target.checked;
      $("#batch-run-triage-btn").classList.toggle("hidden", !on);
      $("#batch-input-label").textContent = on
        ? "Feature Specification (Stage 0 will split into pure core + effectful shell)"
        : "Requirements (separate each function with a blank line)";
    });
  }
  if ($("#batch-run-triage-btn")) {
    $("#batch-run-triage-btn").addEventListener("click", runBatchTriage);
  }
  if ($("#batch-create-btn")) {
    $("#batch-create-btn").addEventListener("click", createBatchFromUI);
  }
  if ($("#inbox-refresh-btn")) {
    $("#inbox-refresh-btn").addEventListener("click", refreshAllViews);
  }
  if ($("#batch-refresh-btn")) {
    $("#batch-refresh-btn").addEventListener("click", refreshAllViews);
  }
  if ($("#batch-prove-all-btn")) {
    $("#batch-prove-all-btn").addEventListener("click", async () => {
      await api("/api/batches/run", {
        method: "POST",
        body: JSON.stringify({ prove_only: true }),
      });
      refreshAllViews();
    });
  }

  $("#verify-all-btn").addEventListener("click", runRepoVerify);
  $("#copy-md-btn").addEventListener("click", async () => {
    if (!state.lastRepoMarkdown) return;
    await navigator.clipboard.writeText(state.lastRepoMarkdown);
    const btn = $("#copy-md-btn");
    btn.textContent = "Copied!";
    setTimeout(() => (btn.textContent = "Copy PR Markdown"), 1400);
  });

  $("#inspector-close-btn").addEventListener("click", closeInspector);
  $("#inspector-backdrop").addEventListener("click", closeInspector);
  $("#inspector-copy-btn").addEventListener("click", async () => {
    await navigator.clipboard.writeText(state.inspectorContent);
    const btn = $("#inspector-copy-btn");
    btn.textContent = "Copied!";
    setTimeout(() => (btn.textContent = "Copy"), 1400);
  });

  if ($("#reviewer-actor-input")) {
    $("#reviewer-actor-input").value = state.actor;
    $("#reviewer-actor-input").addEventListener("change", (e) => {
      state.actor = e.target.value.trim();
      localStorage.setItem("witness-reviewer-actor", state.actor);
      state.pendingKey = null;
      refreshAllViews();
    });
  }
  if ($("#scoped-inbox-btn")) {
    $("#scoped-inbox-btn").addEventListener("click", () => switchTab("batch"));
  }
  if ($("#packet-export-btn")) {
    $("#packet-export-btn").addEventListener("click", exportReviewPacketUI);
  }
  if ($("#packet-export-html-btn")) {
    $("#packet-export-html-btn").addEventListener("click", exportReviewHtmlUI);
  }
  const dropzone = $("#packet-dropzone");
  if (dropzone) {
    ["dragenter", "dragover"].forEach((ev) => {
      dropzone.addEventListener(ev, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.add("drag-over");
      });
    });
    ["dragleave", "drop"].forEach((ev) => {
      dropzone.addEventListener(ev, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove("drag-over");
      });
    });
    dropzone.addEventListener("drop", (e) => {
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (file) importReviewPacketFile(file);
    });
  }
  if ($("#packet-import-btn") && $("#packet-file-input")) {
    $("#packet-import-btn").addEventListener("click", () => $("#packet-file-input").click());
    $("#packet-file-input").addEventListener("change", (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) importReviewPacketFile(file);
      e.target.value = "";
    });
  }
  if ($("#share-close-btn")) {
    $("#share-close-btn").addEventListener("click", () => $("#share-link-card").classList.add("hidden"));
  }
  if ($("#share-create-btn")) {
    $("#share-create-btn").addEventListener("click", createReviewTokenUI);
  }
  if ($("#share-copy-url-btn")) {
    $("#share-copy-url-btn").addEventListener("click", async () => {
      await navigator.clipboard.writeText($("#share-created-url").value);
      const btn = $("#share-copy-url-btn");
      btn.textContent = "Copied!";
      setTimeout(() => (btn.textContent = "Copy URL"), 1400);
    });
  }

  if ($("#wave-submit-btn")) {
    $("#wave-submit-btn").addEventListener("click", submitWaveUI);
  }
  if ($("#wave-collect-all-btn")) {
    $("#wave-collect-all-btn").addEventListener("click", async () => {
      await api("/api/waves/collect", { method: "POST", body: JSON.stringify({}) });
      refreshAllViews();
    });
  }

  // Delegated click handlers for dynamic inspect & build buttons
  document.addEventListener("click", (e) => {
    const inspectTarget = e.target.closest("[data-inspect]");
    const arbBtn = e.target.closest("[data-arbiter-resolve]");
    if (arbBtn) {
      const sid = arbBtn.dataset.arbSid;
      const fid = arbBtn.dataset.arbFid;
      const verdict = arbBtn.dataset.arbiterResolve;
      const noteEl = document.getElementById(arbBtn.dataset.arbNote);
      const note = noteEl ? noteEl.value.trim() : "";
      const body = { resolutions: [{ finding_id: fid, verdict, note: note || null }] };
      if (state.actor) body.actor = state.actor;
      api(`/api/sessions/${encodeURIComponent(sid)}/resolve`, {
        method: "POST",
        body: JSON.stringify(body),
      })
        .then(() => refreshAllViews())
        .catch((err) => alert(`Resolve failed: ${err.message}`));
      return;
    }
    if (inspectTarget) {
      openInspector(inspectTarget.dataset.inspect);
      return;
    }
    const buildBtn = e.target.closest("[data-build-dfy]");
    if (buildBtn) {
      triggerRepoBuild(buildBtn.dataset.buildDfy, buildBtn.dataset.target);
      return;
    }
    const openSess = e.target.closest("[data-open-session]");
    if (openSess) {
      openSessionInInterview(openSess.dataset.openSession);
      return;
    }
    const retryBtn = e.target.closest("[data-retry-session]");
    if (retryBtn) {
      api(`/api/sessions/${retryBtn.dataset.retrySession}/retry`, {
        method: "POST",
        body: JSON.stringify({}),
      }).then(() => refreshAllViews());
      return;
    }
    const runBatchBtn = e.target.closest("[data-run-batch]");
    if (runBatchBtn) {
      const proveOnly = runBatchBtn.dataset.proveOnly === "true";
      api(`/api/batches/${runBatchBtn.dataset.runBatch}/run`, {
        method: "POST",
        body: JSON.stringify({ prove_only: proveOnly }),
      }).then(() => refreshAllViews());
      return;
    }
    const shareBtn = e.target.closest("[data-share-batch]");
    if (shareBtn) {
      openShareLinkCard(shareBtn.dataset.shareBatch, shareBtn.dataset.shareName);
      return;
    }
    const revokeBtn = e.target.closest("[data-revoke-token]");
    if (revokeBtn) {
      api(`/api/review/tokens/${revokeBtn.dataset.revokeToken}/revoke`, {
        method: "POST",
        body: JSON.stringify({}),
      }).then(() => loadReviewTokens());
      return;
    }
    const collectWaveBtn = e.target.closest("[data-collect-wave]");
    if (collectWaveBtn) {
      api(`/api/waves/${collectWaveBtn.dataset.collectWave}/collect`, {
        method: "POST",
        body: JSON.stringify({}),
      }).then(() => refreshAllViews());
      return;
    }
    const cancelWaveBtn = e.target.closest("[data-cancel-wave]");
    if (cancelWaveBtn) {
      api(`/api/waves/${cancelWaveBtn.dataset.cancelWave}/cancel`, {
        method: "POST",
        body: JSON.stringify({}),
      }).then(() => refreshAllViews());
    }
  });

  loadHealth();
  initReviewMode().then((isScoped) => {
    if (!isScoped) {
      loadRepoDashboard();
    }
    refreshAllViews();
  });
  setInterval(() => {
    refreshAllViews();
  }, 2000);
});
