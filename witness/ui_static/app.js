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
  pollTimer: null,
  pollToken: 0,
  pendingKey: null,
  decisions: {}, // index -> { accepted: bool|null, note: string }
  ambiguityAnswers: {},
  lastRepoMarkdown: null,
  inspectorContent: "",
  ownerToken: _consumeOwnerTokenFromUrl(),
};

const STATUS_META = {
  running: ["RUNNING", "info"],
  awaiting_ambiguities: ["CLARIFY", "warn"],
  awaiting_confirmation: ["YOUR REVIEW", "warn"],
  proving: ["PROVING", "info"],
  completed: ["VERIFIED", "verified"],
  failed: ["FAILED", "danger"],
  cancelled: ["CANCELLED", "neutral"],
};

function formatStatusPill(status) {
  const [label, cls] = STATUS_META[status] || [status || "UNKNOWN", "neutral"];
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
  if (state.ownerToken) {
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
    loadSessionsList();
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
      const session = await api(`/api/sessions/${sessionId}`);
      if (token !== state.pollToken || state.activeSessionId !== sessionId) return;
      const statusChanged = state.lastPolledStatus !== session.status;
      state.lastPolledStatus = session.status;
      renderSession(session);
      const parked = ["completed", "failed", "cancelled", "awaiting_ambiguities", "awaiting_confirmation"].includes(
        session.status
      );
      if (statusChanged || parked) {
        loadSessionsList();
      }
      if (parked) {
        stopPolling();
        $("#start-interview-btn").disabled = false;
        if (session.status === "completed") {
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
  else if (status === "proving") activeIdx = 3;
  else if (status === "awaiting_confirmation" || status === "awaiting_ambiguities") activeIdx = 2;
  else if (hasContract) activeIdx = 1;
  else activeIdx = 0;

  steps.forEach((el, idx) => {
    el.classList.remove("active", "done", "failed");
    if (idx < activeIdx) el.classList.add("done");
    else if (idx === activeIdx) {
      if (status === "failed") el.classList.add("failed");
      else if (status !== "cancelled") el.classList.add("active");
    }
  });
}

function syncSessionChipInDom(sessionId, status) {
  if (!sessionId || !status) return;
  const rowPill = document.querySelector(`.session-row[data-sid="${CSS.escape(String(sessionId))}"] .status-pill`);
  if (rowPill) rowPill.outerHTML = formatStatusPill(status);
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
  syncSessionChipInDom(session.id, session.status);
  if (state.activeSessionId === session.id || !state.activeSessionId) {
    state.activeSessionStatus = session.status;
    state.activeSessionUpdatedAt = session.updated_at ?? null;
  }
  $("#session-stage-card").classList.remove("hidden");
  const terminal = ["completed", "failed", "cancelled"].includes(session.status);
  $("#cancel-session-btn").classList.toggle("hidden", terminal);
  $("#start-interview-btn").disabled = !terminal;

  const badge = $("#session-status-badge");
  const [label, cls] = STATUS_META[session.status] || [session.status, "neutral"];
  badge.textContent = label;
  badge.className = `status-pill ${cls}`;

  const contract = session.contract_summary;
  $("#session-method-title").textContent = contract
    ? contract.signature
    : "Synthesizing formal contract…";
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
    const fKey = `find:${session.id}:r${session.current_round}:${session.pending_findings.length}`;
    if (state.pendingKey !== fKey) {
      state.pendingKey = fKey;
      state.decisions = {};
      renderFindingCards(session.pending_findings);
    }
  } else {
    findPanel.classList.add("hidden");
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
    state.decisions[f.index] = { accepted: null, note: "" };
  });

  const badgeLabel = {
    symbolic: "Z3 Symbolic Attack",
    concrete: "Verified Concrete Witness",
    scope: "Scope / Assumption Check",
  };

  container.innerHTML = findings
    .map(
      (f) => `
      <div class="finding-card" data-idx="${f.index}">
        <div class="finding-top">
          <div class="finding-headline">${esc(f.headline)}</div>
          <span class="badge ${esc(f.source)}">${esc(badgeLabel[f.source] || f.category)}</span>
        </div>
        <p class="finding-concern">${esc(f.human_concern)}</p>
        <div class="finding-actions">
          <span class="muted small">${esc(f.question)}</span>
          <div class="toggle-pair">
            <button type="button" class="choice-btn accept" data-action="accept" data-idx="${f.index}">Accept</button>
            <button type="button" class="choice-btn reject" data-action="reject" data-idx="${f.index}">Reject</button>
          </div>
        </div>
        <div class="reject-note-wrap hidden" data-note-wrap="${f.index}">
          <input
            type="text"
            class="reject-note-input"
            data-idx="${f.index}"
            placeholder="Optional: explain what should happen instead (e.g. '$0 cart should have $0 shipping')"
          />
        </div>
      </div>`
    )
    .join("");

  container.querySelectorAll(".choice-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.idx);
      const accepted = btn.dataset.action === "accept";
      state.decisions[idx].accepted = accepted;

      const card = container.querySelector(`.finding-card[data-idx="${idx}"]`);
      card.classList.toggle("accepted", accepted);
      card.classList.toggle("rejected", !accepted);
      card.querySelector(".choice-btn.accept").classList.toggle("selected", accepted);
      card.querySelector(".choice-btn.reject").classList.toggle("selected", !accepted);

      const noteWrap = card.querySelector(`[data-note-wrap="${idx}"]`);
      noteWrap.classList.toggle("hidden", accepted);
      if (!accepted) {
        noteWrap.querySelector("input").focus();
      }
      updateDecisionProgress(findings.length);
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
  const answered = Object.values(state.decisions).filter((d) => d.accepted !== null).length;
  $("#decision-progress").textContent = `${answered} / ${total} reviewed`;
  $("#submit-decisions-btn").disabled = answered < total;
}

async function submitDecisions() {
  if (!state.activeSessionId) return;
  const decisions = Object.entries(state.decisions).map(([idx, val]) => ({
    index: Number(idx),
    accepted: Boolean(val.accepted),
    note: val.note || "",
  }));
  $("#submit-decisions-btn").disabled = true;
  try {
    const session = await api(`/api/sessions/${state.activeSessionId}/decisions`, {
      method: "POST",
      body: JSON.stringify({ decisions }),
    });
    state.pendingKey = null;
    renderSession(session);
  } catch (err) {
    alert(`Failed to submit decisions: ${err.message}`);
    $("#submit-decisions-btn").disabled = false;
  }
}

async function submitAmbiguities() {
  if (!state.activeSessionId) return;
  $("#submit-ambiguities-btn").disabled = true;
  try {
    const session = await api(`/api/sessions/${state.activeSessionId}/ambiguities`, {
      method: "POST",
      body: JSON.stringify({ answers: state.ambiguityAnswers }),
    });
    state.pendingKey = null;
    renderSession(session);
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
  } catch (err) {
    alert(err.message);
  }
}

async function loadSessionsList() {
  try {
    const data = await api("/api/sessions");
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
      btn.addEventListener("click", async () => {
        const sid = btn.dataset.sid;
        state.activeSessionId = sid;
        state.activeSessionStatus = null;
        state.activeSessionUpdatedAt = null;
        state.pendingKey = null;
        const snap = await api(`/api/sessions/${sid}`);
        renderSession(snap);
        if (!["completed", "failed", "cancelled"].includes(snap.status)) {
          startPolling(sid);
        } else {
          stopPolling();
        }
        loadSessionsList();
      });
    });
  } catch {
    // ignore transient poll errors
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
  $("#submit-decisions-btn").addEventListener("click", submitDecisions);
  $("#submit-ambiguities-btn").addEventListener("click", submitAmbiguities);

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

  // Delegated click handlers for dynamic inspect & build buttons
  document.addEventListener("click", (e) => {
    const inspectTarget = e.target.closest("[data-inspect]");
    if (inspectTarget) {
      openInspector(inspectTarget.dataset.inspect);
      return;
    }
    const buildBtn = e.target.closest("[data-build-dfy]");
    if (buildBtn) {
      triggerRepoBuild(buildBtn.dataset.buildDfy, buildBtn.dataset.target);
    }
  });

  loadHealth();
  loadRepoDashboard();
  loadSessionsList();
});
