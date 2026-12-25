/* Obsvra · Witness Stakeholder Review Harness UI Logic (Phase A) */

const $ = (sel) => document.querySelector(sel);

const state = {
  context: null,
  inboxItems: [],
  session: null,
  cardIndex: 0,
  drafts: {}, // finding_id -> { verdict, reason_code, note }
  conflictDrafts: {}, // finding_id -> { verdict, note }
  ambigAnswers: {}, // question_id -> answer string
  activeView: "auth",
};

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function getReasonList(kind) {
  const ctx = state.context || {};
  const sess = state.session || {};
  if (kind === "reject") {
    return sess.reject_reasons || ctx.reject_reasons || [];
  }
  return sess.defer_reasons || ctx.defer_reasons || [];
}

function draftStorageKey(sess) {
  const hash = sess.round_history ? "" : "";
  return `witness_review_draft:${sess.id}:${sess.current_round || 0}:${(sess.contract_summary && sess.contract_summary.signature) || ""}`;
}

function loadLocalDrafts(sess) {
  try {
    const raw = localStorage.getItem(draftStorageKey(sess));
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

function saveLocalDrafts() {
  if (!state.session) return;
  try {
    localStorage.setItem(draftStorageKey(state.session), JSON.stringify(state.drafts));
    const pill = $("#save-status-pill");
    pill.textContent = "Saved locally";
    pill.classList.remove("hidden");
  } catch {
    // ignore storage quota errors
  }
}

function clearLocalDrafts(sess) {
  try {
    localStorage.removeItem(draftStorageKey(sess));
  } catch {
    // ignore
  }
}

async function apiJson(url, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  const resp = await fetch(url, {
    credentials: "same-origin",
    ...options,
    headers,
  });
  let data = {};
  try {
    data = await resp.json();
  } catch {
    data = {};
  }
  if (!resp.ok) {
    const err = new Error(data.error || `HTTP ${resp.status}`);
    err.status = resp.status;
    throw err;
  }
  return data;
}

function showOnlyView(viewId) {
  const views = [
    "view-auth",
    "view-queue",
    "view-deck",
    "view-receipt",
    "view-submitted",
    "view-ratify",
    "view-ambiguities",
    "view-conflicts",
  ];
  for (const id of views) {
    const el = document.getElementById(id);
    if (el) el.classList.toggle("hidden", id !== viewId);
  }
  state.activeView = viewId;
}

function applyTheme(theme) {
  const t = theme === "night" ? "night" : "paper";
  document.documentElement.setAttribute("data-theme", t);
  try {
    localStorage.setItem("witness_theme", t);
  } catch {
    // ignore
  }
  const btn = $("#theme-toggle-btn");
  if (btn) btn.textContent = t === "night" ? "Paper" : "Night";
}

function initTheme() {
  let saved = "paper";
  try {
    saved = localStorage.getItem("witness_theme") || "paper";
  } catch {
    saved = "paper";
  }
  applyTheme(saved);
}

function updateTopbar() {
  const ctx = state.context;
  const metaEl = $("#reviewer-meta-line");
  const signOutBtn = $("#sign-out-btn");
  const backBtn = $("#queue-back-btn");
  const countSpan = $("#queue-count-num");
  if (!ctx || !ctx.scoped) {
    metaEl.textContent = "Stakeholder Decision Harness";
    signOutBtn.classList.add("hidden");
    backBtn.classList.add("hidden");
    return;
  }
  const r = ctx.respondent || {};
  const labelPart = ctx.label ? ` · ${ctx.label}` : "";
  metaEl.textContent = `${r.display_name || r.id || "Reviewer"} (${r.role || "reviewer"})${labelPart}`;
  signOutBtn.classList.remove("hidden");
  const count = (state.inboxItems || []).length;
  countSpan.textContent = String(count);
  backBtn.classList.toggle("hidden", count === 0 || state.activeView === "view-queue");
}

async function exchangeToken(rawToken) {
  const ctx = await apiJson("/api/review/session", {
    method: "POST",
    body: JSON.stringify({ token: rawToken }),
  });
  state.context = ctx;
  state.inboxItems = (ctx.inbox && ctx.inbox.items) || [];
  return ctx;
}

async function bootstrap() {
  initTheme();
  const params = new URLSearchParams(window.location.search);
  const urlToken = (params.get("token") || params.get("review_token") || "").trim();

  if (urlToken) {
    try {
      await exchangeToken(urlToken);
      window.history.replaceState({}, "", "/review");
      await routeAfterAuth();
      return;
    } catch (err) {
      window.history.replaceState({}, "", "/review");
      showAuthView("Review Link Invalid or Expired", err.message);
      return;
    }
  }

  try {
    const ctx = await apiJson("/api/review/context");
    if (!ctx.scoped) {
      showAuthView(
        "Open Your Review Session",
        "Paste your scoped review token below, or open the /review?token=... link shared with you."
      );
      return;
    }
    state.context = ctx;
    state.inboxItems = (ctx.inbox && ctx.inbox.items) || [];
    await routeAfterAuth();
  } catch (err) {
    showAuthView("Review Link Invalid or Expired", err.message);
  }
}

function showAuthView(title, msg, errorText = "") {
  state.context = null;
  state.session = null;
  showOnlyView("view-auth");
  $("#auth-title").textContent = title;
  $("#auth-message").textContent = msg;
  const errEl = $("#auth-error");
  if (errorText) {
    errEl.textContent = errorText;
    errEl.classList.remove("hidden");
  } else {
    errEl.classList.add("hidden");
  }
  updateTopbar();
}

async function routeAfterAuth() {
  const items = state.inboxItems || [];
  if (items.length === 1) {
    await openSession(items[0].id);
    return;
  }
  renderQueueView();
}

function gateLabel(status) {
  if (status === "awaiting_confirmation") return "Edge-Case Review";
  if (status === "awaiting_ratification") return "Sign-Off Required";
  if (status === "awaiting_ambiguities") return "Clarifications Needed";
  if (status === "conflict_resolution") return "Arbiter Conflict";
  return status;
}

function renderQueueView() {
  showOnlyView("view-queue");
  const list = $("#queue-list");
  const items = state.inboxItems || [];
  $("#queue-heading").textContent = items.length
    ? `Assigned Items (${items.length})`
    : "All Caught Up";
  if (!items.length) {
    list.innerHTML = `<div class="muted">No items currently require your decision.</div>`;
    updateTopbar();
    return;
  }
  list.innerHTML = items
    .map(
      (item) => `
      <div class="queue-row">
        <div>
          <strong>${esc(item.method_name || item.label || item.id)}</strong>
          <div class="small muted">${esc((item.requirement || "").slice(0, 140))}${(item.requirement || "").length > 140 ? "…" : ""}</div>
          <div style="margin-top:6px;display:flex;gap:6px;flex-wrap:wrap;">
            <span class="stamp info">${esc(gateLabel(item.status))}</span>
            <span class="stamp neutral">${esc(item.pending_count)} item(s)</span>
            <span class="stamp neutral">Round ${esc(item.current_round)}</span>
          </div>
        </div>
        <button class="btn btn-primary btn-sm" type="button" data-open-sid="${esc(item.id)}">Review →</button>
      </div>`
    )
    .join("");
  updateTopbar();
}

async function refreshContextInbox() {
  const ctx = await apiJson("/api/review/context");
  state.context = ctx;
  state.inboxItems = (ctx.inbox && ctx.inbox.items) || [];
}

async function openSession(sid) {
  const sess = await apiJson(`/api/sessions/${encodeURIComponent(sid)}`);
  state.session = sess;
  state.cardIndex = 0;

  if (sess.status === "awaiting_confirmation") {
    initDeckDrafts(sess);
    renderDeckView();
  } else if (sess.status === "awaiting_ratification") {
    renderRatificationView(sess);
  } else if (sess.status === "awaiting_ambiguities") {
    renderAmbiguitiesView(sess);
  } else if (sess.status === "conflict_resolution") {
    renderConflictsView(sess);
  } else {
    renderSubmittedView(sess, `Session is currently in status "${sess.status}".`);
  }
}

function initDeckDrafts(sess) {
  const local = loadLocalDrafts(sess);
  const drafts = {};
  for (const f of sess.pending_findings || []) {
    const fid = f.finding_id;
    const savedLocal = local[fid];
    if (savedLocal && savedLocal.verdict) {
      drafts[fid] = {
        verdict: savedLocal.verdict,
        reason_code: savedLocal.reason_code || null,
        note: savedLocal.note || "",
      };
    } else if (f.verdict) {
      const ownResp = (f.responses || []).find(
        (r) => state.context && state.context.respondent && r.respondent_id === state.context.respondent.id
      );
      drafts[fid] = {
        verdict: f.verdict,
        reason_code: (ownResp && ownResp.reason_code) || null,
        note: f.note || "",
      };
    } else {
      drafts[fid] = { verdict: null, reason_code: null, note: "" };
    }
  }
  state.drafts = drafts;
}

function isFindingComplete(fid) {
  const d = state.drafts[fid];
  if (!d || !d.verdict) return false;
  if (d.verdict === "reject" && !(d.note || "").trim()) return false;
  return true;
}

function countCompleted() {
  const list = (state.session && state.session.pending_findings) || [];
  let n = 0;
  for (const f of list) {
    if (isFindingComplete(f.finding_id)) n += 1;
  }
  return { done: n, total: list.length };
}

function renderDeckView() {
  const sess = state.session;
  const findings = sess.pending_findings || [];
  if (!findings.length) {
    renderSubmittedView(sess, "No assigned items remain for your review in this session.");
    return;
  }
  if (state.cardIndex >= findings.length) state.cardIndex = findings.length - 1;
  if (state.cardIndex < 0) state.cardIndex = 0;

  showOnlyView("view-deck");
  updateTopbar();

  const methodName = (sess.contract_summary && sess.contract_summary.method_name) || sess.label || sess.id;
  $("#deck-method-title").textContent = methodName;
  $("#deck-round-pill").textContent = `Round ${sess.current_round || 1}`;
  $("#deck-requirement-text").textContent = sess.requirement || "";

  const rawDfy = sess.contract_summary && sess.contract_summary.raw_dfy;
  $("#contract-details").classList.toggle("hidden", !rawDfy);
  if (rawDfy) $("#deck-contract-code").textContent = rawDfy;

  renderActiveCard();
}

function renderActiveCard() {
  const sess = state.session;
  const findings = sess.pending_findings || [];
  const f = findings[state.cardIndex];
  const fid = f.finding_id;
  const pres = f.presentation || {};
  const d = state.drafts[fid] || { verdict: null, reason_code: null, note: "", pin: false };

  const progressText = `Card ${state.cardIndex + 1} of ${findings.length}`;
  $("#deck-progress-pill").textContent = progressText;
  $("#card-counter-label").textContent = progressText;

  const stamp = $("#card-category-stamp");
  stamp.textContent = pres.category_label || `Category ${f.category}`;
  stamp.className = `stamp ${pres.category_tone || "neutral"}`;

  $("#card-title").textContent = pres.card_title || f.headline || "";
  $("#card-category-subtitle").textContent = pres.category_subtitle || "";

  // Inputs table — strictly literal verified values
  const tbody = $("#card-inputs-table tbody");
  const inputRows = pres.input_rows || Object.entries(f.inputs || {}).map(([k, v]) => ({ name: k, label: k, value: v }));
  tbody.innerHTML = inputRows
    .map(
      (row) => `
      <tr>
        <td class="io-label">
          ${esc(row.label)}
          ${row.label !== row.name ? `<span class="io-raw-name">${esc(row.name)}</span>` : ""}
        </td>
        <td class="io-val">${esc(row.value)}</td>
      </tr>`
    )
    .join("");

  // Output block — strictly literal verified value
  const outHeading = $("#card-output-heading");
  const outBox = $("#card-output-box");
  if (pres.output_row || (f.output !== null && f.output !== undefined && f.output !== "")) {
    const oRow = pres.output_row || { name: "result", label: "Return value", value: f.output };
    outHeading.textContent = "Current Draft Allows";
    outBox.innerHTML = `${esc(oRow.value)}<div class="output-sub">${esc(oRow.label)}</div>`;
  } else {
    outHeading.textContent = "Current Draft Scope";
    outBox.innerHTML = `Excluded<div class="output-sub">Input rejected before computation</div>`;
  }

  $("#card-summary-text").textContent = pres.plain_summary || f.human_concern || "";
  const qEl = $("#card-decision-question");
  if (qEl) {
    qEl.textContent = pres.decision_question || f.question || "Does this behavior match your intent?";
  }
  const conseqEl = $("#card-consequence-text");
  if (pres.accept_consequence) {
    conseqEl.textContent = pres.accept_consequence;
    conseqEl.classList.remove("hidden");
  } else {
    conseqEl.classList.add("hidden");
  }

  // Blind vote notice vs revealed peer votes
  const blindEl = $("#card-blind-notice");
  const peerEl = $("#card-peer-votes");
  if (f.votes_blinded && (f.other_votes_count || 0) > 0) {
    blindEl.textContent = `${f.other_votes_count} peer vote(s) already recorded — hidden to keep your review independent until you submit.`;
    blindEl.classList.remove("hidden");
    peerEl.classList.add("hidden");
  } else {
    blindEl.classList.add("hidden");
    const peers = (f.responses || []).filter(
      (r) => !state.context || !state.context.respondent || r.respondent_id !== state.context.respondent.id
    );
    if (peers.length) {
      peerEl.innerHTML = `<div class="io-heading">Peer Decisions Revealed</div>` +
        peers
          .map(
            (r) =>
              `<div class="small"><strong>${esc(r.display_name || r.respondent_id)}</strong> (${esc(r.role)}): <span class="mono">${esc(r.verdict)}</span>${r.note ? ` — ${esc(r.note)}` : ""}</div>`
          )
          .join("");
      peerEl.classList.remove("hidden");
    } else {
      peerEl.classList.add("hidden");
    }
  }

  // Verdict buttons & drawers
  $("#btn-accept").classList.toggle("selected", d.verdict === "accept");
  $("#btn-reject").classList.toggle("selected", d.verdict === "reject");
  $("#btn-defer").classList.toggle("selected", d.verdict === "defer");

  const hasConcreteOutput = Boolean(
    pres.output_row || (f.output !== null && f.output !== undefined && f.output !== "")
  );
  const pinDrawer = $("#accept-pin-drawer");
  if (pinDrawer) {
    const showPin = d.verdict === "accept" && hasConcreteOutput;
    pinDrawer.classList.toggle("hidden", !showPin);
    if (showPin) {
      $("#accept-pin-checkbox").checked = Boolean(d.pin);
      $("#accept-pin-label").textContent =
        f.output_unique === false
          ? "Pin this exact output in the locked spec (recommended — spec allows other outputs too)"
          : "Pin this exact output in the locked spec (prevents alternative valid outputs)";
    }
  }
  const rejectDrawer = $("#reject-drawer");
  const deferDrawer = $("#defer-drawer");
  rejectDrawer.classList.toggle("hidden", d.verdict !== "reject");
  deferDrawer.classList.toggle("hidden", d.verdict !== "defer");

  if (d.verdict === "reject") {
    renderReasonChips("#reject-reason-chips", getReasonList("reject"), d.reason_code);
    $("#reject-note-input").value = d.note || "";
    const missing = !(d.note || "").trim();
    const hint = $("#reject-note-hint");
    hint.textContent = missing ? "Add a short explanation of what should happen instead." : "";
    hint.classList.toggle("hidden", !missing);
  }
  if (d.verdict === "defer") {
    renderReasonChips("#defer-reason-chips", getReasonList("defer"), d.reason_code);
    $("#defer-note-input").value = d.note || "";
  }

  // Footer nav & pips
  $("#btn-prev-card").disabled = state.cardIndex === 0;
  $("#btn-next-card").disabled = state.cardIndex >= findings.length - 1;
  renderPips();
  updateSubmitProgressButton();
  renderProbeInputs(sess, f);
}

function renderProbeInputs(sess, activeFinding) {
  const grid = $("#probe-inputs-grid");
  if (!grid) return;
  const summary = (sess && sess.contract_summary) || {};
  let params = Array.isArray(summary.parameters) && summary.parameters.length
    ? summary.parameters
    : Object.keys((activeFinding && activeFinding.inputs) || {}).map((name) => ({ name, type: "int" }));
  const sampleInputs = (activeFinding && activeFinding.inputs) || {};
  grid.innerHTML = params
    .map((p) => {
      const ph = sampleInputs[p.name] !== undefined ? String(sampleInputs[p.name]) : "";
      return `
      <label class="probe-field">
        <span class="field-label mono">${esc(p.name)} <span class="muted">(${esc(p.type)})</span></span>
        <input type="text" class="text-input mono" data-probe-param="${esc(p.name)}" placeholder="${esc(ph)}" />
      </label>`;
    })
    .join("");
  const expEl = $("#probe-expected-output");
  if (expEl && activeFinding && activeFinding.output !== null && activeFinding.output !== undefined) {
    expEl.placeholder = `e.g. ${String(activeFinding.output)}`;
  }
}

async function runProbeSandbox() {
  if (!state.session) return;
  const btn = $("#btn-run-probe");
  const spinner = $("#probe-spinner");
  const box = $("#probe-result-box");
  const inputs = {};
  document.querySelectorAll("[data-probe-param]").forEach((el) => {
    const val = el.value.trim();
    if (val !== "") {
      inputs[el.dataset.probeParam] = val;
    } else if (el.placeholder !== "") {
      inputs[el.dataset.probeParam] = el.placeholder;
    }
  });
  const expRaw = ($("#probe-expected-output") && $("#probe-expected-output").value.trim()) || "";
  const body = { session_id: state.session.id, inputs };
  if (expRaw) body.expected_output = expRaw;

  btn.disabled = true;
  spinner.classList.remove("hidden");
  box.classList.add("hidden");
  try {
    const res = await apiJson("/api/review/probe", {
      method: "POST",
      body: JSON.stringify(body),
    });
    const toneMap = {
      ALLOWED_BY_DRAFT: "verified",
      PRECONDITION_SATISFIED: "info",
      FORBIDDEN_BY_DRAFT: "danger",
      EXCLUDED_BY_PRECONDITION: "warn",
      ERROR: "danger",
    };
    const tone = toneMap[res.verdict] || "neutral";
    const extraParts = [];
    if (res.sample_output !== null && res.sample_output !== undefined) {
      extraParts.push(`<div class="small mono" style="margin-top:6px;">Sample valid output: <strong>${esc(res.sample_output)}</strong>${res.output_unique === false ? " (other outputs may also satisfy the draft)" : ""}</div>`);
    }
    if (Array.isArray(res.failed_clauses) && res.failed_clauses.length) {
      extraParts.push(`<div class="small mono" style="margin-top:6px;">Failed clause: <code>${esc(res.failed_clauses.join("; "))}</code></div>`);
    }
    box.innerHTML = `<span class="stamp ${tone}">${esc(res.verdict.replaceAll("_", " "))}</span><p style="margin:8px 0 0;">${esc(res.plain_summary || res.error || "")}</p>${extraParts.join("")}`;
    box.classList.remove("hidden");
  } catch (err) {
    box.innerHTML = `<span class="stamp danger">ERROR</span><p style="margin:8px 0 0;">${esc(err.message)}</p>`;
    box.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

function renderReasonChips(containerSel, reasons, selectedCode) {
  const el = $(containerSel);
  el.innerHTML = (reasons || [])
    .map(
      (r) =>
        `<button type="button" class="reason-chip ${selectedCode === r.code ? "selected" : ""}" data-reason-code="${esc(r.code)}">${esc(r.label)}</button>`
    )
    .join("");
}

function renderPips() {
  const findings = (state.session && state.session.pending_findings) || [];
  $("#card-pips").innerHTML = findings
    .map((f, idx) => {
      const d = state.drafts[f.finding_id] || {};
      const vCls = d.verdict ? `v-${d.verdict}` : "";
      const curCls = idx === state.cardIndex ? "current" : "";
      return `<button type="button" class="pip ${vCls} ${curCls}" data-jump-idx="${idx}" title="Card ${idx + 1}">${idx + 1}</button>`;
    })
    .join("");
}

function updateSubmitProgressButton() {
  const { done, total } = countCompleted();
  $("#answered-count-label").textContent = `${done} / ${total}`;
  $("#btn-open-receipt").disabled = done < total || total === 0;
}

function setVerdictForActive(verdict) {
  const f = state.session.pending_findings[state.cardIndex];
  if (!f) return;
  const fid = f.finding_id;
  const prev = state.drafts[fid] || { verdict: null, reason_code: null, note: "", pin: false };
  const reasonChanged = prev.verdict !== verdict;
  state.drafts[fid] = {
    verdict,
    reason_code: reasonChanged ? null : prev.reason_code,
    note: reasonChanged && verdict === "accept" ? "" : prev.note,
    pin: verdict === "accept" ? Boolean(prev.pin) : false,
  };
  saveLocalDrafts();
  renderActiveCard();
  if (verdict === "reject") {
    $("#reject-note-input").focus();
  } else if (verdict === "defer") {
    $("#defer-note-input").focus();
  }
}

function buildDecisionsPayload({ onlyFilled = false } = {}) {
  const findings = (state.session && state.session.pending_findings) || [];
  const out = [];
  for (const f of findings) {
    const d = state.drafts[f.finding_id];
    if (!d || !d.verdict) {
      if (onlyFilled) continue;
      throw new Error(`Card #${f.index} has no decision yet.`);
    }
    const cleanNote = (d.note || "").trim() || null;
    if (d.verdict === "reject" && !cleanNote) {
      throw new Error(`Rejected card #${f.index} requires an explanation of what should happen instead.`);
    }
    const entry = {
      finding_id: f.finding_id,
      verdict: d.verdict,
      note: cleanNote,
    };
    if (d.verdict === "accept" && d.pin) entry.pin = true;
    if (d.reason_code) entry.reason_code = d.reason_code;
    out.push(entry);
  }
  return out;
}

async function savePartialDraftToServer() {
  try {
    const payload = buildDecisionsPayload({ onlyFilled: true });
    if (!payload.length) {
      alert("Select at least one decision before saving progress.");
      return;
    }
    await apiJson(`/api/sessions/${encodeURIComponent(state.session.id)}/decisions`, {
      method: "POST",
      body: JSON.stringify({ decisions: payload, allow_partial: true }),
    });
    const pill = $("#save-status-pill");
    pill.textContent = "Progress saved to server";
    pill.classList.remove("hidden");
  } catch (err) {
    alert(`Could not save draft: ${err.message}`);
  }
}

function renderReceiptView() {
  showOnlyView("view-receipt");
  updateTopbar();
  const sess = state.session;
  const findings = sess.pending_findings || [];
  // Order: rejected first, deferred second, accepted last (prevents rubber-stamp skimming)
  const rank = { reject: 0, defer: 1, accept: 2 };
  const ordered = findings
    .map((f, idx) => ({ f, idx, d: state.drafts[f.finding_id] || {} }))
    .sort((a, b) => (rank[a.d.verdict] ?? 9) - (rank[b.d.verdict] ?? 9));

  const badgeFor = (v) => {
    if (v === "accept") return `<span class="stamp verified">Yes — Matches Intent</span>`;
    if (v === "reject") return `<span class="stamp danger">No — Change Spec</span>`;
    return `<span class="stamp warn">Deferred</span>`;
  };

  $("#receipt-summary-list").innerHTML = ordered
    .map(({ f, idx, d }) => {
      const pres = f.presentation || {};
      return `
      <div class="receipt-item">
        <div class="receipt-item-head">
          <div>
            ${badgeFor(d.verdict)}
            <strong>${esc(pres.card_title || f.headline)}</strong>
          </div>
          <button type="button" class="btn btn-ghost btn-sm" data-edit-idx="${idx}">Edit Card ${idx + 1}</button>
        </div>
        ${d.reason_code ? `<div class="small mono muted" style="margin-top:6px;">Reason: ${esc(d.reason_code)}</div>` : ""}
        ${d.note ? `<div class="small" style="margin-top:4px;">Note: ${esc(d.note)}</div>` : ""}
      </div>`;
    })
    .join("");

  const actorName = (state.context && state.context.respondent && (state.context.respondent.display_name || state.context.respondent.id)) || "Reviewer";
  const methodName = (sess.contract_summary && sess.contract_summary.method_name) || sess.label || sess.id;
  $("#receipt-attestation-text").textContent =
    `By submitting, you (${actorName}) confirm these ${findings.length} decision(s) accurately reflect intended behavior for ${methodName}.`;
  $("#receipt-error").classList.add("hidden");
}

async function submitFinalDecisions() {
  const errEl = $("#receipt-error");
  errEl.classList.add("hidden");
  let decisions;
  try {
    decisions = buildDecisionsPayload({ onlyFilled: false });
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
    return;
  }
  const btn = $("#btn-final-submit");
  btn.disabled = true;
  try {
    const oldSess = state.session;
    const updated = await apiJson(`/api/sessions/${encodeURIComponent(oldSess.id)}/decisions`, {
      method: "POST",
      body: JSON.stringify({ decisions, allow_partial: false }),
    });
    clearLocalDrafts(oldSess);
    await refreshContextInbox();
    const detail = describePostSubmitStatus(updated);
    renderSubmittedView(updated, detail);
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  } finally {
    btn.disabled = false;
  }
}

function describePostSubmitStatus(updated) {
  const st = updated.status;
  if (st === "awaiting_confirmation") {
    return "Your decisions were saved. Witness is waiting on remaining team members or pending items.";
  }
  if (st === "conflict_resolution") {
    return "Your verdict disagreed with another reviewer's vote. Escalated to the arbiter for binding resolution.";
  }
  if (st === "queued") {
    return "Rejections recorded — Witness has queued this contract for automatic redrafting.";
  }
  if (st === "locked" || st === "completed" || st === "proving") {
    return "All checks passed and decisions converged — contract is locked.";
  }
  return updated.stage_message || `Updated status: ${st}`;
}

function renderSubmittedView(sess, detailMsg) {
  showOnlyView("view-submitted");
  const nextBtn = $("#submitted-next-btn");
  const remaining = (state.inboxItems || []).filter((it) => it.id !== sess.id);
  if (remaining.length) {
    nextBtn.dataset.nextSid = remaining[0].id;
    nextBtn.classList.remove("hidden");
  } else {
    nextBtn.classList.add("hidden");
  }
  $("#submitted-detail").textContent = detailMsg;
  updateTopbar();
}

function renderRatificationView(sess) {
  showOnlyView("view-ratify");
  updateTopbar();
  const methodName = (sess.contract_summary && sess.contract_summary.method_name) || sess.label || sess.id;
  $("#ratify-method-title").textContent = `Sign Off on ${methodName}`;
  $("#ratify-round-pill").textContent = `Round ${sess.current_round || 1}`;
  $("#ratify-requirement").textContent = sess.requirement || "";
  const rawDfy = sess.contract_summary && sess.contract_summary.raw_dfy;
  $("#ratify-contract-details").classList.toggle("hidden", !rawDfy);
  if (rawDfy) $("#ratify-contract-code").textContent = rawDfy;

  const exs = sess.ratification_examples || [];
  $("#ratify-examples-wrap").classList.toggle("hidden", exs.length === 0);
  if (exs.length) {
    $("#ratify-examples-list").innerHTML = exs
      .map(
        (ex) => `
        <div class="example-row">
          <div class="mono small"><strong>${esc(ex.headline)}</strong></div>
          <div class="small muted">${esc(ex.summary || "")}</div>
        </div>`
      )
      .join("");
  }
  $("#ratify-note-input").value = "";
  $("#ratify-error").classList.add("hidden");
}

async function submitRatification(approve) {
  const note = ($("#ratify-note-input").value || "").trim();
  const errEl = $("#ratify-error");
  errEl.classList.add("hidden");
  if (!approve && !note) {
    errEl.textContent = "Please explain what needs to change when requesting a redraft.";
    errEl.classList.remove("hidden");
    return;
  }
  try {
    const updated = await apiJson(`/api/sessions/${encodeURIComponent(state.session.id)}/ratify`, {
      method: "POST",
      body: JSON.stringify({ approve, note: note || null }),
    });
    await refreshContextInbox();
    renderSubmittedView(updated, describePostSubmitStatus(updated));
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
}

function renderAmbiguitiesView(sess) {
  showOnlyView("view-ambiguities");
  updateTopbar();
  state.ambigAnswers = {};
  $("#ambig-heading").textContent = `Clarify ${(sess.contract_summary && sess.contract_summary.method_name) || sess.label || "Requirements"}`;
  $("#ambig-requirement").textContent = sess.requirement || "";
  const qs = sess.pending_ambiguities || [];
  $("#ambig-list").innerHTML = qs
    .map((q) => {
      const qid = q.question_id;
      state.ambigAnswers[qid] = q.default_assumption || (q.options && q.options[0]) || "";
      const opts = (q.options || [])
        .map(
          (opt, idx) => `
          <label class="ambig-option">
            <input type="radio" name="ambig_${esc(qid)}" value="${esc(opt)}" ${opt === state.ambigAnswers[qid] || idx === 0 ? "checked" : ""} data-qid="${esc(qid)}" />
            <span>${esc(opt)}${opt === q.default_assumption ? ` <span class="stamp info">Default</span>` : ""}</span>
          </label>`
        )
        .join("");
      return `
      <div class="ambig-card">
        <div class="field-label">${esc(q.question)}</div>
        ${opts}
      </div>`;
    })
    .join("");
  $("#ambig-error").classList.add("hidden");
}

async function submitAmbiguities() {
  const errEl = $("#ambig-error");
  errEl.classList.add("hidden");
  try {
    const updated = await apiJson(`/api/sessions/${encodeURIComponent(state.session.id)}/ambiguities`, {
      method: "POST",
      body: JSON.stringify({ answers: state.ambigAnswers }),
    });
    await refreshContextInbox();
    renderSubmittedView(updated, "Clarifications recorded — contract drafting will now proceed.");
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
}

function renderConflictsView(sess) {
  showOnlyView("view-conflicts");
  updateTopbar();
  state.conflictDrafts = {};
  const conflicts = sess.conflicts || sess.pending_findings || [];
  $("#conflict-heading").textContent = `Resolve Disagreement (${(sess.contract_summary && sess.contract_summary.method_name) || sess.id})`;
  $("#conflict-list").innerHTML = conflicts
    .map((c) => {
      const fid = c.finding_id;
      const pres = c.presentation || {};
      state.conflictDrafts[fid] = { verdict: null, note: "" };
      const votesHtml = (c.responses || [])
        .map(
          (r) => `
          <div class="vote-box">
            <div><strong>${esc(r.display_name || r.respondent_id)}</strong> <span class="stamp neutral">${esc(r.role)}</span></div>
            <div style="margin:6px 0;"><span class="stamp ${r.verdict === "accept" ? "verified" : "danger"}">${esc(r.verdict)}</span></div>
            ${r.note ? `<div class="small">${esc(r.note)}</div>` : `<div class="small muted">No rationale provided.</div>`}
          </div>`
        )
        .join("");
      return `
      <div class="conflict-card" data-conflict-fid="${esc(fid)}">
        <div class="stamp warn">${esc(pres.category_label || `Category ${c.category}`)}</div>
        <h3 style="margin:8px 0 4px;">${esc(pres.card_title || c.headline)}</h3>
        <div class="small muted">${esc(pres.plain_summary || c.human_concern || "")}</div>
        <div class="conflict-votes">${votesHtml}</div>
        <div class="nav-arrows" style="margin-bottom:8px;">
          <button type="button" class="btn btn-sm conflict-choice" data-cfid="${esc(fid)}" data-cverdict="accept">Adopt Allow</button>
          <button type="button" class="btn btn-sm conflict-choice" data-cfid="${esc(fid)}" data-cverdict="reject">Adopt Wrong — Redraft</button>
        </div>
        <input type="text" class="text-input conflict-note" data-cfid="${esc(fid)}" placeholder="Binding arbiter rationale (required for Reject)..." />
      </div>`;
    })
    .join("");
  $("#conflict-error").classList.add("hidden");
}

async function submitConflicts() {
  const errEl = $("#conflict-error");
  errEl.classList.add("hidden");
  const resolutions = [];
  for (const [fid, val] of Object.entries(state.conflictDrafts)) {
    if (!val.verdict) {
      errEl.textContent = "Choose a binding resolution for every disagreed item.";
      errEl.classList.remove("hidden");
      return;
    }
    const cleanNote = (val.note || "").trim() || null;
    if (val.verdict === "reject" && !cleanNote) {
      errEl.textContent = "Enter a binding rationale when adopting Wrong — Redraft.";
      errEl.classList.remove("hidden");
      return;
    }
    resolutions.push({ finding_id: fid, verdict: val.verdict, note: cleanNote });
  }
  try {
    const updated = await apiJson(`/api/sessions/${encodeURIComponent(state.session.id)}/resolve`, {
      method: "POST",
      body: JSON.stringify({ resolutions }),
    });
    await refreshContextInbox();
    renderSubmittedView(updated, describePostSubmitStatus(updated));
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  bootstrap();

  $("#theme-toggle-btn").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "paper";
    applyTheme(cur === "night" ? "paper" : "night");
  });

  $("#sign-out-btn").addEventListener("click", async () => {
    await apiJson("/api/review/logout", { method: "POST", body: "{}" }).catch(() => {});
    showAuthView("Signed Out", "Paste a review token or open a scoped review link to continue.");
  });

  $("#token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = ($("#manual-token-input").value || "").trim();
    if (!raw) return;
    try {
      await exchangeToken(raw);
      $("#manual-token-input").value = "";
      await routeAfterAuth();
    } catch (err) {
      const errEl = $("#auth-error");
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  $("#queue-back-btn").addEventListener("click", async () => {
    await refreshContextInbox().catch(() => {});
    renderQueueView();
  });

  $("#queue-refresh-btn").addEventListener("click", async () => {
    await refreshContextInbox().catch(() => {});
    renderQueueView();
  });

  $("#queue-list").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-open-sid]");
    if (btn) openSession(btn.dataset.openSid);
  });

  $("#btn-accept").addEventListener("click", () => setVerdictForActive("accept"));
  $("#btn-reject").addEventListener("click", () => setVerdictForActive("reject"));
  $("#btn-defer").addEventListener("click", () => setVerdictForActive("defer"));

  $("#reject-reason-chips").addEventListener("click", (e) => {
    const chip = e.target.closest("[data-reason-code]");
    if (!chip) return;
    const f = state.session.pending_findings[state.cardIndex];
    state.drafts[f.finding_id].reason_code = chip.dataset.reasonCode;
    saveLocalDrafts();
    renderReasonChips("#reject-reason-chips", getReasonList("reject"), chip.dataset.reasonCode);
  });

  $("#defer-reason-chips").addEventListener("click", (e) => {
    const chip = e.target.closest("[data-reason-code]");
    if (!chip) return;
    const f = state.session.pending_findings[state.cardIndex];
    state.drafts[f.finding_id].reason_code = chip.dataset.reasonCode;
    saveLocalDrafts();
    renderReasonChips("#defer-reason-chips", getReasonList("defer"), chip.dataset.reasonCode);
  });

  $("#reject-note-input").addEventListener("input", (e) => {
    const f = state.session.pending_findings[state.cardIndex];
    state.drafts[f.finding_id].note = e.target.value;
    saveLocalDrafts();
    updateSubmitProgressButton();
    const missing = !e.target.value.trim();
    const hint = $("#reject-note-hint");
    hint.textContent = missing ? "Add a short explanation of what should happen instead." : "";
    hint.classList.toggle("hidden", !missing);
  });

  $("#defer-note-input").addEventListener("input", (e) => {
    const f = state.session.pending_findings[state.cardIndex];
    state.drafts[f.finding_id].note = e.target.value;
    saveLocalDrafts();
  });

  if ($("#accept-pin-checkbox")) {
    $("#accept-pin-checkbox").addEventListener("change", (e) => {
      const f = state.session.pending_findings[state.cardIndex];
      state.drafts[f.finding_id].pin = Boolean(e.target.checked);
      saveLocalDrafts();
    });
  }

  $("#btn-prev-card").addEventListener("click", () => {
    if (state.cardIndex > 0) {
      state.cardIndex -= 1;
      renderActiveCard();
    }
  });
  $("#btn-next-card").addEventListener("click", () => {
    const len = (state.session && state.session.pending_findings && state.session.pending_findings.length) || 0;
    if (state.cardIndex < len - 1) {
      state.cardIndex += 1;
      renderActiveCard();
    }
  });

  $("#card-pips").addEventListener("click", (e) => {
    const pip = e.target.closest("[data-jump-idx]");
    if (!pip) return;
    state.cardIndex = Number(pip.dataset.jumpIdx);
    renderActiveCard();
  });

  $("#btn-save-draft").addEventListener("click", savePartialDraftToServer);
  if ($("#btn-run-probe")) {
    $("#btn-run-probe").addEventListener("click", runProbeSandbox);
  }
  $("#btn-open-receipt").addEventListener("click", renderReceiptView);
  $("#btn-back-to-deck").addEventListener("click", () => renderDeckView());
  $("#btn-final-submit").addEventListener("click", submitFinalDecisions);

  $("#receipt-summary-list").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-edit-idx]");
    if (!btn) return;
    state.cardIndex = Number(btn.dataset.editIdx);
    renderDeckView();
  });

  $("#submitted-queue-btn").addEventListener("click", renderQueueView);
  $("#submitted-next-btn").addEventListener("click", (e) => {
    const sid = e.currentTarget.dataset.nextSid;
    if (sid) openSession(sid);
  });

  $("#btn-ratify-approve").addEventListener("click", () => submitRatification(true));
  $("#btn-ratify-redraft").addEventListener("click", () => submitRatification(false));

  $("#ambig-list").addEventListener("change", (e) => {
    const inp = e.target.closest("input[data-qid]");
    if (inp) state.ambigAnswers[inp.dataset.qid] = inp.value;
  });
  $("#btn-submit-ambig").addEventListener("click", submitAmbiguities);

  $("#conflict-list").addEventListener("click", (e) => {
    const btn = e.target.closest(".conflict-choice");
    if (!btn) return;
    const fid = btn.dataset.cfid;
    state.conflictDrafts[fid].verdict = btn.dataset.cverdict;
    for (const sib of btn.parentElement.querySelectorAll(".conflict-choice")) {
      sib.classList.toggle("btn-primary", sib === btn);
    }
  });
  $("#conflict-list").addEventListener("input", (e) => {
    const inp = e.target.closest(".conflict-note");
    if (inp) state.conflictDrafts[inp.dataset.cfid].note = inp.value;
  });
  $("#btn-submit-conflicts").addEventListener("click", submitConflicts);

  // Keyboard shortcuts when reviewing deck
  document.addEventListener("keydown", (e) => {
    if (state.activeView !== "view-deck") return;
    const tag = (document.activeElement && document.activeElement.tagName) || "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    const k = e.key.toLowerCase();
    if (k === "a") {
      e.preventDefault();
      setVerdictForActive("accept");
    } else if (k === "r") {
      e.preventDefault();
      setVerdictForActive("reject");
    } else if (k === "d") {
      e.preventDefault();
      setVerdictForActive("defer");
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      $("#btn-prev-card").click();
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      $("#btn-next-card").click();
    }
  });
});
