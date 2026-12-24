"""Zero-dependency single-file offline HTML review harness (User Harness Phase B).

Exports a portable `.html` file that stakeholders can open directly from email,
Slack, or disk (`file://`) with **zero external URLs, zero CDN links, and zero
server connection**. Decisions are exported as a SHA-256 checksummed JSON
response (`witness-review-response-*.json`) matching `witness.review.compute_response_checksum()`.
"""

from __future__ import annotations

import base64
import html
import json
import re
from pathlib import Path
from typing import Any

_STATIC_DIR = Path(__file__).resolve().parent / "ui_static"

_OFFLINE_EXTRA_CSS = """
.offline-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid var(--border-strong);
  background: var(--surface-alt);
  color: var(--text-muted);
}
.session-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 16px;
}
.session-tab {
  appearance: none;
  border: 1px solid var(--border-strong);
  background: var(--surface);
  color: var(--text);
  border-radius: 8px;
  padding: 7px 12px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}
.session-tab.active {
  background: var(--accent);
  border-color: var(--accent);
  color: #fff;
}
.respondent-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-bottom: 18px;
  padding: 12px 16px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface);
}
.respondent-bar label {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  font-weight: 600;
  color: var(--text-muted);
}
.respondent-bar .text-input {
  min-width: 150px;
  padding: 6px 10px;
  font-size: 13px;
}
.offline-response-box {
  margin-top: 14px;
  padding: 12px;
  border-radius: 8px;
  border: 1px dashed var(--border-strong);
  background: var(--surface-alt);
  font-size: 12px;
}
.checksum-pill {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11px;
  padding: 2px 6px;
  border-radius: 4px;
  background: var(--surface);
  border: 1px solid var(--border);
}
"""

_OFFLINE_JS = r"""
/* Witness Offline Single-File Review Harness (Zero-Dependency) */
(function () {
  "use strict";

  // -----------------------------------------------------------------------
  // Pure-JS UTF-8 + SHA-256 (FIPS 180-4) matching Python hashlib.sha256
  // -----------------------------------------------------------------------
  const SHA_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function utf8Bytes(str) {
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(str);
    }
    const out = [];
    for (let i = 0; i < str.length; i++) {
      let c = str.charCodeAt(i);
      if (c < 0x80) {
        out.push(c);
      } else if (c < 0x800) {
        out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
        const c2 = str.charCodeAt(++i);
        const cp = 0x10000 + (((c & 0x3ff) << 10) | (c2 & 0x3ff));
        out.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f)
        );
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return new Uint8Array(out);
  }

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function witnessSha256(str) {
    const msg = utf8Bytes(str);
    const bitLen = msg.length * 8;
    const paddedLen = Math.ceil((msg.length + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(msg);
    padded[msg.length] = 0x80;
    const dv = new DataView(padded.buffer);
    const hi = Math.floor(bitLen / 0x100000000);
    const lo = bitLen >>> 0;
    dv.setUint32(paddedLen - 8, hi, false);
    dv.setUint32(paddedLen - 4, lo, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ ((~e) & g);
        const t1 = (h + S1 + ch + SHA_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    return [h0, h1, h2, h3, h4, h5, h6, h7]
      .map((x) => x.toString(16).padStart(8, "0"))
      .join("");
  }

  function witnessCanonicalJson(val) {
    if (val === null || val === undefined) return "null";
    if (typeof val === "boolean" || typeof val === "number") return JSON.stringify(val);
    if (typeof val === "string") return JSON.stringify(val);
    if (Array.isArray(val)) return "[" + val.map(witnessCanonicalJson).join(",") + "]";
    const keys = Object.keys(val).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + witnessCanonicalJson(val[k])).join(",") + "}";
  }

  // Matches witness.review.canonical_response_payload byte-for-byte.
  function witnessCanonicalResponsePayload(packet) {
    const rawResp = packet.respondent;
    const respNorm = (rawResp && typeof rawResp === "object") ? {
      display_name: String(rawResp.display_name || rawResp.id || ""),
      id: String(rawResp.id || ""),
      role: String(rawResp.role || "reviewer"),
    } : null;

    const sessionsNorm = (packet.sessions || []).map((s) => {
      let ansNorm = null;
      if (s.answers && typeof s.answers === "object" && Object.keys(s.answers).length > 0) {
        ansNorm = {};
        for (const k of Object.keys(s.answers).sort()) {
          ansNorm[String(k)] = s.answers[k] === null || s.answers[k] === undefined ? null : String(s.answers[k]);
        }
      }
      const findingsNorm = (s.findings || []).map((f) => ({
        finding_id: String(f.finding_id || ""),
        is_resolution: Boolean(f.is_resolution),
        note: String(f.note || ""),
        pin: Boolean(f.pin),
        reason_code: f.reason_code ? String(f.reason_code) : null,
        verdict: (f.verdict !== null && f.verdict !== undefined) ? String(f.verdict).trim().toLowerCase() : null,
      }));
      const rawRat = s.ratification;
      const ratNorm = (rawRat && typeof rawRat === "object") ? {
        approve: (rawRat.approve === null || rawRat.approve === undefined) ? null : Boolean(rawRat.approve),
        note: String(rawRat.note || ""),
      } : null;
      return {
        answers: ansNorm,
        findings: findingsNorm,
        ratification: ratNorm,
        round: s.round === undefined ? null : s.round,
        session_id: String(s.session_id || ""),
        spec_hash: s.spec_hash === undefined ? null : s.spec_hash,
        status: String(s.status || ""),
      };
    });

    return {
      format_version: String(packet.format_version || "1"),
      packet_sha256: String(packet.packet_sha256 || ""),
      respondent: respNorm,
      sessions: sessionsNorm,
    };
  }

  function witnessBuildResponsePayload(packet, appState) {
    const rId = String((appState.respondent && appState.respondent.id) || "").trim();
    const rName = String((appState.respondent && appState.respondent.display_name) || rId).trim();
    const rRole = String((appState.respondent && appState.respondent.role) || "reviewer").trim();
    const respondent = rId ? { id: rId, display_name: rName || rId, role: rRole || "reviewer" } : (packet.respondent || null);

    const sessions = (packet.sessions || []).map((s) => {
      const sd = (appState.sessions && appState.sessions[s.session_id]) || {};
      const out = {
        session_id: s.session_id,
        status: s.status,
        round: s.round,
        spec_hash: s.spec_hash === undefined ? null : s.spec_hash,
      };
      if (s.status === "awaiting_ambiguities") {
        const ans = {};
        for (const q of (s.ambiguities || [])) {
          const qid = q.question_id;
          if (!qid) continue;
          const v = (sd.answers && sd.answers[qid]) || "";
          ans[qid] = v.trim() ? v.trim() : null;
        }
        out.answers = ans;
      } else if (s.status === "awaiting_ratification") {
        const rat = sd.ratification || { approve: null, note: "" };
        out.ratification = {
          approve: (rat.approve === null || rat.approve === undefined) ? null : Boolean(rat.approve),
          note: String(rat.note || ""),
        };
      } else {
        out.findings = (s.findings || []).map((f) => {
          const fd = (sd.findings && sd.findings[f.finding_id]) || {};
          return {
            finding_id: f.finding_id,
            is_resolution: Boolean(f.is_resolution),
            verdict: fd.verdict || null,
            reason_code: fd.reason_code || null,
            note: String(fd.note || ""),
            pin: Boolean(fd.pin),
          };
        });
      }
      return out;
    });

    return {
      format_version: "1",
      packet_sha256: String(packet.packet_sha256 || ""),
      exported_at: packet.exported_at || null,
      responded_at: new Date().toISOString(),
      respondent,
      sessions,
    };
  }

  function witnessFinalizeResponse(packet, appState) {
    const resp = witnessBuildResponsePayload(packet, appState);
    const canon = witnessCanonicalJson(witnessCanonicalResponsePayload(resp));
    resp.response_sha256 = witnessSha256(canon);
    return resp;
  }

  // Expose core deterministic helpers for automated Node.js verification.
  globalThis.__witnessOffline = {
    witnessSha256,
    witnessCanonicalJson,
    witnessCanonicalResponsePayload,
    witnessBuildResponsePayload,
    witnessFinalizeResponse,
  };

  if (typeof document === "undefined" || !document.getElementById("witness-packet-data")) {
    return;
  }

  // -----------------------------------------------------------------------
  // Interactive Offline UI
  // -----------------------------------------------------------------------
  const packet = JSON.parse(document.getElementById("witness-packet-data").textContent || "{}");
  const storageKey = "witness_offline_review:" + (packet.packet_sha256 || "default");

  const $ = (sel) => document.querySelector(sel);
  function esc(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function loadInitialState() {
    const init = {
      respondent: packet.respondent
        ? {
            id: packet.respondent.id || "",
            display_name: packet.respondent.display_name || packet.respondent.id || "",
            role: packet.respondent.role || "reviewer",
          }
        : { id: "", display_name: "", role: "reviewer" },
      sessionIndex: 0,
      cardIndex: 0,
      sessions: {},
    };
    for (const s of (packet.sessions || [])) {
      const fMap = {};
      for (const f of (s.findings || [])) {
        fMap[f.finding_id] = {
          verdict: f.verdict || null,
          reason_code: f.reason_code || null,
          note: f.note || "",
          pin: Boolean(f.pin),
        };
      }
      init.sessions[s.session_id] = {
        findings: fMap,
        answers: Object.assign({}, s.answers || {}),
        ratification: s.ratification ? { approve: s.ratification.approve, note: s.ratification.note || "" } : { approve: null, note: "" },
      };
    }
    try {
      const savedRaw = localStorage.getItem(storageKey);
      if (savedRaw) {
        const saved = JSON.parse(savedRaw);
        if (saved && typeof saved === "object") {
          if (saved.respondent) init.respondent = { ...init.respondent, ...saved.respondent };
          if (saved.sessions) {
            for (const sid of Object.keys(init.sessions)) {
              if (saved.sessions[sid]) {
                init.sessions[sid] = {
                  findings: { ...init.sessions[sid].findings, ...(saved.sessions[sid].findings || {}) },
                  answers: { ...init.sessions[sid].answers, ...(saved.sessions[sid].answers || {}) },
                  ratification: saved.sessions[sid].ratification || init.sessions[sid].ratification,
                };
              }
            }
          }
        }
      }
    } catch {
      // localStorage may be blocked under strict file:// settings
    }
    return init;
  }

  const appState = loadInitialState();
  let showReceipt = false;

  function persist() {
    try {
      localStorage.setItem(storageKey, JSON.stringify(appState));
      const pill = $("#save-status-pill");
      if (pill) {
        pill.textContent = "Saved locally";
        pill.classList.remove("hidden");
      }
    } catch {
      // ignore
    }
  }

  function applyTheme(theme) {
    const t = theme === "night" ? "night" : "paper";
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem("witness_theme", t); } catch {}
    const btn = $("#theme-toggle-btn");
    if (btn) btn.textContent = t === "night" ? "Paper" : "Night";
  }

  function isFindingComplete(sess, f) {
    const fd = (appState.sessions[sess.session_id]?.findings || {})[f.finding_id];
    if (!fd || !fd.verdict) return false;
    if (fd.verdict === "reject" && !String(fd.note || "").trim()) return false;
    return true;
  }

  function sessionProgress(sess) {
    const sd = appState.sessions[sess.session_id] || {};
    if (sess.status === "awaiting_ambiguities") {
      const qs = sess.ambiguities || [];
      const done = qs.filter((q) => String((sd.answers || {})[q.question_id] || "").trim()).length;
      return { done, total: qs.length };
    }
    if (sess.status === "awaiting_ratification") {
      const ok = sd.ratification && sd.ratification.approve !== null && sd.ratification.approve !== undefined;
      const valid = ok && (sd.ratification.approve || String(sd.ratification.note || "").trim());
      return { done: valid ? 1 : 0, total: 1 };
    }
    const fs = sess.findings || [];
    const done = fs.filter((f) => isFindingComplete(sess, f)).length;
    return { done, total: fs.length };
  }

  function totalProgress() {
    let done = 0, total = 0;
    for (const s of (packet.sessions || [])) {
      const p = sessionProgress(s);
      done += p.done;
      total += p.total;
    }
    return { done, total };
  }

  function renderSessionTabs() {
    const wrap = $("#session-tabs");
    const sessions = packet.sessions || [];
    if (sessions.length <= 1) {
      wrap.classList.add("hidden");
      return;
    }
    wrap.classList.remove("hidden");
    wrap.innerHTML = sessions.map((s, idx) => {
      const p = sessionProgress(s);
      const cls = (!showReceipt && idx === appState.sessionIndex) ? "session-tab active" : "session-tab";
      return `<button type="button" class="${cls}" data-sess-idx="${idx}">${esc(s.method_name || s.session_id)} (${p.done}/${p.total})</button>`;
    }).join("");
  }

  function showOnly(id) {
    for (const vid of ["view-empty", "view-deck", "view-ambiguities", "view-ratify", "view-receipt"]) {
      const el = document.getElementById(vid);
      if (el) el.classList.toggle("hidden", vid !== id);
    }
  }

  function renderReasons(containerId, list, selectedCode, kind) {
    const el = document.getElementById(containerId);
    if (!el) return;
    el.innerHTML = (list || []).map((item) => {
      const sel = item.code === selectedCode ? "chip active" : "chip";
      return `<button type="button" class="${sel}" data-reason-kind="${kind}" data-reason-code="${esc(item.code)}">${esc(item.label)}</button>`;
    }).join("");
  }

  function render() {
    renderSessionTabs();
    const sessions = packet.sessions || [];
    const tp = totalProgress();
    const receiptBtn = $("#top-receipt-btn");
    if (receiptBtn) {
      receiptBtn.textContent = `Review & Export (${tp.done}/${tp.total})`;
      receiptBtn.disabled = tp.total === 0 || tp.done === 0;
    }

    if (!sessions.length) {
      showOnly("view-empty");
      return;
    }
    if (showReceipt) {
      renderReceiptView();
      return;
    }

    const sess = sessions[appState.sessionIndex] || sessions[0];
    const sd = appState.sessions[sess.session_id];

    if (sess.status === "awaiting_ambiguities") {
      showOnly("view-ambiguities");
      $("#ambig-method-title").textContent = sess.method_name || sess.session_id;
      $("#ambig-requirement").textContent = sess.requirement || "";
      $("#ambig-list").innerHTML = (sess.ambiguities || []).map((q, i) => `
        <div class="reason-drawer" style="margin-top:12px;">
          <label class="field-label">${i + 1}. ${esc(q.question || q.prompt || q.question_id)}</label>
          <textarea class="note-textarea" rows="2" data-ambig-qid="${esc(q.question_id)}" placeholder="Type your answer...">${esc((sd.answers || {})[q.question_id] || "")}</textarea>
        </div>
      `).join("");
      return;
    }

    if (sess.status === "awaiting_ratification") {
      showOnly("view-ratify");
      $("#ratify-method-title").textContent = sess.method_name || sess.session_id;
      $("#ratify-round-pill").textContent = `Round ${sess.round || 1}`;
      $("#ratify-requirement").textContent = sess.requirement || "";
      const exs = sess.ratification_examples || [];
      $("#ratify-examples-wrap").classList.toggle("hidden", !exs.length);
      $("#ratify-examples-list").innerHTML = exs.map((ex) => `
        <div class="example-row"><strong>${esc(ex.headline)}</strong><div class="small muted">${esc(ex.summary || "")}</div></div>
      `).join("");
      const rawDfy = sess.contract_summary && sess.contract_summary.raw_dfy;
      $("#ratify-contract-details").classList.toggle("hidden", !rawDfy);
      if (rawDfy) $("#ratify-contract-code").textContent = rawDfy;
      $("#ratify-note-input").value = (sd.ratification && sd.ratification.note) || "";
      $("#btn-ratify-approve").classList.toggle("selected", sd.ratification && sd.ratification.approve === true);
      $("#btn-ratify-redraft").classList.toggle("selected", sd.ratification && sd.ratification.approve === false);
      return;
    }

    // awaiting_confirmation or conflict_resolution
    const findings = sess.findings || [];
    if (!findings.length) {
      showOnly("view-empty");
      return;
    }
    if (appState.cardIndex >= findings.length) appState.cardIndex = findings.length - 1;
    if (appState.cardIndex < 0) appState.cardIndex = 0;

    showOnly("view-deck");
    const f = findings[appState.cardIndex];
    const pres = f.presentation || {};
    const fd = sd.findings[f.finding_id] || { verdict: null, reason_code: null, note: "", pin: false };
    const p = sessionProgress(sess);

    $("#deck-method-title").textContent = sess.method_name || sess.session_id;
    $("#deck-round-pill").textContent = `Round ${sess.round || 1}`;
    $("#deck-progress-pill").textContent = `Card ${appState.cardIndex + 1} of ${findings.length}`;
    $("#card-counter-label").textContent = `Card ${appState.cardIndex + 1} of ${findings.length}`;
    $("#deck-requirement-text").textContent = sess.requirement || "";
    const rawDfy = sess.contract_summary && sess.contract_summary.raw_dfy;
    $("#contract-details").classList.toggle("hidden", !rawDfy);
    if (rawDfy) $("#deck-contract-code").textContent = rawDfy;

    const catStamp = $("#card-category-stamp");
    catStamp.textContent = pres.category_label || `Category ${f.category || "B"}`;
    catStamp.className = `stamp ${pres.category_tone || "warn"}`;
    $("#card-title").textContent = pres.card_title || f.headline || "Edge Case";
    $("#card-category-subtitle").textContent = pres.category_subtitle || "";

    const inputRows = (pres.input_rows && pres.input_rows.length)
      ? pres.input_rows
      : Object.entries(f.inputs || {}).map(([k, v]) => ({ label: k, value: String(v) }));
    $("#card-inputs-table tbody").innerHTML = inputRows.length
      ? inputRows.map((r) => `<tr><td class="io-k">${esc(r.label)}</td><td class="io-v mono">${esc(r.value)}</td></tr>`).join("")
      : `<tr><td class="muted small" colspan="2">No inputs listed</td></tr>`;

    const outRow = pres.output_row || (f.output !== null && f.output !== undefined ? { value: String(f.output) } : null);
    if (outRow) {
      $("#card-output-heading").textContent = f.output_unique === false ? "Current Draft May Return" : "Current Draft Allows";
      $("#card-output-box").textContent = outRow.value;
    } else {
      $("#card-output-heading").textContent = "Scope Restriction";
      $("#card-output-box").textContent = "Excluded by draft";
    }

    $("#card-summary-text").textContent = pres.plain_summary || f.human_concern || f.headline || "";
    const conseq = pres.accept_consequence || "";
    $("#card-consequence-text").textContent = conseq;
    $("#card-consequence-text").classList.toggle("hidden", !conseq);

    const peerWrap = $("#card-peer-votes");
    const peers = f.prior_responses || [];
    if (peers.length) {
      peerWrap.classList.remove("hidden");
      peerWrap.innerHTML = `<div class="io-heading">Prior Responses</div>` + peers.map((pr) =>
        `<div class="small"><strong>${esc(pr.respondent_id || pr.decided_by || "reviewer")}</strong>: ${esc(pr.verdict || "")}${pr.note ? " — " + esc(pr.note) : ""}</div>`
      ).join("");
    } else {
      peerWrap.classList.add("hidden");
    }

    const qText = pres.decision_question || (outRow
      ? `Does returning ${outRow.value} for these inputs match your intent?`
      : "Does keeping this scope restriction in the current draft match your intent?");
    $("#card-decision-question").textContent = qText;

    $("#btn-accept").classList.toggle("selected", fd.verdict === "accept");
    $("#btn-reject").classList.toggle("selected", fd.verdict === "reject");
    $("#btn-defer").classList.toggle("selected", fd.verdict === "defer");

    const canPin = fd.verdict === "accept" && f.category !== "C" && outRow !== null;
    $("#accept-pin-drawer").classList.toggle("hidden", !canPin);
    $("#accept-pin-checkbox").checked = Boolean(fd.pin);
    $("#reject-drawer").classList.toggle("hidden", fd.verdict !== "reject");
    $("#defer-drawer").classList.toggle("hidden", fd.verdict !== "defer");

    renderReasons("reject-reason-chips", packet.reject_reasons || [], fd.reason_code, "reject");
    renderReasons("defer-reason-chips", packet.defer_reasons || [], fd.reason_code, "defer");
    $("#reject-note-input").value = fd.verdict === "reject" ? (fd.note || "") : "";
    $("#defer-note-input").value = fd.verdict === "defer" ? (fd.note || "") : "";
    const missingNote = fd.verdict === "reject" && !String(fd.note || "").trim();
    $("#reject-note-hint").classList.toggle("hidden", !missingNote);
    $("#reject-note-hint").textContent = missingNote ? "Please briefly explain what should happen instead." : "";

    $("#btn-prev-card").disabled = appState.cardIndex === 0;
    $("#btn-next-card").disabled = appState.cardIndex >= findings.length - 1;
    $("#card-pips").innerHTML = findings.map((item, idx) => {
      const done = isFindingComplete(sess, item);
      const cls = ["card-pip", idx === appState.cardIndex ? "active" : "", done ? "done" : ""].filter(Boolean).join(" ");
      return `<button type="button" class="${cls}" data-pip-idx="${idx}" title="Card ${idx + 1}">${idx + 1}</button>`;
    }).join("");

    $("#answered-count-label").textContent = `${p.done} / ${p.total}`;
    $("#btn-open-receipt").disabled = tp.done === 0;
  }

  function renderReceiptView() {
    showOnly("view-receipt");
    const rows = [];
    for (const s of (packet.sessions || [])) {
      const sd = appState.sessions[s.session_id] || {};
      const mname = s.method_name || s.session_id;
      if (s.status === "awaiting_ambiguities") {
        for (const q of (s.ambiguities || [])) {
          const val = (sd.answers || {})[q.question_id] || "";
          if (!String(val).trim()) continue;
          rows.push(`<div class="receipt-row"><div><strong>${esc(mname)}</strong> · ${esc(q.question || q.question_id)}<div class="small muted">${esc(val)}</div></div><span class="stamp info">ANSWERED</span></div>`);
        }
      } else if (s.status === "awaiting_ratification") {
        const rat = sd.ratification || {};
        if (rat.approve === null || rat.approve === undefined) continue;
        rows.push(`<div class="receipt-row"><div><strong>${esc(mname)}</strong><div class="small muted">${esc(rat.note || "")}</div></div><span class="stamp ${rat.approve ? "verified" : "warn"}">${rat.approve ? "CONFIRM & LOCK" : "REQUEST REDRAFT"}</span></div>`);
      } else {
        for (const f of (s.findings || [])) {
          const fd = (sd.findings || {})[f.finding_id] || {};
          if (!fd.verdict) continue;
          const label = fd.verdict === "accept" ? (fd.pin ? "YES (PINNED)" : "YES") : (fd.verdict === "reject" ? "NO — REVISE" : "DEFER");
          const cls = fd.verdict === "accept" ? "verified" : (fd.verdict === "reject" ? "danger" : "neutral");
          rows.push(`<div class="receipt-row"><div><strong>${esc(mname)}</strong> · ${esc((f.presentation && f.presentation.card_title) || f.headline)}<div class="small muted">${esc(fd.reason_code ? `[${fd.reason_code}] ` : "")}${esc(fd.note || "")}</div></div><span class="stamp ${cls}">${label}</span></div>`);
        }
      }
    }
    $("#receipt-summary-list").innerHTML = rows.length ? rows.join("") : `<div class="muted small">No decisions entered yet.</div>`;
    const finalized = witnessFinalizeResponse(packet, appState);
    $("#receipt-checksum").textContent = finalized.response_sha256;
    $("#receipt-challenge-sha").textContent = finalized.packet_sha256 || "—";
  }

  function downloadResponseJson() {
    const finalized = witnessFinalizeResponse(packet, appState);
    const actorSlug = ((finalized.respondent && finalized.respondent.id) || "reviewer").replace(/[^a-zA-Z0-9_-]/g, "_");
    const shortSha = (finalized.response_sha256 || "00000000").slice(0, 8);
    const filename = `witness-review-response-${actorSlug}-${shortSha}.json`;
    const blob = new Blob([JSON.stringify(finalized, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    $("#receipt-status").textContent = `Downloaded ${filename}. Send it back to your team or drop it into Witness Studio.`;
    $("#receipt-status").classList.remove("hidden");
  }

  function setVerdict(verdict) {
    const sess = (packet.sessions || [])[appState.sessionIndex];
    if (!sess) return;
    const f = (sess.findings || [])[appState.cardIndex];
    if (!f) return;
    const fd = appState.sessions[sess.session_id].findings[f.finding_id];
    fd.verdict = verdict;
    if (verdict !== "accept") fd.pin = false;
    persist();
    render();
  }

  // Init controls
  let savedTheme = "paper";
  try { savedTheme = localStorage.getItem("witness_theme") || "paper"; } catch {}
  applyTheme(savedTheme);

  $("#resp-id-input").value = appState.respondent.id || "";
  $("#resp-name-input").value = appState.respondent.display_name || "";
  $("#resp-role-input").value = appState.respondent.role || "reviewer";
  $("#resp-id-input").addEventListener("input", (e) => { appState.respondent.id = e.target.value.trim(); persist(); });
  $("#resp-name-input").addEventListener("input", (e) => { appState.respondent.display_name = e.target.value.trim(); persist(); });
  $("#resp-role-input").addEventListener("input", (e) => { appState.respondent.role = e.target.value.trim() || "reviewer"; persist(); });

  $("#theme-toggle-btn").addEventListener("click", () => {
    applyTheme(document.documentElement.getAttribute("data-theme") === "night" ? "paper" : "night");
  });
  $("#top-receipt-btn").addEventListener("click", () => { showReceipt = true; render(); });
  $("#btn-open-receipt").addEventListener("click", () => { showReceipt = true; render(); });
  $("#btn-back-to-deck").addEventListener("click", () => { showReceipt = false; render(); });
  $("#btn-accept").addEventListener("click", () => setVerdict("accept"));
  $("#btn-reject").addEventListener("click", () => setVerdict("reject"));
  $("#btn-defer").addEventListener("click", () => setVerdict("defer"));
  $("#accept-pin-checkbox").addEventListener("change", (e) => {
    const sess = packet.sessions[appState.sessionIndex];
    const f = sess.findings[appState.cardIndex];
    appState.sessions[sess.session_id].findings[f.finding_id].pin = Boolean(e.target.checked);
    persist();
  });
  $("#reject-note-input").addEventListener("input", (e) => {
    const sess = packet.sessions[appState.sessionIndex];
    const f = sess.findings[appState.cardIndex];
    appState.sessions[sess.session_id].findings[f.finding_id].note = e.target.value;
    persist();
    const missing = !e.target.value.trim();
    $("#reject-note-hint").classList.toggle("hidden", !missing);
    $("#answered-count-label").textContent = `${sessionProgress(sess).done} / ${sessionProgress(sess).total}`;
    const tp = totalProgress();
    $("#top-receipt-btn").textContent = `Review & Export (${tp.done}/${tp.total})`;
    $("#top-receipt-btn").disabled = tp.done === 0;
    $("#btn-open-receipt").disabled = tp.done === 0;
  });
  $("#defer-note-input").addEventListener("input", (e) => {
    const sess = packet.sessions[appState.sessionIndex];
    const f = sess.findings[appState.cardIndex];
    appState.sessions[sess.session_id].findings[f.finding_id].note = e.target.value;
    persist();
  });
  $("#btn-prev-card").addEventListener("click", () => { appState.cardIndex = Math.max(0, appState.cardIndex - 1); render(); });
  $("#btn-next-card").addEventListener("click", () => { appState.cardIndex += 1; render(); });
  $("#btn-ratify-approve").addEventListener("click", () => {
    const sess = packet.sessions[appState.sessionIndex];
    appState.sessions[sess.session_id].ratification.approve = true;
    persist(); render();
  });
  $("#btn-ratify-redraft").addEventListener("click", () => {
    const sess = packet.sessions[appState.sessionIndex];
    appState.sessions[sess.session_id].ratification.approve = false;
    persist(); render();
  });
  $("#ratify-note-input").addEventListener("input", (e) => {
    const sess = packet.sessions[appState.sessionIndex];
    appState.sessions[sess.session_id].ratification.note = e.target.value;
    persist();
  });
  $("#btn-download-json").addEventListener("click", downloadResponseJson);
  $("#btn-copy-json").addEventListener("click", async () => {
    const finalized = witnessFinalizeResponse(packet, appState);
    try {
      await navigator.clipboard.writeText(JSON.stringify(finalized, null, 2) + "\n");
      $("#receipt-status").textContent = "Copied checksummed response JSON to clipboard.";
      $("#receipt-status").classList.remove("hidden");
    } catch {
      $("#receipt-status").textContent = "Clipboard unavailable — use Download Response JSON.";
      $("#receipt-status").classList.remove("hidden");
    }
  });

  document.addEventListener("click", (e) => {
    const tab = e.target.closest("[data-sess-idx]");
    if (tab) {
      appState.sessionIndex = Number(tab.dataset.sessIdx);
      appState.cardIndex = 0;
      showReceipt = false;
      render();
      return;
    }
    const pip = e.target.closest("[data-pip-idx]");
    if (pip) {
      appState.cardIndex = Number(pip.dataset.pipIdx);
      render();
      return;
    }
    const rbtn = e.target.closest("[data-reason-code]");
    if (rbtn) {
      const sess = packet.sessions[appState.sessionIndex];
      const f = sess.findings[appState.cardIndex];
      const fd = appState.sessions[sess.session_id].findings[f.finding_id];
      fd.reason_code = fd.reason_code === rbtn.dataset.reasonCode ? null : rbtn.dataset.reasonCode;
      persist();
      render();
    }
  });

  document.addEventListener("input", (e) => {
    const amb = e.target.closest("[data-ambig-qid]");
    if (amb) {
      const sess = packet.sessions[appState.sessionIndex];
      appState.sessions[sess.session_id].answers[amb.dataset.ambigQid] = amb.value;
      persist();
      const tp = totalProgress();
      $("#top-receipt-btn").textContent = `Review & Export (${tp.done}/${tp.total})`;
      $("#top-receipt-btn").disabled = tp.done === 0;
    }
  });

  document.addEventListener("keydown", (e) => {
    const tag = (e.target && e.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || showReceipt) return;
    const sess = packet.sessions[appState.sessionIndex];
    if (!sess || (sess.status !== "awaiting_confirmation" && sess.status !== "conflict_resolution")) return;
    if (e.key === "a" || e.key === "A") setVerdict("accept");
    else if (e.key === "r" || e.key === "R") setVerdict("reject");
    else if (e.key === "d" || e.key === "D") setVerdict("defer");
    else if (e.key === "ArrowLeft") { appState.cardIndex = Math.max(0, appState.cardIndex - 1); render(); }
    else if (e.key === "ArrowRight") { appState.cardIndex += 1; render(); }
  });

  render();
})();
"""


def _safe_json_for_script(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("</", "<\\/")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_offline_review_html(packet: dict[str, Any], *, title: str | None = None) -> str:
    """Render a zero-dependency standalone HTML stakeholder review harness."""
    review_css = (_STATIC_DIR / "review.css").read_text(encoding="utf-8")
    # Strip external font @import rules so offline HTML makes zero network requests.
    review_css = re.sub(r"@import\s+url\(['\"]?https?://[^)]+\)\s*;?\s*", "", review_css, flags=re.IGNORECASE)
    favicon_bytes = (_STATIC_DIR / "favicon.svg").read_bytes()
    favicon_b64 = base64.b64encode(favicon_bytes).decode("ascii")
    favicon_uri = f"data:image/svg+xml;base64,{favicon_b64}"

    sessions = packet.get("sessions") or []
    default_title = title or (
        f"Witness Offline Review — {sessions[0].get('method_name', 'Session')}"
        if len(sessions) == 1
        else f"Witness Offline Review ({len(sessions)} items)"
    )
    safe_title = html.escape(default_title, quote=True)
    safe_packet = _safe_json_for_script(packet)

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="paper">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{safe_title}</title>
  <link rel="icon" type="image/svg+xml" href="{favicon_uri}" />
  <style>
{review_css}
{_OFFLINE_EXTRA_CSS}
  </style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <img src="{favicon_uri}" class="brand-logo" width="32" height="32" alt="Witness logo" />
      <div>
        <div class="brand-title">Witness <span class="brand-tag">OFFLINE</span></div>
        <div class="brand-sub">Offline Review Harness · Zero network required</div>
      </div>
    </div>
    <div class="topbar-controls">
      <span id="save-status-pill" class="stamp neutral hidden">Saved locally</span>
      <span class="offline-badge">Self-contained HTML</span>
      <button id="top-receipt-btn" class="btn btn-primary btn-sm" type="button" disabled>Review &amp; Export (0/0)</button>
      <button id="theme-toggle-btn" class="btn btn-ghost btn-sm" type="button">Night</button>
    </div>
  </header>

  <main class="review-shell">
    <div class="respondent-bar">
      <label>Reviewer ID <input id="resp-id-input" class="text-input" type="text" placeholder="e.g. alice" /></label>
      <label>Display Name <input id="resp-name-input" class="text-input" type="text" placeholder="Alice Smith" /></label>
      <label>Role <input id="resp-role-input" class="text-input" type="text" placeholder="legal / owner" /></label>
    </div>

    <div id="session-tabs" class="session-tabs hidden"></div>

    <section id="view-empty" class="card hidden">
      <h1>Nothing Pending Review</h1>
      <p class="muted">This offline packet contains zero items awaiting a decision.</p>
    </section>

    <section id="view-deck" class="hidden">
      <div class="card context-card">
        <div class="context-head">
          <div>
            <p class="eyebrow">Function Under Review</p>
            <h1 id="deck-method-title">Review</h1>
          </div>
          <div class="context-pills">
            <span id="deck-round-pill" class="stamp neutral">Round 1</span>
            <span id="deck-progress-pill" class="stamp info">Card 1 of 1</span>
          </div>
        </div>
        <details class="disclosure" open>
          <summary>Original Business Requirement</summary>
          <p id="deck-requirement-text" class="req-text"></p>
          <details id="contract-details" class="disclosure nested hidden">
            <summary>Inspect Formal Dafny Contract (Optional)</summary>
            <pre id="deck-contract-code" class="code-block"></pre>
          </details>
        </details>
      </div>

      <article class="card deck-card">
        <div class="finding-meta-row">
          <div class="finding-stamps">
            <span id="card-category-stamp" class="stamp warn">Potential Loophole</span>
            <span class="stamp verified">Verified by Dafny / Z3</span>
          </div>
          <span id="card-counter-label" class="mono small muted">Card 1 of 1</span>
        </div>

        <h2 id="card-title" class="card-title"></h2>
        <p id="card-category-subtitle" class="muted small"></p>

        <div class="io-grid">
          <div class="io-col">
            <div class="io-heading">Given (Inputs)</div>
            <table class="io-table" id="card-inputs-table"><tbody></tbody></table>
          </div>
          <div class="io-col io-col-output">
            <div class="io-heading" id="card-output-heading">Current Draft Allows</div>
            <div id="card-output-box" class="output-box"></div>
          </div>
        </div>

        <div class="rationale-box">
          <div class="io-heading">Why Witness Flagged This</div>
          <p id="card-summary-text" class="summary-text"></p>
          <p id="card-consequence-text" class="consequence-text hidden"></p>
        </div>

        <div id="card-peer-votes" class="peer-votes hidden"></div>

        <div class="decision-controls">
          <div class="io-heading">Your Decision</div>
          <p id="card-decision-question" class="decision-question"></p>
          <div class="verdict-buttons" role="group" aria-label="Decision verdict">
            <button id="btn-accept" class="verdict-btn verdict-accept" type="button">
              <span class="v-key">A</span>
              <span>Yes — Matches My Intent</span>
            </button>
            <button id="btn-reject" class="verdict-btn verdict-reject" type="button">
              <span class="v-key">R</span>
              <span>No — Change the Spec</span>
            </button>
            <button id="btn-defer" class="verdict-btn verdict-defer" type="button">
              <span class="v-key">D</span>
              <span>Defer / Ask Team</span>
            </button>
          </div>

          <div id="accept-pin-drawer" class="reason-drawer hidden">
            <label class="field-label" for="accept-pin-checkbox" style="display:flex;align-items:center;gap:8px;cursor:pointer;">
              <input id="accept-pin-checkbox" type="checkbox" />
              <span>Pin this exact output in the locked spec (prevents alternative valid outputs)</span>
            </label>
          </div>

          <div id="reject-drawer" class="reason-drawer hidden">
            <div class="io-heading">What's wrong with this behavior?</div>
            <div id="reject-reason-chips" class="reason-chips"></div>
            <label class="field-label" for="reject-note-input">What should happen instead? <span class="req-star">*required</span></label>
            <textarea id="reject-note-input" class="note-textarea" rows="3" placeholder="Explain what the rule should do instead."></textarea>
            <p id="reject-note-hint" class="error-line hidden"></p>
          </div>

          <div id="defer-drawer" class="reason-drawer hidden">
            <div class="io-heading">Why are you deferring this?</div>
            <div id="defer-reason-chips" class="reason-chips"></div>
            <label class="field-label" for="defer-note-input">Question or context for the team (optional)</label>
            <textarea id="defer-note-input" class="note-textarea" rows="2" placeholder="Optional context..."></textarea>
          </div>
        </div>
      </article>

      <nav class="deck-footer" aria-label="Card navigation">
        <div class="nav-arrows">
          <button id="btn-prev-card" class="btn btn-ghost" type="button">← Previous</button>
          <div id="card-pips" class="card-pips"></div>
          <button id="btn-next-card" class="btn btn-ghost" type="button">Next →</button>
        </div>
        <div class="submit-actions">
          <button id="btn-open-receipt" class="btn btn-primary" type="button" disabled>
            Review &amp; Export (<span id="answered-count-label">0 / 0</span>)
          </button>
        </div>
      </nav>
    </section>

    <section id="view-ambiguities" class="card hidden">
      <p class="eyebrow">Clarifications Needed</p>
      <h1 id="ambig-method-title">Clarify Requirements</h1>
      <p id="ambig-requirement" class="req-text"></p>
      <div id="ambig-list"></div>
    </section>

    <section id="view-ratify" class="card hidden">
      <div class="finding-meta-row">
        <span class="stamp info">Sign-Off Required</span>
        <span id="ratify-round-pill" class="stamp neutral">Round 1</span>
      </div>
      <h1 id="ratify-method-title">Confirm &amp; Lock Specification</h1>
      <p class="muted">Zero edge cases were flagged on this draft. Witness never silently locks behavior without your explicit confirmation.</p>
      <details class="disclosure" open>
        <summary>Business Requirement</summary>
        <p id="ratify-requirement" class="req-text"></p>
      </details>
      <div id="ratify-examples-wrap" class="hidden">
        <div class="io-heading">Examples Already Confirmed in Prior Rounds</div>
        <div id="ratify-examples-list" class="examples-list"></div>
      </div>
      <details id="ratify-contract-details" class="disclosure hidden">
        <summary>Inspect Formal Dafny Contract (Optional)</summary>
        <pre id="ratify-contract-code" class="code-block"></pre>
      </details>
      <div class="reason-drawer">
        <label class="field-label" for="ratify-note-input">Note or requested change (required if requesting a redraft)</label>
        <textarea id="ratify-note-input" class="note-textarea" rows="2"></textarea>
      </div>
      <div class="receipt-actions">
        <button id="btn-ratify-redraft" class="btn btn-ghost" type="button">Request Redraft</button>
        <button id="btn-ratify-approve" class="btn btn-primary" type="button">Confirm &amp; Lock Specification</button>
      </div>
    </section>

    <section id="view-receipt" class="card hidden">
      <p class="eyebrow">Export Checksummed Decisions</p>
      <h1>Review &amp; Export Your Response</h1>
      <p class="muted small">Download the checksummed JSON file below and send it back to your team or drop it into Witness Studio.</p>
      <div id="receipt-summary-list" class="receipt-list"></div>
      <div class="offline-response-box">
        <div>Challenge SHA-256: <span id="receipt-challenge-sha" class="checksum-pill"></span></div>
        <div style="margin-top:4px;">Response SHA-256: <span id="receipt-checksum" class="checksum-pill"></span></div>
      </div>
      <div class="receipt-actions" style="margin-top:16px;">
        <button id="btn-back-to-deck" class="btn btn-ghost" type="button">← Back to Cards</button>
        <button id="btn-copy-json" class="btn btn-ghost" type="button">Copy Response JSON</button>
        <button id="btn-download-json" class="btn btn-primary" type="button">Download Response JSON</button>
      </div>
      <p id="receipt-status" class="muted small hidden" style="margin-top:10px;"></p>
    </section>
  </main>

  <script id="witness-packet-data" type="application/json">{safe_packet}</script>
  <script>
{_OFFLINE_JS}
  </script>
</body>
</html>
"""
