// NetSentinel — Network Protection Console Application Logic

const VIEW_META = {
    overview:  { title: "Overview" },
    blocks:    { title: "Firewall Blocks" },
    devices:   { title: "Devices" },
    intel:     { title: "Threat Intel" },
    approvals: { title: "Approvals" },
    actions:   { title: "Action History" },
    audit:     { title: "Audit Ledger" },
    lab:       { title: "Lab & Tests" },
    allowlist: { title: "Allowlist" },
    system:    { title: "System Health" },
    "linked-devices": { title: "Linked Devices" },
    settings:  { title: "Settings" },
    esp32:     { title: "ESP32 Auxiliary" }
};

const MODE_LABELS = {
    MONITOR_ONLY:        { code: "Mode A", name: "Monitor",   dot: "dot-info" },
    ASSISTED_PROTECTION: { code: "Mode B", name: "Assisted",  dot: "dot-warning" },
    AUTOMATIC_TEMPORARY: { code: "Mode C", name: "Auto Temp", dot: "dot-success" },
    STRICT_PREVENTION:   { code: "Mode D", name: "Strict",    dot: "dot-danger" }
};

const state = {
    activeView: "overview",
    pollTimer: null,
    pendingModalUuid: null,
    confirmCallback: null,
    latestAuditHash: "",
    emergencyActive: false,
    dryRunActive: true,
    blockedTargets: [],
    blocksFilter: "active",
    blocksSort: "newest",
    blocksQuery: "",
    allowlist: [],
    allowlistQuery: "",
    devices: [],
    devicesQuery: "",
    actions: [],
    actionsFilter: "all",
    actionsQuery: "",
    auditEntries: [],
    auditQuery: "",
    scenarios: [],
    scenarioResults: {},
    soundEnabled: localStorage.getItem("netsentinel_sound") !== "off",
    audioCtx: null,
    prevCounts: null,
    prevTamper: false
};

localStorage.removeItem("netsentinel_auth");
localStorage.removeItem("netsentinel_user");

document.addEventListener("DOMContentLoaded", () => {
    initThemeToggle();
    bindUIEvents();
    checkAuthAndStart();
});

function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function getAuthHeaders(extra = {}) {
    const token = sessionStorage.getItem("netsentinel_auth");
    return token ? { ...extra, Authorization: `Bearer ${token}` } : { ...extra };
}

function formatTime(iso) {
    if (!iso) return "—";
    try { return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }); } catch { return "—"; }
}

function formatDuration(seconds) {
    const s = Math.max(0, Math.floor(Number(seconds) || 0));
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60), remS = s % 60;
    if (m < 60) return remS > 0 ? `${m}m ${remS}s` : `${m}m`;
    const h = Math.floor(m / 60), remM = m % 60;
    if (h < 24) return `${h}h ${remM}m`;
    return `${Math.floor(h / 24)}d ${h % 24}h`;
}

function formatBytes(bytes) {
    const n = Number(bytes);
    if (!isFinite(n) || n < 0) return "—";
    if (n < 1024) return `${n} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let val = n / 1024, i = 0;
    while (val >= 1024 && i < units.length - 1) { val /= 1024; i++; }
    return `${val.toFixed(1)} ${units[i]}`;
}

function getRiskLevel(score, explicitLevel) {
    if (explicitLevel) return String(explicitLevel).toLowerCase();
    const s = Number(score) || 0;
    if (s < 40) return "low";
    if (s < 60) return "medium";
    if (s < 80) return "high";
    return "critical";
}

function renderRiskCell(score, level) {
    const num = Math.max(0, Math.min(100, Number(score) || 0));
    const l = getRiskLevel(score, level);
    const safeLevel = ["low", "medium", "high", "critical"].includes(l) ? l : "low";
    return `<span class="risk-cell risk-${safeLevel}"><span class="risk-bar"><span class="risk-bar-fill" style="width:${num}%"></span></span><span>${escapeHtml(num.toFixed(1))}</span></span>`;
}

const STATUS_LABEL_MAP = {
    SUCCESS: "Success",
    FAILED: "Failed",
    ENFORCEMENT_FAILED: "Action failed",
    VERIFIED: "Verified",
    VERIFIED_BLOCKED: "Blocked",
    DRY_RUN: "Dry run",
    DRY_RUN_PREVIEW: "Preview",
    AUTHENTICATION_FAILED: "Authentication failed",
    PENDING: "Pending",
    IN_PROGRESS: "In progress",
    COMPLETED: "Completed",
    ERROR: "Error",
    WARNING: "Warning",
    SKIPPED: "Skipped",
    IDEMPOTENT_SKIPPED: "Skipped",
    SKIPPED_DRY_RUN: "Skipped (dry run)",
    NOT_APPLICABLE: "Not applicable",
    UNVERIFIED: "Unverified",
    ROLLED_BACK: "Rolled back",
    APPROVED: "Approved",
    AUTO_APPROVED: "Auto-approved",
    REJECTED: "Rejected",
    ACTIVE: "Active",
    TRUSTED: "Trusted",
    FRESH: "Fresh",
    ONLINE: "Online",
    HEALTHY: "Healthy",
    SECURED: "Secured",
    TRIPPED: "Tripped",
    OFFLINE: "Offline",
    PROCESSED: "Processed",
    TELEMETRY_RECORDED: "Recorded",
    SAFEGUARD: "Safeguard",
    SAFEGUARD_ALLOWLIST: "Allowlist protected",
    READY: "Ready",
    UNKNOWN: "Unknown",
    EXPIRED: "Expired",
    RELEASED: "Released"
};

const STATUS_VARIANT_MAP = {
    // Red (failed operations)
    FAILED: "danger",
    ENFORCEMENT_FAILED: "danger",
    AUTHENTICATION_FAILED: "danger",
    REJECTED: "danger",
    ERROR: "danger",
    TRIPPED: "danger",
    OFFLINE: "danger",
    // Green (successful operations)
    SUCCESS: "success",
    VERIFIED: "success",
    VERIFIED_BLOCKED: "success",
    COMPLETED: "success",
    APPROVED: "success",
    AUTO_APPROVED: "success",
    PASSED: "success",
    ACTIVE: "success",
    TRUSTED: "success",
    FRESH: "success",
    ONLINE: "success",
    HEALTHY: "success",
    SECURED: "success",
    PROCESSED: "success",
    TELEMETRY_RECORDED: "success",
    // Amber (warnings and previews)
    WARNING: "amber",
    DRY_RUN: "amber",
    DRY_RUN_PREVIEW: "amber",
    SKIPPED: "amber",
    IDEMPOTENT_SKIPPED: "amber",
    SKIPPED_DRY_RUN: "amber",
    RUNNING: "amber",
    STALE: "amber",
    // Neutral grey (pending or inactive states)
    PENDING: "neutral",
    IN_PROGRESS: "neutral",
    NOT_APPLICABLE: "neutral",
    UNVERIFIED: "neutral",
    ROLLED_BACK: "neutral",
    EXPIRED: "neutral",
    RELEASED: "neutral",
    READY: "neutral",
    UNKNOWN: "neutral",
    SAFEGUARD: "neutral",
    SAFEGUARD_ALLOWLIST: "neutral"
};

function formatStatusLabel(val) {
    const raw = String(val || "").trim();
    if (!raw || raw === "—") return "—";
    const key = raw.toUpperCase().replace(/[\s-]+/g, "_");
    if (STATUS_LABEL_MAP[key]) return STATUS_LABEL_MAP[key];
    // Convert technical UPPER_SNAKE_CASE strings to clean sentence case
    if (/^[A-Z0-9_]+$/.test(raw)) {
        const words = raw.toLowerCase().replace(/_/g, " ").trim();
        return words.charAt(0).toUpperCase() + words.slice(1);
    }
    return raw;
}

function statusVariant(val) {
    const raw = String(val || "").trim().toUpperCase().replace(/[\s-]+/g, "_");
    if (!raw || raw === "—") return "neutral";
    if (STATUS_VARIANT_MAP[raw]) return STATUS_VARIANT_MAP[raw];
    if (raw.includes("FAIL") || raw.includes("ERROR") || raw.includes("REJECT")) return "danger";
    if (raw.includes("VERIFIED") || raw.includes("SUCCESS") || raw.includes("PASS") || raw.includes("COMPLET")) return "success";
    if (raw.includes("WARN") || raw.includes("DRY_RUN") || raw.includes("PREVIEW") || raw.includes("SKIP") || raw.includes("STALE")) return "amber";
    return "neutral";
}

function renderStatusBadge(label, variant = "") {
    const v = variant || statusVariant(label);
    const display = formatStatusLabel(label);
    return `<span class="status-badge status-${escapeHtml(v)}">${escapeHtml(display)}</span>`;
}

function renderPill(label, variant = "") {
    return renderStatusBadge(label, variant);
}

function setStatusBadge(elOrId, label, variant = "") {
    const el = typeof elOrId === "string" ? document.getElementById(elOrId) : elOrId;
    if (!el) return;
    const v = variant || statusVariant(label);
    el.className = `status-badge status-${v}`;
    el.textContent = formatStatusLabel(label);
}

function setMeter(barId, percent) {
    const el = document.getElementById(barId);
    if (!el) return;
    const p = Math.max(0, Math.min(100, Number(percent) || 0));
    el.style.width = `${p}%`;
    el.classList.remove("fill-warning", "fill-danger");
    if (p >= 85) el.classList.add("fill-danger");
    else if (p >= 70) el.classList.add("fill-warning");
}

function copyText(text, label = "Copied") {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => showToast(label, "", "success")).catch(() => fallbackCopy(text, () => showToast(label, "", "success")));
    } else {
        fallbackCopy(text, () => showToast(label, "", "success"));
    }
}

function fallbackCopy(text, cb) {
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); if (cb) cb(); } catch {}
    ta.remove();
}

function showToast(title, message = "", type = "info") {
    const stack = document.getElementById("toastStack");
    if (!stack) return;
    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;
    toast.innerHTML = `<span class="toast-dot"></span><div class="toast-body"><div class="toast-title">${escapeHtml(title)}</div>${message ? `<div class="toast-msg">${escapeHtml(message)}</div>` : ""}</div><button type="button" class="toast-close" aria-label="Dismiss">&times;</button>`;
    toast.querySelector(".toast-close").addEventListener("click", () => toast.remove());
    stack.appendChild(toast);
    setTimeout(() => { if (toast.parentNode) toast.remove(); }, 4200);
}

function openConfirmModal({ title, message, confirmLabel = "Confirm", danger = true, onConfirm }) {
    document.getElementById("confirmModalTitle").textContent = title;
    document.getElementById("confirmModalMessage").textContent = message;
    const btn = document.getElementById("btnConfirmAccept");
    btn.textContent = confirmLabel;
    btn.className = danger ? "btn btn-danger" : "btn btn-primary";
    state.confirmCallback = onConfirm;
    document.getElementById("confirmModal").classList.add("open");
}

function closeConfirmModal() { document.getElementById("confirmModal").classList.remove("open"); state.confirmCallback = null; }
function closeApprovalModal() { document.getElementById("approvalModal").classList.remove("open"); state.pendingModalUuid = null; }
function openAllowlistModal() { document.getElementById("allowlistForm").reset(); document.getElementById("allowlistModal").classList.add("open"); setTimeout(() => document.getElementById("allowAssetValue").focus(), 40); }
function closeAllowlistModal() { document.getElementById("allowlistModal").classList.remove("open"); }

function getEffectiveTheme() { return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light"; }
function updateThemeIcons() {
    const isDark = getEffectiveTheme() === "dark";
    const sun = document.getElementById("iconSun"), moon = document.getElementById("iconMoon");
    if (sun) sun.style.display = isDark ? "block" : "none";
    if (moon) moon.style.display = isDark ? "none" : "block";
}
function initThemeToggle() {
    updateThemeIcons();
    document.getElementById("btnThemeToggle")?.addEventListener("click", () => {
        const next = getEffectiveTheme() === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        localStorage.setItem("netsentinel_theme", next);
        updateThemeIcons();
    });
}

function ensureAudioContext() {
    if (!state.audioCtx) { const Ctx = window.AudioContext || window.webkitAudioContext; if (Ctx) state.audioCtx = new Ctx(); }
    if (state.audioCtx && state.audioCtx.state === "suspended") state.audioCtx.resume().catch(() => {});
    return state.audioCtx;
}

function playAlertBeep(level = "medium") {
    if (!state.soundEnabled) return;
    const ctx = ensureAudioContext(); if (!ctx) return;
    const presets = { critical: { freq: 1480, pulses: 3, dur: 0.14, gap: 0.08 }, high: { freq: 1180, pulses: 2, dur: 0.13, gap: 0.08 }, medium: { freq: 880, pulses: 1, dur: 0.14, gap: 0.06 }, low: { freq: 660, pulses: 1, dur: 0.09, gap: 0.05 } };
    const cfg = presets[String(level).toLowerCase()] || presets.medium;
    const now = ctx.currentTime;
    for (let i = 0; i < cfg.pulses; i++) {
        const start = now + i * (cfg.dur + cfg.gap);
        const osc = ctx.createOscillator(), gain = ctx.createGain();
        osc.type = "triangle"; osc.frequency.setValueAtTime(cfg.freq, start);
        gain.gain.setValueAtTime(0.001, start); gain.gain.exponentialRampToValueAtTime(0.18, start + 0.015); gain.gain.exponentialRampToValueAtTime(0.001, start + cfg.dur);
        osc.connect(gain); gain.connect(ctx.destination); osc.start(start); osc.stop(start + cfg.dur + 0.01);
    }
}

function updateSoundIcons() {
    const on = document.getElementById("iconSoundOn"), off = document.getElementById("iconSoundOff");
    if (on) on.style.display = state.soundEnabled ? "block" : "none";
    if (off) off.style.display = state.soundEnabled ? "none" : "block";
}

function navigateTo(view, updateHash = true) {
    if (!VIEW_META[view]) view = "overview";
    state.activeView = view;
    document.querySelectorAll(".view-pane").forEach(el => el.classList.toggle("active", el.id === `view-${view}`));
    document.querySelectorAll(".nav-item[data-nav]").forEach(btn => btn.classList.toggle("active", btn.dataset.nav === view));
    document.getElementById("topbarTitle").textContent = VIEW_META[view].title;
    document.getElementById("sidebar").classList.remove("open");
    document.getElementById("sidebarBackdrop").classList.remove("open");
    document.getElementById("btnMobileMenu")?.setAttribute("aria-expanded", "false");
    if (updateHash && window.location.hash !== `#${view}`) history.pushState(null, "", `#${view}`);
    if (view === "system") { fetchSystemHealth(); fetchEvidenceVault(); }
    else if (view === "intel") { fetchThreatIntelFeed(); }
    else if (view === "settings") { fetchSettingsStorage(); fetchServiceSettings(); }
    else if (view === "linked-devices") { fetchLanAccess(); }
    else if (view === "overview") { fetchLanAccess(); }
}

function bindUIEvents() {
    document.addEventListener("click", (e) => {
        const navEl = e.target.closest("[data-nav]");
        if (navEl) { e.preventDefault(); navigateTo(navEl.dataset.nav); return; }
        if (e.target.closest(".btn-run-all-scenarios")) { runAllLabScenarios(); return; }
        if (e.target.closest(".btn-run-tests")) { runFullTestSuite(); return; }
        if (e.target.closest("#btnClearHistoryLogs")) { clearHistoryAndLogs(); return; }
        if (e.target.closest("#btnRefreshServiceLogs")) { refreshServiceLogs(); return; }
        if (e.target.closest("#btnRefreshLanQr")) { fetchLanAccess(document.getElementById("lanInterfaceSelect")?.value || ""); return; }
        if (e.target.closest("#btnCopyLanUrl") || e.target.closest("#btnOverviewCopyLanUrl")) { copyLanUrl(); return; }
        const svcBtn = e.target.closest("[data-service-action]");
        if (svcBtn) { runServiceAction(svcBtn.dataset.serviceAction); return; }
    });
    window.addEventListener("hashchange", () => { const h = window.location.hash.replace("#", ""); if (VIEW_META[h]) navigateTo(h, false); });
    const mobileBtn = document.getElementById("btnMobileMenu"), backdrop = document.getElementById("sidebarBackdrop");
    mobileBtn?.addEventListener("click", () => {
        const isOpen = document.getElementById("sidebar").classList.toggle("open");
        backdrop.classList.toggle("open", isOpen);
        mobileBtn.setAttribute("aria-expanded", String(isOpen));
    });
    backdrop?.addEventListener("click", () => {
        document.getElementById("sidebar").classList.remove("open");
        backdrop.classList.remove("open");
        mobileBtn?.setAttribute("aria-expanded", "false");
    });
    const hwMini = document.getElementById("sidebarHwStatus");
    if (hwMini) {
        hwMini.addEventListener("click", () => navigateTo("esp32"));
        hwMini.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); navigateTo("esp32"); } });
    }
    document.getElementById("btnLogout")?.addEventListener("click", handleLogout);
    document.getElementById("topbarModeSelect")?.addEventListener("change", (e) => setProtectionMode(e.target.value));
    document.getElementById("btnToggleDryRun")?.addEventListener("click", toggleDryRun);
    document.getElementById("btnEmergencyStop")?.addEventListener("click", triggerEmergencyStop);
    document.getElementById("btnBannerClearStop")?.addEventListener("click", triggerEmergencyStop);
    document.getElementById("simulateThreatForm")?.addEventListener("submit", handleThreatSimulation);
    document.getElementById("phishingLabForm")?.addEventListener("submit", handlePhishingLabTest);
    document.getElementById("filterBlocksInput")?.addEventListener("input", (e) => { state.blocksQuery = e.target.value.trim().toLowerCase(); renderBlockedTargets(); });
    document.getElementById("sortBlocksSelect")?.addEventListener("change", (e) => { state.blocksSort = e.target.value; renderBlockedTargets(); });
    document.querySelectorAll("#blocksFilterTabs .filter-tab").forEach(tab => {
        tab.addEventListener("click", () => {
            document.querySelectorAll("#blocksFilterTabs .filter-tab").forEach(t => t.classList.remove("active"));
            tab.classList.add("active"); state.blocksFilter = tab.dataset.filter; renderBlockedTargets();
        });
    });
    document.getElementById("filterAllowlistInput")?.addEventListener("input", (e) => { state.allowlistQuery = e.target.value.trim().toLowerCase(); renderAllowlist(); });
    document.getElementById("filterDevicesInput")?.addEventListener("input", (e) => { state.devicesQuery = e.target.value.trim().toLowerCase(); renderDevices(); });
    document.getElementById("filterActionsInput")?.addEventListener("input", (e) => { state.actionsQuery = e.target.value.trim().toLowerCase(); renderActions(); });
    document.querySelectorAll("#actionsFilterTabs .filter-tab").forEach(tab => {
        tab.addEventListener("click", () => {
            document.querySelectorAll("#actionsFilterTabs .filter-tab").forEach(t => t.classList.remove("active"));
            tab.classList.add("active"); state.actionsFilter = tab.dataset.filter; renderActions();
        });
    });
    document.getElementById("filterAuditInput")?.addEventListener("input", (e) => { state.auditQuery = e.target.value.trim().toLowerCase(); renderAuditEntries(); });
    document.getElementById("btnVerifyAuditChain")?.addEventListener("click", verifyAuditChainInteractive);
    document.getElementById("btnOvVerifyChain")?.addEventListener("click", verifyAuditChainInteractive);
    document.getElementById("btnRefreshAudit")?.addEventListener("click", () => { fetchAuditEntries(); showToast("Audit ledger refreshed", "", "info"); });
    document.getElementById("auditHashCopyBtn")?.addEventListener("click", () => copyText(state.latestAuditHash, "SHA-256 hash copied"));
    document.getElementById("ovHashCopyBtn")?.addEventListener("click", () => copyText(state.latestAuditHash, "SHA-256 hash copied"));
    document.getElementById("btnAddAllowlist")?.addEventListener("click", openAllowlistModal);
    document.getElementById("btnCloseAllowlistModal")?.addEventListener("click", closeAllowlistModal);
    document.getElementById("btnCancelAllowlist")?.addEventListener("click", closeAllowlistModal);
    document.getElementById("allowlistForm")?.addEventListener("submit", handleAddAllowlist);
    document.getElementById("btnCloseApprovalModal")?.addEventListener("click", closeApprovalModal);
    document.getElementById("btnModalReject")?.addEventListener("click", async () => { if (!state.pendingModalUuid) return; const id = state.pendingModalUuid; closeApprovalModal(); await decideApproval(id, false); });
    document.getElementById("btnModalApprove")?.addEventListener("click", async () => { if (!state.pendingModalUuid) return; const id = state.pendingModalUuid; closeApprovalModal(); await decideApproval(id, true); });
    document.getElementById("btnCloseConfirmModal")?.addEventListener("click", closeConfirmModal);
    document.getElementById("btnConfirmCancel")?.addEventListener("click", closeConfirmModal);
    document.getElementById("btnConfirmAccept")?.addEventListener("click", async () => { const cb = state.confirmCallback; closeConfirmModal(); if (cb) await cb(); });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") { closeApprovalModal(); closeConfirmModal(); closeAllowlistModal(); } });
    ["approvalModal", "confirmModal", "allowlistModal"].forEach(id => {
        document.getElementById(id)?.addEventListener("click", (e) => { if (e.target.id === id) { closeApprovalModal(); closeConfirmModal(); closeAllowlistModal(); } });
    });
    updateSoundIcons();
    document.getElementById("btnSoundToggle")?.addEventListener("click", () => {
        state.soundEnabled = !state.soundEnabled; localStorage.setItem("netsentinel_sound", state.soundEnabled ? "on" : "off"); updateSoundIcons();
        if (state.soundEnabled) { playAlertBeep("low"); showToast("Audio alerts enabled", "Speaker beep active for detected threats.", "success"); }
        else showToast("Audio alerts muted", "", "info");
    });
    document.getElementById("btnTestEmail")?.addEventListener("click", testEmailConnection);
    document.getElementById("btnExportReport")?.addEventListener("click", exportIncidentReport);
    document.getElementById("btnSimulateBatch")?.addEventListener("click", simulateEnterpriseBatch);
    document.getElementById("btnRefreshIntel")?.addEventListener("click", fetchThreatIntelFeed);
    document.getElementById("intelLookupForm")?.addEventListener("submit", handleIntelLookup);
    document.getElementById("btnRefreshEvidence")?.addEventListener("click", fetchEvidenceVault);
}

async function checkAuthAndStart() {
    const token = sessionStorage.getItem("netsentinel_auth");
    if (!token) { window.location.replace("/login"); return; }
    try {
        const res = await fetch("/api/session/verify", { headers: getAuthHeaders() });
        if (!res.ok) { sessionStorage.clear(); window.location.replace("/login?reason=restarted"); return; }
        const data = await res.json();
        const user = data.username || sessionStorage.getItem("netsentinel_user") || "admin";
        document.getElementById("currentLoggedUser").textContent = user;
        document.getElementById("operatorAvatar").textContent = user.slice(0, 2).toUpperCase();
    } catch { window.location.replace("/login"); return; }
    const initialHash = window.location.hash.replace("#", "");
    if (VIEW_META[initialHash]) navigateTo(initialHash, false);
    fetchDashboardData(); fetchLabStatus(); fetchSystemHealth();
    state.pollTimer = setInterval(fetchDashboardData, 3500);
}

async function handleLogout() {
    try { await fetch("/api/logout", { method: "POST", headers: getAuthHeaders() }); } catch {}
    sessionStorage.clear(); if (state.pollTimer) clearInterval(state.pollTimer); window.location.replace("/login");
}

async function fetchDashboardData() {
    try {
        const res = await fetch("/api/status", { headers: getAuthHeaders() });
        if (res.status === 401) { sessionStorage.clear(); window.location.replace("/login?reason=restarted"); return; }
        if (res.ok) updateStatusUI(await res.json());
    } catch (e) { console.error("fetchDashboardData error:", e); }
    await Promise.allSettled([fetchBlockedTargets(), fetchApprovals(), fetchQuarantined(), fetchDevices(), fetchRecentActions(), fetchAllowlist(), fetchAuditEntries()]);
    if (state.activeView === "system") { fetchSystemHealth(); fetchEvidenceVault(); }
    else if (state.activeView === "intel") { fetchThreatIntelFeed(); }
    else if (state.activeView === "settings") { fetchSettingsStorage(); fetchServiceSettings(); }
}

function renderServiceSettings(data) {
    if (!data) return;
    const svc = data.service || {};
    const prefs = data.preferences || {};
    const hlth = data.protection_health || {};

    const stateBadge = document.getElementById("serviceStateBadge");
    const isDegraded = svc.running && (hlth.health === "degraded" || hlth.health === "unavailable");
    const label = !svc.running ? "Stopped" : (isDegraded ? "Degraded" : "Running");
    const badgeClass = !svc.running ? "status-neutral" : (isDegraded ? "status-amber" : "status-success");
    if (stateBadge) {
        stateBadge.textContent = label;
        stateBadge.className = `status-badge ${badgeClass}`;
    }

    const backendEl = document.getElementById("serviceBackend");
    if (backendEl) backendEl.textContent = `${svc.platform || "—"} / ${svc.backend || "—"} (${svc.service_name || "netsentinel"})`;

    const pidEl = document.getElementById("servicePidUptime");
    if (pidEl) {
        const pidTxt = svc.pid ? `PID ${svc.pid}` : "No PID";
        const upTxt = svc.uptime_seconds != null ? `${svc.uptime_seconds}s` : "—";
        pidEl.textContent = `${pidTxt} • ${upTxt}`;
    }

    const errRow = document.getElementById("serviceErrorRow");
    const errEl = document.getElementById("serviceLastError");
    if (errRow && errEl) {
        if (svc.last_error) {
            errRow.style.display = "";
            errEl.textContent = svc.last_error;
        } else {
            errRow.style.display = "none";
        }
    }

    const map = {
        toggleRunInBackground: Boolean(prefs.run_in_background),
        toggleStartOnAppLaunch: Boolean(prefs.start_on_app_launch),
        toggleStartAtSystemBoot: Boolean(prefs.start_at_system_boot),
        toggleLaunchDashboardAtLogin: Boolean(prefs.launch_dashboard_at_login),
    };
    Object.entries(map).forEach(([id, val]) => {
        const el = document.getElementById(id);
        if (el) el.checked = val;
    });

    const logsEl = document.getElementById("serviceLogsPre");
    if (logsEl && Array.isArray(svc.recent_logs)) {
        logsEl.textContent = svc.recent_logs.length ? svc.recent_logs.join("\n") : "No service log entries yet.";
    }
}

async function fetchServiceSettings() {
    try {
        const res = await fetch("/api/settings/service?include_logs=true&log_lines=40", { headers: getAuthHeaders() });
        if (!res.ok) return;
        const data = await res.json();
        renderServiceSettings(data);
    } catch (e) { console.error("fetchServiceSettings error:", e); }
}

async function updateServicePreference(prefKey, value) {
    try {
        const res = await fetch("/api/settings/service/preferences", {
            method: "POST",
            headers: { "Content-Type": "application/json", ...getAuthHeaders() },
            body: JSON.stringify({ [prefKey]: value, operator: state.currentUser || "OPERATOR" }),
        });
        const data = await res.json();
        renderServiceSettings(data);
        if (data.warnings && data.warnings.length) {
            showToast("Startup setting warning", data.warnings.join(" "), "warning");
        } else {
            showToast("Startup setting updated", `${prefKey} set to ${value ? "enabled" : "disabled"}.`, "success");
        }
    } catch (e) {
        showToast("Update failed", e.message || "Could not update startup preference.", "danger");
        await fetchServiceSettings();
    }
}

async function runServiceAction(action) {
    try {
        const res = await fetch("/api/settings/service/action", {
            method: "POST",
            headers: { "Content-Type": "application/json", ...getAuthHeaders() },
            body: JSON.stringify({ action, operator: state.currentUser || "OPERATOR" }),
        });
        const data = await res.json();
        showToast(
            data.success ? `Service: ${action}` : `Service ${action} failed`,
            data.message || "Completed.",
            data.success ? "success" : (data.requires_elevation ? "warning" : "danger")
        );
        await fetchServiceSettings();
    } catch (e) {
        showToast("Service action error", e.message || "Request failed.", "danger");
    }
}

async function refreshServiceLogs() {
    try {
        const res = await fetch("/api/settings/service/logs?lines=60", { headers: getAuthHeaders() });
        if (!res.ok) return;
        const data = await res.json();
        const logsEl = document.getElementById("serviceLogsPre");
        if (logsEl) {
            const lines = Array.isArray(data.lines) ? data.lines : [];
            logsEl.textContent = lines.length ? lines.join("\n") : "No service log entries yet.";
        }
    } catch (e) { console.error("refreshServiceLogs error:", e); }
}

document.addEventListener("change", (e) => {
    const input = e.target.closest("[data-pref-key]");
    if (input) {
        updateServicePreference(input.dataset.prefKey, input.checked);
        return;
    }
    if (e.target.id === "lanInterfaceSelect") {
        updateLanConfig({ selected_ip: e.target.value });
        return;
    }
    if (e.target.id === "toggleLanAccessEnabled") {
        updateLanConfig({ enabled: e.target.checked });
    }
});

let _lastLanUrl = "";

function renderLanAccess(data) {
    if (!data) return;
    _lastLanUrl = data.dashboard_url || "";

    const ovBadge = document.getElementById("overviewLanBadge");
    const ovUrl = document.getElementById("overviewLanUrl");
    if (ovBadge) {
        ovBadge.textContent = data.available ? "LAN Ready" : (data.lan_access_enabled ? "No LAN IP" : "Disabled");
        ovBadge.className = `status-badge ${data.available ? "status-success" : "status-amber"}`;
    }
    if (ovUrl) ovUrl.textContent = data.dashboard_url || "Localhost only";

    const badge = document.getElementById("lanAccessStatusBadge");
    if (badge) {
        badge.textContent = data.available ? "LAN Ready" : (data.lan_access_enabled ? "No LAN IP" : "LAN Disabled");
        badge.className = `status-badge ${data.available ? "status-success" : (data.lan_access_enabled ? "status-amber" : "status-danger")}`;
    }

    const img = document.getElementById("lanQrImg");
    const placeholder = document.getElementById("lanQrPlaceholder");
    if (img && placeholder) {
        if (data.available && data.qr_data_uri) {
            img.src = data.qr_data_uri;
            img.style.display = "block";
            placeholder.style.display = "none";
        } else {
            img.style.display = "none";
            placeholder.style.display = "block";
            placeholder.textContent = (data.warnings && data.warnings[0]) || "QR code unavailable.";
        }
    }

    const urlEl = document.getElementById("lanDashboardUrl");
    if (urlEl) urlEl.textContent = data.dashboard_url || "Disabled / Unavailable";

    const selIface = Array.isArray(data.interfaces)
        ? data.interfaces.find((i) => i.ip === data.selected_ip)
        : null;
    const connIfaceEl = document.getElementById("lanConnInterface");
    if (connIfaceEl) connIfaceEl.textContent = selIface ? selIface.interface : "—";
    const connIpEl = document.getElementById("lanConnIp");
    if (connIpEl) connIpEl.textContent = data.selected_ip || "Unavailable";
    const connPortEl = document.getElementById("lanConnPort");
    if (connPortEl) connPortEl.textContent = data.port ? String(data.port) : "8000";
    const connStatusEl = document.getElementById("lanConnStatus");
    if (connStatusEl) {
        connStatusEl.textContent = data.available
            ? "Enabled & Reachable"
            : (data.lan_access_enabled ? "Enabled (No active LAN IP)" : "Disabled (Localhost only)");
    }

    const sel = document.getElementById("lanInterfaceSelect");
    if (sel && Array.isArray(data.interfaces)) {
        const currentVal = data.selected_ip || "";
        sel.innerHTML = "";
        if (!data.interfaces.length) {
            const opt = document.createElement("option");
            opt.value = "";
            opt.textContent = "No active LAN interface found";
            sel.appendChild(opt);
        } else {
            data.interfaces.forEach((iface) => {
                const opt = document.createElement("option");
                opt.value = iface.ip;
                opt.textContent = `${iface.interface} — ${iface.ip}${iface.is_primary ? " (Primary)" : ""}`;
                if (iface.ip === currentVal) opt.selected = true;
                sel.appendChild(opt);
            });
        }
    }

    const toggle = document.getElementById("toggleLanAccessEnabled");
    if (toggle) toggle.checked = Boolean(data.lan_access_enabled);

    const banner = document.getElementById("lanSecurityBanner");
    if (banner) {
        const httpNote = data.plain_http_warning
            ? "Plain HTTP does not encrypt network traffic on the local network; enable TLS/HTTPS on untrusted networks."
            : "TLS/HTTPS encryption is active for local network traffic.";
        banner.innerHTML = `<strong>Security Notice:</strong> Authentication is required on the second device (no credentials or tokens are embedded in the QR code). ${httpNote}`;
    }

    const diag = data.diagnostics || {};
    const osEl = document.getElementById("lanDiagOs");
    if (osEl) osEl.textContent = diag.os || "—";
    const fwHintEl = document.getElementById("lanFirewallHint");
    if (fwHintEl) fwHintEl.textContent = diag.firewall_rule_hint || "—";
    const isoEl = document.getElementById("lanIsolationNotes");
    if (isoEl) isoEl.textContent = Array.isArray(diag.isolation_notes) ? diag.isolation_notes.join(" ") : "—";
}

async function fetchLanAccess(interfaceIp = "") {
    const placeholder = document.getElementById("lanQrPlaceholder");
    const badge = document.getElementById("lanAccessStatusBadge");
    try {
        const qs = interfaceIp ? `?interface_ip=${encodeURIComponent(interfaceIp)}` : "";
        const res = await fetch(`/api/system/lan-access${qs}`, { headers: getAuthHeaders() });
        if (!res.ok) {
            let detail = `HTTP ${res.status}`;
            try {
                const errBody = await res.json();
                if (errBody && errBody.detail) detail = errBody.detail;
            } catch {}
            if (placeholder) {
                placeholder.style.display = "block";
                placeholder.textContent = `Unable to load QR code (${detail}).`;
            }
            if (badge) {
                badge.textContent = "Error";
                badge.className = "status-badge status-danger";
            }
            return;
        }
        const data = await res.json();
        renderLanAccess(data);
    } catch (e) {
        console.error("fetchLanAccess error:", e);
        if (placeholder) {
            placeholder.style.display = "block";
            placeholder.textContent = `Unable to load QR code: ${e.message || "Network error"}`;
        }
    }
}

async function updateLanConfig(updates) {
    try {
        const res = await fetch("/api/system/lan-access/config", {
            method: "POST",
            headers: { "Content-Type": "application/json", ...getAuthHeaders() },
            body: JSON.stringify({ ...updates, operator: state.currentUser || "OPERATOR" }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "Failed to update LAN access");
        renderLanAccess(data);
        showToast("LAN access updated", data.lan_access_enabled ? `QR ready for ${data.dashboard_url || "LAN"}` : "LAN access disabled (localhost only).", "success");
    } catch (e) {
        showToast("LAN update failed", e.message || "Error updating LAN settings.", "danger");
        await fetchLanAccess();
    }
}

async function copyLanUrl() {
    if (!_lastLanUrl) {
        showToast("No LAN URL", "Enable LAN access or connect to a local network first.", "warning");
        return;
    }
    try {
        await navigator.clipboard.writeText(_lastLanUrl);
        showToast("URL copied", _lastLanUrl, "success");
    } catch {
        showToast("Copy URL", _lastLanUrl, "info");
    }
}

async function fetchSettingsStorage() {
    try {
        const res = await fetch("/api/settings/storage", { headers: getAuthHeaders() });
        if (!res.ok) return;
        const data = await res.json();
        document.getElementById("settingsRetentionPolicy").textContent = data.retention_policy || "Saved locally until cleared by operator";
        document.getElementById("settingsDbPath").textContent = data.db_path || "—";
        document.getElementById("settingsLogsDir").textContent = data.logs_dir || "—";
        document.getElementById("settingsEvidenceDir").textContent = data.evidence_dir || "—";
        const c = data.counts || {};
        document.getElementById("settingsActionsCount").textContent = `${c.response_actions ?? 0} actions (${c.audit_entries ?? 0} audit entries)`;
        document.getElementById("settingsFilesCount").textContent = `${c.log_files ?? 0} log file(s) / ${c.evidence_files ?? 0} evidence file(s)`;
    } catch (e) { console.error("fetchSettingsStorage error:", e); }
}

async function clearHistoryAndLogs() {
    if (!window.confirm("Clear all stored action history, audit ledger, inactive blocks, evidence files, and log contents? Allowlists and active configuration will be preserved.")) {
        return;
    }
    try {
        const res = await fetch("/api/settings/clear-history", {
            method: "POST",
            headers: { "Content-Type": "application/json", ...getAuthHeaders() },
            body: JSON.stringify({ confirm: true, operator: state.currentUser || "OPERATOR" }),
        });
        const rawText = await res.text();
        let data = {};
        try { data = rawText ? JSON.parse(rawText) : {}; } catch { data = { detail: rawText }; }
        if (!res.ok) throw new Error(data.detail || "Failed to clear history");
        showToast(
            "History & Logs cleared",
            `Cleared ${data.actions_deleted} action(s), ${data.audit_entries_deleted ?? 0} audit entries, ${data.evidence_files_removed} evidence file(s), ${data.log_files_cleared} log file(s).`,
            "success"
        );
        await Promise.allSettled([fetchDashboardData(), fetchSettingsStorage()]);
    } catch (e) {
        showToast("Clear failed", e.message || "Error clearing history and logs.", "danger");
    }
}

function setNavBadge(id, count) {
    const el = document.getElementById(id); if (!el) return;
    const n = Number(count) || 0; el.textContent = n; el.classList.toggle("is-zero", n === 0);
}

function updateStatusUI(data) {
    if (data.version) document.getElementById("appVersionBadge").textContent = `v${data.version}`;
    const modeInfo = MODE_LABELS[data.protection_mode] || { code: "Mode", name: data.protection_mode, dot: "dot-info" };
    const topSelect = document.getElementById("topbarModeSelect");
    if (topSelect && topSelect.value !== data.protection_mode) topSelect.value = data.protection_mode;
    const modeDot = document.getElementById("currentModeDot");
    if (modeDot) modeDot.className = `status-dot ${modeInfo.dot}`;

    state.dryRunActive = Boolean(data.dry_run_mode);
    const dryBtn = document.getElementById("btnToggleDryRun"), dryDot = document.getElementById("dryRunDot"), dryText = document.getElementById("dryRunText");
    dryBtn.className = state.dryRunActive ? "env-toggle is-dryrun" : "env-toggle is-live";
    dryDot.className = state.dryRunActive ? "status-dot dot-info" : "status-dot dot-success";
    dryText.textContent = state.dryRunActive ? "Dry-Run" : "Live";

    state.emergencyActive = Boolean(data.emergency_stop_active);
    const btnStop = document.getElementById("btnEmergencyStop"), stopLabel = document.getElementById("emergencyStopLabel"), banner = document.getElementById("emergencyBanner");
    if (state.emergencyActive) { btnStop.className = "btn btn-primary btn-sm"; stopLabel.textContent = "Restore"; banner.style.display = "flex"; }
    else { btnStop.className = "btn btn-danger-outline btn-sm"; stopLabel.textContent = "Emergency Stop"; banner.style.display = "none"; }

    const c = data.counts || {};
    document.getElementById("cntActiveBlocks").textContent = c.active_blocks ?? 0;
    document.getElementById("cntApprovals").textContent = c.pending_approvals ?? 0;
    document.getElementById("cntQuarantined").textContent = c.quarantined_devices ?? 0;
    document.getElementById("cntVerified").textContent = c.verified_enforcements ?? 0;
    setNavBadge("navCountBlocks", c.active_blocks); setNavBadge("navCountApprovals", c.pending_approvals); setNavBadge("navCountQuarantined", c.quarantined_devices);

    if (state.prevCounts) {
        if ((c.quarantined_devices || 0) > (state.prevCounts.quarantined_devices || 0)) playAlertBeep("critical");
        else if ((c.active_blocks || 0) > (state.prevCounts.active_blocks || 0) || (c.pending_approvals || 0) > (state.prevCounts.pending_approvals || 0)) playAlertBeep("high");
    }
    state.prevCounts = { ...c };

    const appBanner = document.getElementById("approvalsBanner");
    if ((c.pending_approvals || 0) > 0 && !state.emergencyActive) {
        appBanner.style.display = "flex";
        document.getElementById("approvalsBannerTitle").textContent = `${c.pending_approvals} pending approval${c.pending_approvals === 1 ? "" : "s"}`;
    } else appBanner.style.display = "none";

    if (data.esp32_status) {
        const connected = Boolean(data.esp32_status.connected);
        const rawSec = Number(data.esp32_status.seconds_since_heartbeat);
        const hasHeartbeat = Number.isFinite(rawSec) && rawSec >= 0 && rawSec < 86400 * 365;
        const hb = hasHeartbeat ? `${rawSec < 120 ? `${rawSec}s` : formatDuration(rawSec)} ago` : "No signal";
        const tamper = Boolean(data.esp32_status.tamper);
        document.getElementById("sidebarEspDot").className = `status-dot ${connected ? "dot-success" : "dot-danger"}`;
        document.getElementById("sidebarEspText").textContent = connected ? `Online · ${hb}` : "Offline";
        setStatusBadge("esp32Badge", connected ? "Online" : "Offline", connected ? "success" : "danger");
        document.getElementById("esp32Heartbeat").textContent = hb;
        const ovEsp = document.getElementById("ovEspStatus");
        ovEsp.textContent = connected ? `Online (${hb})` : "Offline"; ovEsp.className = `kv-val ${connected ? "text-success" : "text-danger"}`;
        const tamperText = tamper ? "Tripped" : "Secured";
        if (tamper && !state.prevTamper) playAlertBeep("critical");
        state.prevTamper = tamper;
        document.getElementById("esp32Tamper").textContent = tamperText;
        document.getElementById("esp32Tamper").className = `kv-val ${tamper ? "text-danger" : "text-success"}`;
        setStatusBadge("ovEspTamper", tamperText, tamper ? "danger" : "success");
    }
    const platEl = document.getElementById("sysRuntimePlatform"), gwEl = document.getElementById("sysGatewayMode");
    if (platEl && data.platform) platEl.textContent = data.platform;
    if (gwEl && data.gateway_mode) gwEl.textContent = data.gateway_mode;
}

async function setProtectionMode(mode) {
    try {
        const res = await fetch("/api/protection-mode", { method: "POST", headers: getAuthHeaders({ "Content-Type": "application/json" }), body: JSON.stringify({ mode }) });
        if (!res.ok) throw new Error("Failed to switch protection mode");
        showToast("Protection mode updated", `Active policy set to ${mode}`, "success"); fetchDashboardData();
    } catch (e) { showToast("Mode change failed", e.message, "danger"); }
}

async function toggleDryRun() {
    try {
        const res = await fetch("/api/dry-run/toggle", { method: "POST", headers: getAuthHeaders() });
        if (!res.ok) throw new Error("Failed to toggle dry-run");
        const data = await res.json();
        showToast("Enforcement mode updated", data.dry_run_mode ? "Switched to Dry-Run preview" : "Switched to Live enforcement", "info"); fetchDashboardData();
    } catch (e) { showToast("Toggle failed", e.message, "danger"); }
}

function triggerEmergencyStop() {
    if (state.emergencyActive) {
        openConfirmModal({
            title: "Restore Enforcement?", message: "Clear the Emergency Stop state and resume automated policy enforcement?", confirmLabel: "Restore Enforcement", danger: false,
            onConfirm: async () => {
                try { const res = await fetch("/api/emergency-stop/clear", { method: "POST", headers: getAuthHeaders() }); if (!res.ok) throw new Error("Failed to clear emergency stop"); showToast("Enforcement restored", "Protection engine resumed.", "success"); fetchDashboardData(); }
                catch (e) { showToast("Restore failed", e.message, "danger"); }
            }
        });
    } else {
        openConfirmModal({
            title: "Activate Emergency Stop?", message: "This immediately revokes all active firewall blocks and pauses automated enforcement.", confirmLabel: "Activate Emergency Stop", danger: true,
            onConfirm: async () => {
                try { const res = await fetch("/api/emergency-stop", { method: "POST", headers: getAuthHeaders() }); if (!res.ok) throw new Error("Failed to activate emergency stop"); showToast("Emergency Stop active", "All active restrictions cleared.", "warning"); fetchDashboardData(); }
                catch (e) { showToast("Emergency Stop failed", e.message, "danger"); }
            }
        });
    }
}

async function fetchBlockedTargets() {
    try { const res = await fetch("/api/blocked-targets", { headers: getAuthHeaders() }); if (!res.ok) return; state.blockedTargets = await res.json(); renderBlockedTargets(); }
    catch (e) { console.error("fetchBlockedTargets error:", e); }
}

function renderBlockedTargets() {
    const activeOnly = state.blockedTargets.filter(t => t.is_active);
    const ovBody = document.getElementById("overviewBlocksTbody");
    if (ovBody) {
        ovBody.innerHTML = activeOnly.length === 0
            ? `<tr><td colspan="5" class="empty-state">No active firewall blocks applied.</td></tr>`
            : activeOnly.slice(0, 5).map(t => `<tr><td><span class="code-chip">${escapeHtml(t.target)}</span></td><td>${escapeHtml(t.reason)}</td><td>${renderRiskCell(t.risk_score, t.risk_level)}</td><td class="mono tabular">${escapeHtml(formatDuration(t.seconds_remaining))}</td><td class="cell-actions"><button type="button" class="btn btn-secondary btn-sm" onclick="confirmUnblock('${escapeHtml(t.target)}')">Unblock</button></td></tr>`).join("");
    }
    const tbody = document.getElementById("blockedTargetsTbody"); if (!tbody) return;
    let rows = state.blocksFilter === "active" ? activeOnly : state.blockedTargets;
    if (state.blocksQuery) {
        const q = state.blocksQuery;
        rows = rows.filter(t => String(t.target || "").toLowerCase().includes(q) || String(t.reason || "").toLowerCase().includes(q) || String(t.target_type || "").toLowerCase().includes(q));
    }
    if (state.blocksSort === "risk") rows = [...rows].sort((a, b) => (Number(b.risk_score) || 0) - (Number(a.risk_score) || 0));
    else if (state.blocksSort === "expiry") rows = [...rows].sort((a, b) => (Number(a.seconds_remaining) || 0) - (Number(b.seconds_remaining) || 0));
    if (rows.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-state"><strong>No matching blocks</strong>${state.blocksFilter === "active" ? "No targets are currently restricted." : "No historical block records found."}</td></tr>`;
        return;
    }
    tbody.innerHTML = rows.map(t => `<tr><td><span class="code-chip">${escapeHtml(t.target)}</span><span class="cell-secondary">${escapeHtml(t.target_type || "IP")}</span></td><td>${escapeHtml(t.reason)}</td><td>${renderRiskCell(t.risk_score, t.risk_level)}</td><td class="mono tabular">${escapeHtml(formatTime(t.blocked_at))}</td><td class="mono tabular">${t.is_active ? escapeHtml(formatDuration(t.seconds_remaining)) : "—"}</td><td>${t.is_active ? renderStatusBadge("Active", "success") : renderStatusBadge("Expired / released", "neutral")}</td><td class="cell-actions">${t.is_active ? `<button type="button" class="btn btn-secondary btn-sm" onclick="confirmUnblock('${escapeHtml(t.target)}')">Unblock</button>` : `<span class="text-muted">${escapeHtml(t.unblocked_by || "—")}</span>`}</td></tr>`).join("");
}

function confirmUnblock(target) {
    openConfirmModal({
        title: "Release Block?", message: `Remove the active firewall restriction on ${target} immediately?`, confirmLabel: "Unblock Target", danger: false,
        onConfirm: async () => {
            try { const res = await fetch(`/api/blocked-targets/${encodeURIComponent(target)}/unblock`, { method: "POST", headers: getAuthHeaders() }); if (!res.ok) throw new Error("Unblock request failed"); showToast("Block released", `${target} has been unblocked.`, "success"); fetchDashboardData(); }
            catch (e) { showToast("Unblock failed", e.message, "danger"); }
        }
    });
}

async function fetchApprovals() {
    try {
        const res = await fetch("/api/approvals", { headers: getAuthHeaders() }); if (!res.ok) return;
        const approvals = await res.json();
        const list = document.getElementById("approvalRequestsList");
        setStatusBadge("approvalsQueueCount", `${approvals.length} pending`, approvals.length > 0 ? "amber" : "neutral");
        if (!list) return;
        if (approvals.length === 0) { list.innerHTML = `<div class="empty-state"><strong>Queue is clear</strong>No protective actions are awaiting operator approval.</div>`; return; }
        list.innerHTML = approvals.map(a => {
            const safeUuid = escapeHtml(a.request_uuid), encodedPayload = encodeURIComponent(JSON.stringify(a));
            return `<div class="approval-item"><div class="approval-meta"><div class="approval-title"><span class="code-chip">${escapeHtml(a.target)}</span>${renderPill(a.action_type, "info")}${renderRiskCell(a.risk_score, a.risk_level)}</div><div class="approval-sub">${escapeHtml(a.proposed_rule)} · ${escapeHtml(a.potential_impact)}</div></div><div class="approval-actions"><button type="button" class="btn btn-secondary btn-sm" onclick="decideApproval('${safeUuid}', false)">Reject</button><button type="button" class="btn btn-danger btn-sm" onclick="openApprovalModalFromEncoded('${encodedPayload}')">Review &amp; Authorize</button></div></div>`;
        }).join("");
    } catch (e) { console.error("fetchApprovals error:", e); }
}

function openApprovalModalFromEncoded(encoded) {
    try {
        const a = JSON.parse(decodeURIComponent(encoded));
        state.pendingModalUuid = a.request_uuid;
        document.getElementById("modalTarget").textContent = a.target || "—";
        document.getElementById("modalAction").textContent = a.action_type || "—";
        document.getElementById("modalRisk").innerHTML = renderRiskCell(a.risk_score, a.risk_level);
        document.getElementById("modalRule").textContent = a.proposed_rule || "—";
        document.getElementById("modalImpact").textContent = a.potential_impact || "—";
        document.getElementById("modalDuration").textContent = formatDuration(a.duration_seconds);
        document.getElementById("approvalJustification").value = "";
        document.getElementById("approvalModal").classList.add("open");
    } catch (e) { console.error("openApprovalModal error:", e); }
}

async function decideApproval(uuid, approve) {
    const justification = (document.getElementById("approvalJustification")?.value || "").trim();
    try {
        const res = await fetch(`/api/approvals/${encodeURIComponent(uuid)}/decide`, {
            method: "POST", headers: getAuthHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ approve, operator: sessionStorage.getItem("netsentinel_user") || "admin", justification: justification || undefined })
        });
        if (!res.ok) throw new Error("Approval decision failed");
        showToast(approve ? "Action authorized" : "Action rejected", "", approve ? "success" : "info"); fetchDashboardData();
    } catch (e) { showToast("Approval error", e.message, "danger"); }
}

async function fetchQuarantined() {
    try {
        const res = await fetch("/api/quarantined-devices", { headers: getAuthHeaders() }); if (!res.ok) return;
        const active = (await res.json()).filter(d => d.is_active);
        const tbody = document.getElementById("quarantinedTbody"); if (!tbody) return;
        if (active.length === 0) { tbody.innerHTML = `<tr><td colspan="5" class="empty-state">No endpoints are currently quarantined.</td></tr>`; return; }
        tbody.innerHTML = active.map(d => `<tr><td><span class="code-chip">${escapeHtml(d.mac_address)}</span>${d.ip_address ? `<span class="cell-secondary mono">${escapeHtml(d.ip_address)}</span>` : ""}</td><td>${escapeHtml(d.quarantine_method)}</td><td>${escapeHtml(d.enforcement_point)}</td><td>${escapeHtml(d.reason || "—")}</td><td class="cell-actions"><button type="button" class="btn btn-secondary btn-sm" onclick="confirmReleaseDevice('${escapeHtml(d.mac_address)}')">Release</button></td></tr>`).join("");
    } catch (e) { console.error("fetchQuarantined error:", e); }
}

function confirmReleaseDevice(mac) {
    openConfirmModal({
        title: "Release Quarantined Device?", message: `Restore network access for endpoint ${mac}?`, confirmLabel: "Release Device", danger: false,
        onConfirm: async () => {
            try { const res = await fetch(`/api/quarantined-devices/${encodeURIComponent(mac)}/release`, { method: "POST", headers: getAuthHeaders() }); if (!res.ok) throw new Error("Release failed"); showToast("Device released", `${mac} removed from quarantine.`, "success"); fetchDashboardData(); }
            catch (e) { showToast("Release failed", e.message, "danger"); }
        }
    });
}

async function fetchDevices() {
    try { const res = await fetch("/api/devices", { headers: getAuthHeaders() }); if (!res.ok) return; state.devices = await res.json(); renderDevices(); }
    catch (e) { console.error("fetchDevices error:", e); }
}

function renderDevices() {
    const tbody = document.getElementById("deviceInventoryTbody"); if (!tbody) return;
    let rows = state.devices;
    if (state.devicesQuery) {
        const q = state.devicesQuery;
        rows = rows.filter(d => String(d.ip_address || "").toLowerCase().includes(q) || String(d.hostname || "").toLowerCase().includes(q) || String(d.mac_address || "").toLowerCase().includes(q) || String(d.trust_status || "").toLowerCase().includes(q));
    }
    if (rows.length === 0) { tbody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No devices found</strong>No LAN endpoints match the current view.</td></tr>`; return; }
    tbody.innerHTML = rows.slice(0, 50).map(d => {
        const isTrusted = d.trust_status === "Trusted";
        return `<tr><td><span class="cell-primary mono">${escapeHtml(d.ip_address)}</span><span class="cell-secondary">${escapeHtml(d.hostname || "Unknown host")}</span></td><td><span class="code-chip">${escapeHtml(d.mac_address || "N/A")}</span></td><td>${renderStatusBadge(d.trust_status || "Unknown", isTrusted ? "success" : "amber")}</td><td>${renderRiskCell(d.risk_score, d.risk_level)}</td><td class="cell-actions">${isTrusted ? `<span class="text-muted">Trusted</span>` : `<button type="button" class="btn btn-secondary btn-sm" onclick="setDeviceTrusted(${Number(d.id)})">Mark Trusted</button>`}</td></tr>`;
    }).join("");
}

async function setDeviceTrusted(id) {
    try {
        const res = await fetch(`/api/devices/${id}/trust-status`, { method: "POST", headers: getAuthHeaders({ "Content-Type": "application/json" }), body: JSON.stringify({ status: "Trusted" }) });
        if (!res.ok) throw new Error("Failed to update device trust");
        showToast("Trust status updated", "Endpoint marked as Trusted.", "success"); fetchDevices();
    } catch (e) { showToast("Update failed", e.message, "danger"); }
}

async function fetchRecentActions() {
    try { const res = await fetch("/api/actions/recent", { headers: getAuthHeaders() }); if (!res.ok) return; state.actions = await res.json(); renderActions(); }
    catch (e) { console.error("fetchRecentActions error:", e); }
}

function renderActions() {
    renderThreatTrendChart(); renderCategoryBreakdown();
    const ovBody = document.getElementById("overviewActionsTbody");
    if (ovBody) {
        ovBody.innerHTML = state.actions.length === 0
            ? `<tr><td colspan="6" class="empty-state">No response actions recorded yet.</td></tr>`
            : state.actions.slice(0, 6).map(a => `<tr><td class="mono tabular text-muted">${escapeHtml(formatTime(a.created_at))}</td><td><span class="code-chip">${escapeHtml(a.target)}</span></td><td class="mono">${escapeHtml(a.action_type)}</td><td>${renderRiskCell(a.risk_score, a.risk_level)}</td><td>${renderStatusBadge(a.execution_status || "—", statusVariant(a.execution_status))}</td><td>${renderStatusBadge(a.verification_status || "—", statusVariant(a.verification_status))}</td></tr>`).join("");
    }
    const tbody = document.getElementById("recentActionsTbody"); if (!tbody) return;
    let rows = state.actions;
    if (state.actionsFilter === "verified") rows = rows.filter(a => a.verification_status === "VERIFIED");
    else if (state.actionsFilter === "rolled_back") rows = rows.filter(a => a.is_rolled_back);
    if (state.actionsQuery) {
        const q = state.actionsQuery;
        rows = rows.filter(a => String(a.target || "").toLowerCase().includes(q) || String(a.action_type || "").toLowerCase().includes(q) || String(a.authorization_status || "").toLowerCase().includes(q));
    }
    if (rows.length === 0) { tbody.innerHTML = `<tr><td colspan="8" class="empty-state">No response actions match your filter.</td></tr>`; return; }
    tbody.innerHTML = rows.slice(0, 50).map(a => `<tr><td class="mono tabular text-muted">${escapeHtml(formatTime(a.created_at))}</td><td><span class="code-chip">${escapeHtml(a.target)}</span></td><td class="mono">${escapeHtml(a.action_type)}</td><td class="mono">${escapeHtml((a.protection_mode || "").split("_")[0])}</td><td>${renderStatusBadge(a.authorization_status || "—", statusVariant(a.authorization_status))}</td><td>${renderStatusBadge(a.execution_status || "—", statusVariant(a.execution_status))}</td><td>${renderStatusBadge(a.verification_status || "—", statusVariant(a.verification_status))}</td><td class="cell-actions">${a.is_rolled_back ? renderStatusBadge("ROLLED_BACK", "neutral") : `<button type="button" class="btn btn-secondary btn-sm" onclick="confirmRollback('${escapeHtml(a.action_uuid)}', '${escapeHtml(a.target)}')">Rollback</button>`}</td></tr>`).join("");
}

function confirmRollback(uuid, target) {
    openConfirmModal({
        title: "Rollback Action?", message: `Revert the protective action taken against ${target} and restore prior firewall state?`, confirmLabel: "Rollback Action", danger: true,
        onConfirm: async () => {
            try { const res = await fetch(`/api/actions/${encodeURIComponent(uuid)}/rollback`, { method: "POST", headers: getAuthHeaders() }); if (!res.ok) throw new Error("Rollback failed"); showToast("Rollback completed", `Action against ${target} reverted.`, "success"); fetchDashboardData(); }
            catch (e) { showToast("Rollback error", e.message, "danger"); }
        }
    });
}

async function fetchAllowlist() {
    try { const res = await fetch("/api/allowlist", { headers: getAuthHeaders() }); if (!res.ok) return; state.allowlist = await res.json(); renderAllowlist(); }
    catch (e) { console.error("fetchAllowlist error:", e); }
}

function renderAllowlist() {
    const container = document.getElementById("allowlistTags"); if (!container) return;
    let assets = state.allowlist || [];
    if (state.allowlistQuery) {
        const q = state.allowlistQuery;
        assets = assets.filter(a => String(a.asset_value || "").toLowerCase().includes(q) || String(a.description || "").toLowerCase().includes(q) || String(a.asset_type || "").toLowerCase().includes(q));
    }
    if (assets.length === 0) { container.innerHTML = `<div class="empty-state"><strong>No matching allowlisted assets</strong>Add gateways, servers, or trusted subnets to shield them from automated blocks.</div>`; return; }
    container.innerHTML = assets.map(a => `<div class="asset-card"><div class="asset-card-head"><span class="asset-val">${escapeHtml(a.asset_value)}</span>${renderPill(a.asset_type || "IP", a.is_essential ? "info" : "")}</div><div class="asset-desc">${escapeHtml(a.description)}</div></div>`).join("");
}

async function handleAddAllowlist(e) {
    e.preventDefault();
    const asset_type = document.getElementById("allowAssetType").value, asset_value = document.getElementById("allowAssetValue").value.trim(), description = document.getElementById("allowAssetDesc").value.trim(), is_essential = document.getElementById("allowAssetEssential").checked;
    if (!asset_value) return;
    try {
        const res = await fetch("/api/allowlist", { method: "POST", headers: getAuthHeaders({ "Content-Type": "application/json" }), body: JSON.stringify({ asset_type, asset_value, description, is_essential }) });
        const data = await res.json();
        if (!res.ok || data.success === false) throw new Error(data.message || data.detail || "Could not add asset");
        closeAllowlistModal(); showToast("Asset protected", `${asset_value} added to allowlist.`, "success"); fetchAllowlist();
    } catch (err) { showToast("Allowlist update failed", err.message, "danger"); }
}

async function handleThreatSimulation(e) {
    e.preventDefault();
    const btn = document.getElementById("btnIngestEvent"); btn.disabled = true; btn.textContent = "Ingesting…";
    const domainVal = (document.getElementById("simDomain")?.value || "").trim();
    const payload = { category: document.getElementById("simCategory").value, src_ip: document.getElementById("simIp").value.trim(), dst_ip: "192.168.1.10", domain: domainVal || null, ids_severity: parseFloat(document.getElementById("simSeverity").value) || 0, ai_anomaly_score: parseFloat(document.getElementById("simAiScore").value) || 0, confidence: 0.85 };
    try {
        const res = await fetch("/api/threats/ingest", { method: "POST", headers: getAuthHeaders({ "Content-Type": "application/json" }), body: JSON.stringify(payload) });
        if (!res.ok) throw new Error("Ingestion failed");
        const result = await res.json(), te = result.threat_evaluation || {}, rr = result.response_result || {};
        const actionType = rr.action_type || "NONE", outcome = rr.status || rr.outcome_status || "PROCESSED";
        const outBox = document.getElementById("lastIngestResult");
        outBox.style.display = "block";
        outBox.innerHTML = `<div class="detail-row"><span>Last Target</span><code>${escapeHtml(payload.src_ip)}</code></div><div class="detail-row"><span>Risk Score</span><span>${renderRiskCell(te.risk_score, te.risk_level)}</span></div><div class="detail-row"><span>Action</span><code>${escapeHtml(actionType)}</code></div><div class="detail-row"><span>Outcome</span><span>${renderPill(outcome, statusVariant(outcome))}</span></div>`;
        showToast("Threat event evaluated", `${actionType} · ${formatStatusLabel(outcome)} (Risk ${Number(te.risk_score || 0).toFixed(1)})`, "success");
        playAlertBeep(te.risk_level || getRiskLevel(te.risk_score)); fetchDashboardData();
    } catch (err) { showToast("Ingestion error", err.message, "danger"); }
    finally { btn.disabled = false; btn.textContent = "Ingest Event"; }
}

async function handlePhishingLabTest(e) {
    e.preventDefault();
    const btn = document.getElementById("btnAnalyzePhishing");
    btn.disabled = true;
    btn.textContent = "Analyzing…";
    const spfFail = Boolean(document.getElementById("phishSpfFail")?.checked);
    const payload = {
        type: "email",
        sender: document.getElementById("phishSender").value.trim(),
        reply_to: document.getElementById("phishReplyTo").value.trim(),
        subject: document.getElementById("phishSubject").value.trim(),
        body: document.getElementById("phishBody").value.trim(),
        spf_pass: spfFail ? false : true,
        dkim_pass: spfFail ? false : true,
        source_ip: "198.51.100.77",
        ingest: Boolean(document.getElementById("phishIngest")?.checked),
    };
    try {
        const res = await fetch("/api/threats/analyze-phishing", {
            method: "POST",
            headers: getAuthHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify(payload),
        });
        if (!res.ok) throw new Error("Phishing analysis failed");
        const data = await res.json();
        const a = data.analysis || {};
        const outBox = document.getElementById("lastPhishResult");
        outBox.style.display = "block";
        outBox.innerHTML = `<div class="detail-row"><span>Verdict</span>${renderPill(a.verdict || "UNKNOWN")}</div><div class="detail-row"><span>Risk Score</span><code>${Number(a.risk_score || 0).toFixed(1)} (${Math.round((a.confidence || 0) * 100)}% conf)</code></div><div class="detail-row"><span>Indicators</span><code>${escapeHtml((a.indicators || []).slice(0, 3).join("; ") || "None")}</code></div>`;
        showToast("Phishing analysis complete", `${a.verdict} (Risk ${Number(a.risk_score || 0).toFixed(1)})`, "success");
        fetchDashboardData();
    } catch (err) {
        showToast("Phishing analysis error", err.message, "danger");
    } finally {
        btn.disabled = false;
        btn.textContent = "Analyze Phishing";
    }
}

async function fetchLabStatus() {
    try {
        const [scRes, suiteRes, auditRes] = await Promise.allSettled([fetch("/api/lab/scenarios", { headers: getAuthHeaders() }), fetch("/api/lab/test-suite", { headers: getAuthHeaders() }), fetch("/api/audit/verify", { headers: getAuthHeaders() })]);
        if (scRes.status === "fulfilled" && scRes.value.ok) { state.scenarios = await scRes.value.json(); renderScenarioMatrix(); }
        if (suiteRes.status === "fulfilled" && suiteRes.value.ok) updateTestSuiteUI(await suiteRes.value.json());
        if (auditRes.status === "fulfilled" && auditRes.value.ok) updateAuditChainUI(await auditRes.value.json());
    } catch (e) { console.error("fetchLabStatus error:", e); }
}

function updateTestSuiteUI(data) {
    const badge = document.getElementById("testSuiteBadge"), ovTest = document.getElementById("ovTestSummary");
    const total = Number(data.total) || 0, passed = Number(data.passed) || 0, failed = Number(data.failed) || 0;
    if (badge) {
        if (data.is_running) setStatusBadge(badge, "Running…", "amber");
        else if (failed === 0 && total > 0) setStatusBadge(badge, `${passed} / ${total} passed`, "success");
        else setStatusBadge(badge, `${failed} failed / ${total}`, "danger");
    }
    if (ovTest) { ovTest.textContent = total > 0 ? `${passed} / ${total} passed` : "—"; ovTest.className = `kv-val mono ${failed === 0 ? "text-success" : "text-danger"}`; }
    if (total > 0) {
        const pct = Math.round((passed / total) * 100), barPct = document.getElementById("readinessSuitePct");
        if (barPct) barPct.textContent = `${pct}%`; setMeter("readinessSuiteBar", pct);
    }
    if (data.last_run_time) document.getElementById("testSuiteLastRun").textContent = formatTime(data.last_run_time);
    if (data.duration_seconds !== undefined) document.getElementById("testSuiteDuration").textContent = `${data.duration_seconds}s`;
    if (total > 0) document.getElementById("testSuitePassRate").textContent = `${Math.round((passed / total) * 100)}%`;
    if (Array.isArray(data.suites)) {
        data.suites.forEach(suite => {
            const pct = suite.total > 0 ? (suite.passed / suite.total) * 100 : 0;
            if (suite.name.includes("Protection Engine")) { document.getElementById("suitePeCount").textContent = `${suite.passed}/${suite.total}`; document.getElementById("suitePeBar").style.width = `${pct}%`; }
            else if (suite.name.includes("Android ADB")) { document.getElementById("suiteAdbCount").textContent = `${suite.passed}/${suite.total}`; document.getElementById("suiteAdbBar").style.width = `${pct}%`; }
            else if (suite.name.includes("BCAST IDS")) { document.getElementById("suiteMlCount").textContent = `${suite.passed}/${suite.total}`; document.getElementById("suiteMlBar").style.width = `${pct}%`; }
        });
    }
}

function updateAuditChainUI(data) {
    const isValid = data.valid !== undefined ? Boolean(data.valid) : Boolean(data.verified);
    const total = data.entries_checked !== undefined ? data.entries_checked : data.total_entries;
    const pillVariant = isValid ? "success" : "danger", pillText = isValid ? "Chain intact" : "Integrity alert";
    setStatusBadge("auditChainBadge", pillText, pillVariant);
    setStatusBadge("overviewChainPill", pillText, pillVariant);
    if (total !== undefined) { document.getElementById("auditTotalEntries").textContent = total; document.getElementById("ovAuditCount").textContent = total; }
    const contEl = document.getElementById("auditContinuityStatus");
    contEl.textContent = isValid ? "Valid · 0 tampered" : "Verification failed"; contEl.className = `kv-val ${isValid ? "text-success" : "text-danger"}`;
    if (data.latest_hash) {
        state.latestAuditHash = data.latest_hash;
        document.getElementById("auditLatestHash").textContent = data.latest_hash;
        document.getElementById("ovAuditHash").textContent = `${data.latest_hash.slice(0, 16)}…`;
    }
}

function renderScenarioMatrix() {
    const tbody = document.getElementById("scenarioMatrixTbody"); if (!tbody || state.scenarios.length === 0) return;
    tbody.innerHTML = state.scenarios.map(sc => {
        const res = state.scenarioResults[sc.id], target = sc.payload ? (sc.payload.domain || sc.payload.src_ip || "LAN") : "—";
        const defaultScore = sc.payload ? ((sc.payload.ids_severity || 0) * 0.5 + (sc.payload.ai_anomaly_score || 0) * 0.5) : 0;
        const score = res ? res.risk_score : defaultScore, level = res ? res.risk_level : getRiskLevel(defaultScore);
        const actionType = res ? res.action_type : sc.expected_action, statusText = res ? res.status : "Ready", statusVar = res ? statusVariant(statusText) : "neutral";
        return `<tr><td class="mono text-muted">#${escapeHtml(sc.id)}</td><td><span class="cell-primary">${escapeHtml(sc.name)}</span><span class="cell-secondary">${escapeHtml(sc.subtitle || "")}</span></td><td><span class="code-chip">${escapeHtml(target)}</span></td><td>${renderStatusBadge(sc.category, "neutral")}</td><td>${renderRiskCell(score, level)}</td><td class="mono">${escapeHtml(actionType)}</td><td>${renderStatusBadge(statusText, statusVar)}</td><td class="cell-actions"><button type="button" class="btn btn-secondary btn-sm" id="btnRunSc-${escapeHtml(sc.id)}" onclick="runLabScenario('${escapeHtml(sc.id)}', this)">Run</button></td></tr>`;
    }).join("");
}

async function runLabScenario(scenarioId, btnEl = null) {
    if (btnEl) btnEl.disabled = true;
    try {
        const res = await fetch(`/api/lab/simulate/${encodeURIComponent(scenarioId)}`, { method: "POST", headers: getAuthHeaders() });
        if (!res.ok) throw new Error(await res.text());
        const data = await res.json();
        state.scenarioResults[scenarioId] = { risk_score: data.risk_score, risk_level: data.risk_level, action_type: data.action_type, status: data.status };
        renderScenarioMatrix(); playAlertBeep(data.risk_level || getRiskLevel(data.risk_score));
        showToast(`Scenario #${scenarioId} completed`, `${data.name}: ${data.action_type} (${formatStatusLabel(data.status)})`, "success"); fetchDashboardData();
    } catch (e) { showToast(`Scenario #${scenarioId} failed`, e.message, "danger"); }
    finally { if (btnEl) btnEl.disabled = false; }
}

async function runAllLabScenarios() {
    const buttons = document.querySelectorAll(".btn-run-all-scenarios");
    buttons.forEach(b => { b.disabled = true; b.textContent = "Running…"; });
    try {
        const res = await fetch("/api/lab/simulate-all", { method: "POST", headers: getAuthHeaders() });
        if (!res.ok) throw new Error(await res.text());
        const data = await res.json();
        (data.scenarios || []).forEach(sc => { state.scenarioResults[sc.scenario_id] = { risk_score: sc.risk_score, risk_level: sc.risk_level, action_type: sc.action_type, status: sc.status }; });
        renderScenarioMatrix(); playAlertBeep("high"); showToast("All 8 scenarios completed", "Results recorded in action history and audit ledger.", "success"); fetchDashboardData();
    } catch (e) { showToast("Scenario batch failed", e.message, "danger"); }
    finally { buttons.forEach(b => { b.disabled = false; b.textContent = "Run All 8 Scenarios"; }); }
}

async function runFullTestSuite() {
    const buttons = document.querySelectorAll(".btn-run-tests");
    buttons.forEach(b => { b.disabled = true; b.textContent = "Running tests…"; });
    setStatusBadge("testSuiteBadge", "Running…", "amber");
    try {
        const res = await fetch("/api/lab/run-test-suite", { method: "POST", headers: getAuthHeaders() });
        if (!res.ok) throw new Error(await res.text());
        const data = await res.json(); updateTestSuiteUI(data);
        showToast(data.failed === 0 ? "Test suite passed" : "Test suite completed with failures", `${data.passed}/${data.total} passed in ${data.duration_seconds}s`, data.failed === 0 ? "success" : "danger");
        fetchAuditEntries();
    } catch (e) { showToast("Test suite failed", e.message, "danger"); }
    finally { buttons.forEach(b => { b.disabled = false; b.textContent = "Run All Tests"; }); fetchLabStatus(); }
}

async function verifyAuditChainInteractive() {
    const buttons = [document.getElementById("btnVerifyAuditChain"), document.getElementById("btnOvVerifyChain")].filter(Boolean);
    buttons.forEach(b => { b.disabled = true; b.textContent = "Verifying…"; });
    try {
        const res = await fetch("/api/audit/verify", { headers: getAuthHeaders() });
        if (!res.ok) throw new Error("Verification endpoint error");
        const data = await res.json(); updateAuditChainUI(data);
        const total = data.entries_checked !== undefined ? data.entries_checked : data.total_entries, ok = data.valid !== undefined ? data.valid : data.verified;
        showToast(ok ? "Audit chain verified" : "Audit chain integrity warning", ok ? `${total} entries validated with zero tampering detected.` : "Hash continuity mismatch detected.", ok ? "success" : "danger");
    } catch (e) { showToast("Verification failed", e.message, "danger"); }
    finally { buttons.forEach(b => { b.disabled = false; b.textContent = "Verify Chain"; }); }
}

async function fetchAuditEntries() {
    try { const res = await fetch("/api/audit/entries?limit=50", { headers: getAuthHeaders() }); if (!res.ok) return; state.auditEntries = await res.json(); renderAuditEntries(); }
    catch (e) { console.error("fetchAuditEntries error:", e); }
}

function renderAuditEntries() {
    const tbody = document.getElementById("auditEntriesTbody"); if (!tbody) return;
    let rows = state.auditEntries;
    if (state.auditQuery) {
        const q = state.auditQuery;
        rows = rows.filter(e => String(e.event_type || "").toLowerCase().includes(q) || String(e.operator || "").toLowerCase().includes(q) || String(e.target || "").toLowerCase().includes(q) || String(e.details || "").toLowerCase().includes(q));
    }
    if (rows.length === 0) { tbody.innerHTML = `<tr><td colspan="7" class="empty-state">No audit entries match the current filter.</td></tr>`; return; }
    tbody.innerHTML = rows.map(e => {
        const hash = e.current_hash || "";
        return `<tr><td class="mono tabular text-muted">${escapeHtml(formatTime(e.timestamp))}</td><td class="cell-primary">${escapeHtml(e.event_type)}</td><td class="mono">${escapeHtml(e.operator)}</td><td>${e.target ? `<span class="code-chip">${escapeHtml(e.target)}</span>` : `<span class="text-muted">SYSTEM</span>`}</td><td>${renderPill(e.result, statusVariant(e.result))}</td><td>${escapeHtml(e.details)}</td><td>${hash ? `<button type="button" class="hash-btn" onclick="copyText('${escapeHtml(hash)}', 'Entry hash copied')" title="Click to copy full SHA-256 hash"><span>${escapeHtml(hash.slice(0, 10))}…</span></button>` : `<span class="text-muted">—</span>`}</td></tr>`;
    }).join("");
}

async function fetchSystemHealth() {
    try {
        const [hRes, mlRes, capRes] = await Promise.allSettled([fetch("/api/health", { headers: getAuthHeaders() }), fetch("/api/ml/status", { headers: getAuthHeaders() }), fetch("/api/capture/status", { headers: getAuthHeaders() })]);
        if (hRes.status === "fulfilled" && hRes.value.ok) {
            const h = await hRes.value.json(), sys = h.system || {}, cpu = sys.cpu_percent ?? h.cpu_percent ?? 0, mem = sys.memory_percent ?? h.memory_percent ?? 0, disk = sys.disk_percent ?? h.disk_percent ?? 0;
            document.getElementById("sysCpuVal").textContent = `${Number(cpu).toFixed(1)}%`; setMeter("sysCpuBar", cpu);
            document.getElementById("sysRamVal").textContent = `${Number(mem).toFixed(1)}%`; setMeter("sysRamBar", mem);
            document.getElementById("sysDiskVal").textContent = `${Number(disk).toFixed(1)}%`; setMeter("sysDiskBar", disk);
            document.getElementById("sysHostIp").textContent = sys.host_ip || h.host_ip || "—";
            document.getElementById("sysHostMac").textContent = sys.host_mac || h.host_mac || "—";
            document.getElementById("sysPlatform").textContent = sys.platform || h.platform || "—";
            document.getElementById("sysUptime").textContent = formatDuration(sys.uptime_seconds ?? h.uptime_seconds ?? 0);
            const rx = sys.net_bytes_recv ?? h.net_bytes_recv, tx = sys.net_bytes_sent ?? h.net_bytes_sent;
            document.getElementById("sysNetIo").textContent = (rx !== undefined && tx !== undefined) ? `${formatBytes(rx)} / ${formatBytes(tx)}` : "—";
            document.getElementById("sysPid").textContent = sys.pid || h.pid || "—";
            setStatusBadge("sysHealthBadge", "Healthy", "success");
        }
        if (mlRes.status === "fulfilled" && mlRes.value.ok) {
            const ml = await mlRes.value.json();
            document.getElementById("sysMlStatus").textContent = ml.is_trained ? "Trained (Isolation Forest)" : `Collecting (${ml.samples_collected || 0} windows)`;
        }
        if (capRes.status === "fulfilled" && capRes.value.ok) {
            const cap = await capRes.value.json();
            document.getElementById("sysCaptureStatus").textContent = cap.running ? `Active (${cap.interface || "eth0"})` : "Disabled";
        }
    } catch (e) { console.warn("fetchSystemHealth error:", e); }
}

async function testEmailConnection() {
    const btn = document.getElementById("btnTestEmail"); if (btn) btn.disabled = true;
    try {
        const res = await fetch("/api/notifications/test-email", { method: "POST", headers: getAuthHeaders() });
        const data = await res.json();
        showToast(res.ok && data.success ? "SMTP test sent" : "SMTP relay not configured", data.message || "", res.ok && data.success ? "success" : "warning");
    } catch (e) { showToast("SMTP test failed", e.message, "danger"); }
    finally { if (btn) btn.disabled = false; }
}

function renderThreatTrendChart() {
    const svg = document.getElementById("threatTrendSvg"), pill = document.getElementById("trendTotalPill"); if (!svg) return;
    const recent = state.actions.slice(0, 14).reverse();
    if (pill) pill.textContent = `${state.actions.length} events`;
    if (recent.length < 2) { svg.innerHTML = `<text x="300" y="95" text-anchor="middle" class="chart-axis-text">Run scenarios or ingest events to populate live risk telemetry</text>`; return; }
    const w = 600, h = 180, padL = 32, padR = 12, padT = 14, padB = 24, plotW = w - padL - padR, plotH = h - padT - padB;
    const points = recent.map((a, idx) => { const x = padL + (idx / (recent.length - 1)) * plotW, score = Math.max(0, Math.min(100, Number(a.risk_score) || 0)), y = padT + plotH - (score / 100) * plotH; return { x, y, score, target: a.target }; });
    const linePath = points.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
    const areaPath = `${linePath} L${points[points.length - 1].x.toFixed(1)},${(padT + plotH).toFixed(1)} L${points[0].x.toFixed(1)},${(padT + plotH).toFixed(1)} Z`;
    const gridLines = [0, 50, 100].map(val => { const y = padT + plotH - (val / 100) * plotH; return `<line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" class="chart-grid-line"/><text x="4" y="${y + 3}" class="chart-axis-text">${val}</text>`; }).join("");
    const dots = points.map(p => `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="3.2" fill="var(--accent)" stroke="var(--bg-surface)" stroke-width="1.5"><title>${escapeHtml(p.target)}: ${p.score}</title></circle>`).join("");
    svg.innerHTML = `${gridLines}<path d="${areaPath}" fill="var(--accent)" fill-opacity="0.08"/><path d="${linePath}" fill="none" stroke="var(--accent)" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/>${dots}`;
}

function renderCategoryBreakdown() {
    const container = document.getElementById("categoryBarsContainer"); if (!container) return;
    if (state.actions.length === 0) { container.innerHTML = `<div class="empty-state" style="padding: 18px;">No threat categories observed yet.</div>`; return; }
    const counts = {}; state.actions.forEach(a => { const cat = a.threat_category || a.action_type || "OTHER"; counts[cat] = (counts[cat] || 0) + 1; });
    const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 5), maxVal = sorted[0][1] || 1;
    container.innerHTML = sorted.map(([cat, count]) => `<div class="cat-row"><div class="cat-row-head"><span class="cat-name">${escapeHtml(cat)}</span><span class="cat-count">${count}</span></div><div class="meter-track"><div class="meter-fill" style="width: ${Math.round((count / maxVal) * 100)}%"></div></div></div>`).join("");
}

async function simulateEnterpriseBatch() {
    const btn = document.getElementById("btnSimulateBatch"); if (btn) { btn.disabled = true; btn.textContent = "Ingesting…"; }
    const batchPayload = { collector_id: "suricata-core-demo", events: [
        { category: "PORT_SCAN", src_ip: "198.51.100.210", dst_ip: "192.168.1.10", ids_severity: 72, ai_anomaly_score: 60, confidence: 0.86 },
        { category: "BRUTE_FORCE", src_ip: "198.51.100.211", dst_ip: "192.168.1.10", dst_port: 22, ids_severity: 86, ai_anomaly_score: 78, confidence: 0.91 },
        { category: "MALWARE_C2", src_ip: "192.168.1.54", dst_ip: "198.51.100.55", domain: "c2-evil-botnet.bad", ids_severity: 95, ai_anomaly_score: 88, confidence: 0.95 },
        { category: "AI_ANOMALY", src_ip: "198.51.100.212", dst_ip: "192.168.1.10", ids_severity: 20, ai_anomaly_score: 91, confidence: 0.78 },
        { category: "DOS_RATE_ANOMALY", src_ip: "198.51.100.213", dst_ip: "192.168.1.10", ids_severity: 84, ai_anomaly_score: 74, confidence: 0.88 }
    ]};
    try {
        const res = await fetch("/api/threats/ingest/batch", { method: "POST", headers: getAuthHeaders({ "Content-Type": "application/json" }), body: JSON.stringify(batchPayload) });
        if (!res.ok) throw new Error("Batch ingest failed");
        const data = await res.json(); playAlertBeep("high");
        showToast("Batch ingested", `${data.ingested_count} events processed from ${data.collector_id}`, "success"); fetchDashboardData();
    } catch (e) { showToast("Batch ingest error", e.message, "danger"); }
    finally { if (btn) { btn.disabled = false; btn.textContent = "Simulate Batch (5)"; } }
}

async function exportIncidentReport() {
    const btn = document.getElementById("btnExportReport"); if (btn) btn.disabled = true;
    try {
        const res = await fetch("/api/reports/incident-summary", { headers: getAuthHeaders() });
        if (!res.ok) throw new Error("Failed to generate report");
        const report = await res.json(), blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }), url = URL.createObjectURL(blob), a = document.createElement("a");
        a.href = url; a.download = `netsentinel-soc-report-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.json`;
        document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
        showToast("SOC report exported", "Signed audit & incident summary downloaded.", "success");
    } catch (e) { showToast("Export failed", e.message, "danger"); }
    finally { if (btn) btn.disabled = false; }
}

async function fetchThreatIntelFeed() {
    try {
        const res = await fetch("/api/threat-intel/feed", { headers: getAuthHeaders() }); if (!res.ok) return;
        const items = await res.json(), tbody = document.getElementById("threatIntelFeedTbody"); if (!tbody) return;
        if (items.length === 0) { tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No threat intelligence indicators cached.</td></tr>`; return; }
        tbody.innerHTML = items.map(it => `<tr><td><span class="code-chip">${escapeHtml(it.indicator)}</span></td><td class="mono">${escapeHtml(it.indicator_type)}</td><td class="mono tabular">${Math.round((it.reputation_score || 0) * 100)}%</td><td class="mono tabular">${Math.round((it.confidence || 0) * 100)}%</td><td>${escapeHtml(it.source)}</td><td>${it.is_fresh ? renderStatusBadge("Fresh", "success") : renderStatusBadge("Stale (expired)", "amber")}</td></tr>`).join("");
    } catch (e) { console.warn("fetchThreatIntelFeed error:", e); }
}

async function handleIntelLookup(e) {
    e.preventDefault();
    const indicator = document.getElementById("intelIndicatorInput").value.trim(); if (!indicator) return;
    try {
        const res = await fetch(`/api/threat-intel/lookup?indicator=${encodeURIComponent(indicator)}`, { headers: getAuthHeaders() });
        if (!res.ok) throw new Error("Lookup failed");
        const data = await res.json(), box = document.getElementById("intelLookupResult"), intel = data.intel;
        box.style.display = "flex";
        box.innerHTML = `<div style="display:flex; justify-content:space-between; align-items:center; gap:8px;"><span class="code-chip">${escapeHtml(data.indicator)}</span>${data.found ? (intel.is_valid ? renderStatusBadge("Malicious", "danger") : renderStatusBadge("Stale / low confidence", "amber")) : renderStatusBadge("No threat match", "success")}</div><div class="detail-list"><div class="detail-row"><span>Source</span><span>${intel ? escapeHtml(intel.source) : "Not in local feed"}</span></div><div class="detail-row"><span>Reputation</span><span class="mono">${intel ? Math.round(intel.reputation_score * 100) + "%" : "0%"}</span></div><div class="detail-row"><span>Currently Blocked</span><span>${data.currently_blocked ? "Yes" : "No"}</span></div><div class="detail-row"><span>Allowlisted</span><span>${data.allowlisted ? "Yes (Protected)" : "No"}</span></div></div>`;
    } catch (err) { showToast("Lookup failed", err.message, "danger"); }
}

async function fetchEvidenceVault() {
    try {
        const res = await fetch("/api/health/evidence", { headers: getAuthHeaders() }); if (!res.ok) return;
        const items = await res.json(), tbody = document.getElementById("evidenceVaultTbody"); if (!tbody) return;
        if (!Array.isArray(items) || items.length === 0) { tbody.innerHTML = `<tr><td colspan="4" class="empty-state">No forensic PCAP artifacts captured yet.</td></tr>`; return; }
        tbody.innerHTML = items.slice(0, 15).map(ev => `<tr><td class="mono">${escapeHtml(ev.filename || ev.pcap_file || "artifact.pcap")}</td><td><span class="code-chip">${escapeHtml(ev.mac || ev.target || "—")}</span></td><td class="mono tabular">${ev.anomaly_score !== undefined ? Number(ev.anomaly_score).toFixed(1) : "—"}</td><td class="mono tabular">${ev.size_bytes ? formatBytes(ev.size_bytes) : "—"}</td></tr>`).join("");
    } catch (e) { console.warn("fetchEvidenceVault error:", e); }
}
