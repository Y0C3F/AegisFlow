/**
 * AegisFlow SPA Controller — Full 13-View Interactive Application
 */
document.addEventListener("DOMContentLoaded", () => {
  const navButtons = document.querySelectorAll(".nav-item[data-view]");
  const views = document.querySelectorAll(".view-section");
  const pageTitle = document.getElementById("page-title");
  const loginModal = document.getElementById("login-modal");
  const loginForm = document.getElementById("login-form");
  const loginError = document.getElementById("login-error");
  const logoutBtn = document.getElementById("logout-btn");
  const userBadge = document.getElementById("user-badge");
  const demoToggle = document.getElementById("demo-mode-toggle");
  const toastContainer = document.getElementById("toast-container");

  let protoChart = null;
  let timelineChart = null;
  let ppChart = null;
  let currentView = "overview";
  let topoRenderMode = "2d";
  let liveMonitorRunning = false;
  let livePollTimer = null;
  let ppPollTimer = null;
  let ppSelectedHop = null;

  const VIEW_TITLES = {
    overview: "Overview",
    pingplotter: "PingPlotter Route & Latency Trace",
    localnet: "Local Network, Wi-Fi & Device Discovery",
    analytics: "Traffic Analytics & Real-Time Timeline",
    flows: "Flow Explorer",
    topology: "Network Topology (3D & 2D)",
    protocols: "Protocol Intelligence",
    talkers: "Top Talkers",
    matrix: "Communication Matrix",
    probe: "Destination Communication Probe",
    anomalies: "Anomaly Detection",
    policies: "Network Policies",
    firewall: "Firewall Rule Assistant",
    sources: "Data Sources & Imports",
    reports: "Reports",
    settings: "Settings",
  };

  const isDemo = () => !!(demoToggle && demoToggle.checked);
  const fmtBytes = (b) => {
    const n = Number(b || 0);
    if (n >= 1e9) return `${(n / 1e9).toFixed(2)} GB`;
    if (n >= 1e6) return `${(n / 1e6).toFixed(2)} MB`;
    if (n >= 1e3) return `${(n / 1e3).toFixed(1)} KB`;
    return `${n} B`;
  };
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function showToast(msg, type = "info") {
    if (!toastContainer) return;
    const colors = {
      success: "bg-emerald-950/90 border border-emerald-500/40 text-emerald-200",
      error: "bg-rose-950/90 border border-rose-500/40 text-rose-200",
      info: "bg-slate-900/90 border border-sky-500/40 text-sky-200",
    };
    const el = document.createElement("div");
    el.className = `toast-item ${colors[type] || colors.info}`;
    el.textContent = msg;
    toastContainer.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  async function withAction(btn, fn) {
    const orig = btn ? btn.textContent : "";
    if (btn) {
      btn.disabled = true;
      btn.classList.add("opacity-60");
    }
    try {
      await fn();
    } catch (err) {
      showToast(err.message || "Operation failed", "error");
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.classList.remove("opacity-60");
        if (orig) btn.textContent = orig;
      }
    }
  }

  function switchView(viewId) {
    currentView = viewId;
    navButtons.forEach((b) => b.classList.toggle("active", b.dataset.view === viewId));
    views.forEach((v) => v.classList.toggle("active", v.id === `view-${viewId}`));
    if (pageTitle) pageTitle.textContent = VIEW_TITLES[viewId] || "AegisFlow";
    loadCurrentView();
  }

  function loadCurrentView() {
    if (!AegisFlowAPI.getToken()) return;
    if (currentView === "overview") loadOverview();
    else if (currentView === "pingplotter") loadPingPlotter();
    else if (currentView === "localnet") loadLocalNetwork();
    else if (currentView === "analytics") loadAnalytics();
    else if (currentView === "flows") loadFlows();
    else if (currentView === "topology") loadTopology();
    else if (currentView === "protocols") loadProtocols();
    else if (currentView === "talkers") loadTalkers();
    else if (currentView === "matrix") loadMatrix();
    else if (currentView === "probe") loadProbeView();
    else if (currentView === "anomalies") loadAnomalies();
    else if (currentView === "policies") loadPolicies();
    else if (currentView === "firewall") loadFirewall();
    else if (currentView === "sources") loadSources();
    else if (currentView === "reports") loadReports();
    else if (currentView === "settings") loadSettings();
  }

  navButtons.forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
  if (demoToggle) demoToggle.addEventListener("change", loadCurrentView);

  function showLoginModal() {
    loginModal.classList.remove("hidden");
    loginModal.classList.add("flex");
  }
  function hideLoginModal() {
    loginModal.classList.add("hidden");
    loginModal.classList.remove("flex");
    loginError.textContent = "";
  }
  window.addEventListener("aegisflow:auth-required", showLoginModal);

  async function refreshHealth() {
    try {
      const h = await AegisFlowAPI.health();
      const pill = document.getElementById("system-health-pill");
      if (pill) {
        pill.textContent = `${h.status.toUpperCase()} • v${h.version}`;
        pill.className = h.db_ok
          ? "px-3 py-1 rounded-full text-xs font-medium bg-emerald-500/15 text-emerald-400 border border-emerald-500/30"
          : "px-3 py-1 rounded-full text-xs font-medium bg-rose-500/15 text-rose-400 border border-rose-500/30";
      }
    } catch (err) {
      console.error("Health check failed:", err);
    }
  }

  async function loadOverview() {
    try {
      const [data, summary] = await Promise.all([
        AegisFlowAPI.overview(isDemo()),
        AegisFlowAPI.analyticsSummary(isDemo()),
      ]);
      document.getElementById("kpi-total-flows").textContent = data.total_flows;
      document.getElementById("kpi-total-bytes").textContent = fmtBytes(data.total_bytes);
      document.getElementById("kpi-total-packets").textContent = data.total_packets;
      document.getElementById("kpi-unique-ips").textContent = `${data.unique_src_ips} / ${data.unique_dst_ips}`;
      document.getElementById("kpi-active-pairs").textContent = data.active_pairs;
      document.getElementById("kpi-anomalies").textContent = data.detected_anomalies;
      document.getElementById("kpi-violations").textContent = data.policy_violations;
      document.getElementById("kpi-mode").textContent = (data.mode || "production").toUpperCase();
      document.getElementById("sampling-disclosure").textContent = summary.summary.sampling_disclosure;

      const banner = document.getElementById("quickstart-banner");
      if (banner) banner.classList.toggle("hidden", Number(data.total_flows) > 0);

      const dist = data.protocol_distribution || {};
      const canvas = document.getElementById("protocol-dist-chart");
      if (canvas && typeof Chart !== "undefined") {
        const labels = Object.keys(dist);
        const vals = Object.values(dist);
        if (protoChart) protoChart.destroy();
        protoChart = new Chart(canvas, {
          type: "doughnut",
          data: {
            labels: labels.length ? labels : ["No Flows Imported"],
            datasets: [{ data: vals.length ? vals : [1], backgroundColor: vals.length ? ["#38bdf8", "#818cf8", "#10b981", "#f59e0b", "#ef4444"] : ["#1e293b"], borderWidth: 0 }],
          },
          options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "bottom", labels: { color: "#94a3b8", boxWidth: 12 } } }, cutout: "68%" },
        });
      }
    } catch (err) {
      console.error("Overview error:", err);
    }
  }

  function updateLiveMonitorUI(st) {
    liveMonitorRunning = !!st.running;
    const dot = document.getElementById("live-monitor-dot");
    const hdrLabel = document.getElementById("live-monitor-btn-label");
    const badge = document.getElementById("analytics-live-badge");
    const btnAn = document.getElementById("analytics-btn-live-toggle");

    if (dot) {
      dot.className = liveMonitorRunning
        ? "w-2 h-2 rounded-full bg-emerald-400 animate-pulse"
        : "w-2 h-2 rounded-full bg-slate-500";
    }
    if (hdrLabel) hdrLabel.textContent = liveMonitorRunning ? "Stop Live Monitor" : "Start Live Monitor";
    if (badge) {
      badge.textContent = liveMonitorRunning ? `LIVE • ${st.ticks_collected} ticks` : "MONITOR STOPPED";
      badge.className = liveMonitorRunning
        ? "px-2.5 py-1 rounded-full text-[11px] bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
        : "px-2.5 py-1 rounded-full text-[11px] bg-slate-800 text-slate-400";
    }
    if (btnAn) {
      btnAn.textContent = liveMonitorRunning ? "Stop Real-Time Monitor" : "Start Real-Time Monitor";
      btnAn.className = liveMonitorRunning
        ? "px-3 py-1.5 rounded bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold"
        : "px-3 py-1.5 rounded bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold";
    }
  }

  function renderLiveTables(st) {
    const conns = st.active_connections || [];
    const devs = st.device_breakdown || [];
    const cntEl = document.getElementById("live-conns-count");
    if (cntEl) cntEl.textContent = `${conns.length} active`;

    const connBody = document.getElementById("live-connections-body");
    if (connBody) {
      connBody.innerHTML =
        conns.slice(0, 60).map((c) => `<tr><td class="p-2.5 font-mono">${esc(c.local_ip)}:${c.local_port}</td><td class="p-2.5 font-mono text-sky-300">${esc(c.remote_ip)}:${c.remote_port}</td><td class="p-2.5">${esc(c.protocol)}</td><td class="p-2.5 text-slate-400">${esc(c.status)}</td><td class="p-2.5 text-emerald-300">${esc(c.process || "-")}</td></tr>`).join("") ||
        '<tr><td colspan="5" class="p-3 text-center text-slate-500">Click "Start Real-Time Monitor" to stream active connections.</td></tr>';
    }

    const devBody = document.getElementById("live-devices-body");
    if (devBody) {
      devBody.innerHTML =
        devs.map((d) => `<tr><td class="p-2.5 font-mono text-sky-300">${esc(d.ip)}</td><td class="p-2.5 font-mono">${esc((d.ports || []).join(", "))}</td><td class="p-2.5">${esc((d.processes || []).join(", ") || "-")}</td><td class="p-2.5">${fmtBytes(d.bytes_est)}</td><td class="p-2.5 font-mono text-slate-400">${esc(d.last_seen)}</td></tr>`).join("") ||
        '<tr><td colspan="5" class="p-3 text-center text-slate-500">No remote devices recorded yet.</td></tr>';
    }
  }

  async function loadAnalytics() {
    const [data, liveSt] = await Promise.all([
      AegisFlowAPI.analyticsSummary(isDemo()),
      AegisFlowAPI.liveMonitorStatus(),
    ]);
    updateLiveMonitorUI(liveSt);
    renderLiveTables(liveSt);

    const canvas = document.getElementById("timeline-chart");
    if (canvas && typeof Chart !== "undefined") {
      const useLive = !isDemo() && (liveSt.timeline || []).length > 0;
      const labels = useLive ? liveSt.timeline.map((t) => t.timestamp) : data.timeline.map((t) => t.timestamp);
      const datasets = useLive
        ? [
            { label: "Sent (B)", data: liveSt.timeline.map((t) => t.bytes_sent), borderColor: "#38bdf8", backgroundColor: "rgba(56,189,248,0.12)", fill: true, tension: 0.3 },
            { label: "Received (B)", data: liveSt.timeline.map((t) => t.bytes_recv), borderColor: "#10b981", backgroundColor: "rgba(16,185,129,0.12)", fill: true, tension: 0.3 },
          ]
        : [{ label: "Bytes", data: data.timeline.map((t) => t.bytes), borderColor: "#38bdf8", backgroundColor: "rgba(56,189,248,0.15)", fill: true, tension: 0.3 }];

      if (timelineChart && timelineChart.data.datasets.length === datasets.length) {
        timelineChart.data.labels = labels;
        datasets.forEach((ds, i) => {
          timelineChart.data.datasets[i].data = ds.data;
          timelineChart.data.datasets[i].label = ds.label;
        });
        timelineChart.update("none");
      } else {
        if (timelineChart) timelineChart.destroy();
        timelineChart = new Chart(canvas, {
          type: "line",
          data: { labels, datasets },
          options: { responsive: true, maintainAspectRatio: false, animation: false, plugins: { legend: { labels: { color: "#cbd5e1" } } }, scales: { x: { ticks: { color: "#94a3b8" } }, y: { ticks: { color: "#94a3b8" } } } },
        });
      }
    }
    document.getElementById("direction-list").innerHTML =
      data.directions.map((d) => `<div class="p-3 rounded bg-slate-900/80 border border-slate-800 flex justify-between"><span>${esc(d.direction)}</span><span class="font-mono text-sky-400">${fmtBytes(d.bytes)} (${d.flows} flows)</span></div>`).join("") ||
      '<div class="text-slate-500">No traffic recorded.</div>';
  }

  async function toggleLiveMonitor(btn) {
    await withAction(btn, async () => {
      if (liveMonitorRunning) {
        const st = await AegisFlowAPI.liveMonitorStop();
        updateLiveMonitorUI(st);
        stopLivePolling();
        showToast("Live traffic monitor stopped", "info");
      } else {
        if (demoToggle) demoToggle.checked = false;
        const st = await AegisFlowAPI.liveMonitorStart(2.0);
        updateLiveMonitorUI(st);
        startLivePolling();
        showToast("Real-time host traffic monitor started", "success");
      }
      loadCurrentView();
    });
  }

  function startLivePolling() {
    if (livePollTimer) return;
    livePollTimer = setInterval(async () => {
      if (!AegisFlowAPI.getToken()) return;
      try {
        const st = await AegisFlowAPI.liveMonitorStatus();
        updateLiveMonitorUI(st);
        if (!st.running) {
          stopLivePolling();
          return;
        }
        if (currentView === "analytics") await loadAnalytics();
        else if (currentView === "overview") await loadOverview();
      } catch { /* ignore transient poll errors */ }
    }, 2000);
  }

  function stopLivePolling() {
    if (livePollTimer) {
      clearInterval(livePollTimer);
      livePollTimer = null;
    }
  }

  async function loadProbeView() {
    const history = await AegisFlowAPI.probeHistory();
    document.getElementById("probe-history-body").innerHTML =
      history.map((h) => `<tr><td class="p-3 font-mono">${esc(h.clean_target)}</td><td class="p-3 font-mono text-sky-300">${esc(h.resolved_ip)}</td><td class="p-3">${h.icmp.reachable ? `<span class="text-emerald-400">${h.icmp.avg_rtt_ms ?? "<1"} ms</span>` : '<span class="text-rose-400">Unreachable</span>'}</td><td class="p-3">${h.open_ports_count} / ${(h.ports || []).length}</td><td class="p-3 font-mono text-slate-400">${esc(h.probed_at)}</td></tr>`).join("") ||
      '<tr><td colspan="5" class="p-4 text-center text-slate-500">No destination probes run yet.</td></tr>';
  }

  async function loadFlows() {
    const search = document.getElementById("flow-search-input").value;
    const proto = document.getElementById("flow-proto-filter").value;
    const data = await AegisFlowAPI.listFlows(isDemo(), search, proto);
    document.getElementById("flow-total-badge").textContent = `${data.total} flows`;
    document.getElementById("flows-table-body").innerHTML =
      data.items.map((f) => `<tr><td class="p-3 font-mono">${esc(f.src_ip)}:${f.src_port}</td><td class="p-3 font-mono">${esc(f.dst_ip)}:${f.dst_port}</td><td class="p-3">${esc(f.protocol)}</td><td class="p-3">${esc(f.application || "-")}</td><td class="p-3">${fmtBytes(f.bytes_count)}</td><td class="p-3">${f.packets_count}</td><td class="p-3 font-mono">${esc(f.tcp_flags || "-")}</td><td class="p-3">${esc(f.data_source)}</td></tr>`).join("") ||
      '<tr><td colspan="8" class="p-4 text-center text-slate-500">No flows found. Capture live traffic or load Demo Scenario.</td></tr>';
  }

  async function loadTopology() {
    const mode = document.getElementById("topo-mode-select").value;
    const data = await AegisFlowAPI.topology(mode, isDemo());
    document.getElementById("topo-stats-bar").textContent = `${data.stats.node_count} nodes • ${data.stats.edge_count} edges • ${data.stats.note}`;
    document.getElementById("btn-export-svg").href = `/api/analytics/topology/svg?mode=${encodeURIComponent(mode)}&demo=${isDemo()}`;

    const c2d = document.getElementById("topology-2d-canvas");
    const c3d = document.getElementById("topology-3d-canvas");
    const inspector = document.getElementById("topo-node-inspector");
    requestAnimationFrame(() => {
      if (topoRenderMode === "3d") {
        c2d.classList.add("hidden");
        c3d.classList.remove("hidden");
        AegisTopology3D.render("topology-3d-canvas", data);
      } else {
        c3d.classList.add("hidden");
        c2d.classList.remove("hidden");
        AegisTopology2D.render("topology-2d-canvas", data, (nodeData) => {
          if (inspector) {
            inspector.innerHTML = `<span class="text-sky-300 font-semibold">${esc(nodeData.label)}</span> • Zone: <span class="text-slate-200">${esc(nodeData.zone)}</span> • Volume: <span class="text-emerald-400">${fmtBytes(nodeData.bytes)}</span> • Flows: ${nodeData.flows}`;
          }
        });
      }
    });
  }

  async function loadProtocols() {
    const data = await AegisFlowAPI.analyticsSummary(isDemo());
    document.getElementById("ports-table-body").innerHTML =
      data.top_ports.map((p) => `<tr><td class="p-3 font-mono">${p.dst_port}</td><td class="p-3">${esc(p.protocol)}</td><td class="p-3 text-slate-400">${esc(p.port_hint)}</td><td class="p-3">${fmtBytes(p.bytes)}</td><td class="p-3">${p.flows}</td></tr>`).join("") ||
      '<tr><td colspan="5" class="p-4 text-center text-slate-500">No port telemetry.</td></tr>';
  }

  async function loadTalkers() {
    const data = await AegisFlowAPI.analyticsSummary(isDemo());
    document.getElementById("talkers-table-body").innerHTML =
      data.top_talkers.map((t) => `<tr><td class="p-3 font-mono">${esc(t.ip_address)}</td><td class="p-3">${esc(t.zone)}</td><td class="p-3">${t.is_internal ? "Internal" : "External"}</td><td class="p-3">${fmtBytes(t.bytes_sent)}</td><td class="p-3">${fmtBytes(t.bytes_recv)}</td><td class="p-3 font-semibold text-sky-400">${fmtBytes(t.total_bytes)}</td><td class="p-3">${t.flows}</td></tr>`).join("") ||
      '<tr><td colspan="7" class="p-4 text-center text-slate-500">No talkers found.</td></tr>';
  }

  async function loadMatrix() {
    const data = await AegisFlowAPI.communicationMatrix(isDemo());
    document.getElementById("zone-matrix-body").innerHTML =
      data.zone_matrix.map((z) => `<tr><td class="p-3">${esc(z.src_zone)}</td><td class="p-3">${esc(z.dst_zone)}</td><td class="p-3">${fmtBytes(z.bytes)}</td><td class="p-3">${z.flows}</td><td class="p-3">${z.pairs}</td></tr>`).join("") ||
      '<tr><td colspan="5" class="p-4 text-center text-slate-500">No zone matrix data.</td></tr>';
    document.getElementById("exposed-services-body").innerHTML =
      data.exposed_services.map((s) => `<tr><td class="p-3 font-mono">${esc(s.dst_ip)}</td><td class="p-3">${esc(s.dst_zone)}</td><td class="p-3 font-mono">${s.dst_port}/${esc(s.protocol)}</td><td class="p-3">${esc(s.port_hint)}</td><td class="p-3">${s.unique_clients}</td><td class="p-3">${fmtBytes(s.bytes_total)}</td></tr>`).join("") ||
      '<tr><td colspan="6" class="p-4 text-center text-slate-500">No exposed services.</td></tr>';
  }

  async function loadAnomalies() {
    const rows = await AegisFlowAPI.listAnomalies(isDemo());
    document.getElementById("anomalies-list").innerHTML =
      rows.map((a) => `<div class="cyber-card p-4 border-l-4 ${a.severity === "high" ? "border-rose-500" : "border-amber-400"}"><div class="flex justify-between items-center"><span class="font-semibold text-sm">${esc(a.rule_name)}</span><span class="text-xs font-mono text-amber-400">${esc(a.severity.toUpperCase())} • conf ${(a.confidence * 100).toFixed(0)}%</span></div><div class="text-xs text-slate-300 mt-1">${esc(a.explanation)}</div><div class="text-[11px] text-slate-400 mt-2">Investigation: ${esc(a.recommended_investigation)}</div></div>`).join("") ||
      '<div class="cyber-card p-4 text-xs text-slate-500">No behavioral anomalies recorded. Click "Run Detection" after importing or capturing flows.</div>';
  }

  async function loadPolicies() {
    const [pols, findings] = await Promise.all([AegisFlowAPI.listPolicies(), AegisFlowAPI.listPolicyFindings(isDemo())]);
    document.getElementById("policies-table-body").innerHTML =
      pols.map((p) => `<tr><td class="p-3 font-semibold">${esc(p.name)}</td><td class="p-3">${esc(p.src_scope)}</td><td class="p-3">${esc(p.dst_scope)}</td><td class="p-3 font-mono">${esc(p.protocol)}/${p.dst_port ?? "*"}</td><td class="p-3 uppercase">${esc(p.action)}</td><td class="p-3">${esc(p.severity)}</td></tr>`).join("") ||
      '<tr><td colspan="6" class="p-4 text-center text-slate-500">No policies configured. Click "Load Default Policies" or add one above.</td></tr>';
    document.getElementById("policy-findings-list").innerHTML =
      findings.map((f) => `<div class="p-3 rounded bg-slate-900/80 border border-rose-500/30">${esc(f.summary)}</div>`).join("") ||
      '<div class="text-slate-500">No policy findings.</div>';
  }

  async function loadFirewall() {
    const vendor = document.getElementById("fw-vendor-select").value;
    const rows = await AegisFlowAPI.listFirewallProposals(vendor);
    document.getElementById("firewall-proposals-list").innerHTML =
      rows.map((r) => `
        <div class="cyber-card p-4 space-y-2">
          <div class="flex flex-wrap justify-between gap-2 text-xs items-center">
            <span class="font-semibold uppercase ${r.action === "deny" ? "text-rose-400" : "text-emerald-400"}">${esc(r.action)} • ${esc(r.src_subnet)} → ${esc(r.dst_subnet)} (${esc(r.protocol)}/${r.dst_port})</span>
            <div class="flex items-center gap-2">
              <span class="font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300">${esc(r.approval_status)}</span>
              <button class="fw-approve-btn px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40" data-id="${r.id}">Approve</button>
              <button class="fw-reject-btn px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/40" data-id="${r.id}">Reject</button>
              <button class="fw-copy-btn px-2 py-0.5 rounded bg-slate-800 text-sky-300" data-snippet="${esc(r.cli_snippet)}">Copy CLI</button>
            </div>
          </div>
          <pre class="p-2.5 rounded bg-slate-950 text-[11px] text-sky-300 overflow-x-auto">${esc(r.cli_snippet)}</pre>
          <div class="text-[11px] text-slate-400">${esc(r.justification)}</div>
        </div>`).join("") ||
      '<div class="cyber-card p-4 text-xs text-slate-500">No proposals generated yet. Click "Generate Proposals" above.</div>';

    document.querySelectorAll(".fw-approve-btn").forEach((b) =>
      b.addEventListener("click", () => withAction(b, async () => { await AegisFlowAPI.updateProposalStatus(b.dataset.id, "approved"); showToast("Proposal marked approved", "success"); loadFirewall(); }))
    );
    document.querySelectorAll(".fw-reject-btn").forEach((b) =>
      b.addEventListener("click", () => withAction(b, async () => { await AegisFlowAPI.updateProposalStatus(b.dataset.id, "rejected"); showToast("Proposal marked rejected", "info"); loadFirewall(); }))
    );
    document.querySelectorAll(".fw-copy-btn").forEach((b) =>
      b.addEventListener("click", async () => { await navigator.clipboard.writeText(b.dataset.snippet || ""); showToast("CLI rule copied to clipboard", "success"); })
    );
  }

  async function refreshCollectorStatus() {
    try {
      const st = await AegisFlowAPI.getCollectorStatus();
      const badge = document.getElementById("collector-status-badge");
      const metrics = document.getElementById("collector-metrics");
      if (badge) {
        badge.textContent = st.running ? `LISTENING (${st.protocol.toUpperCase()})` : "STOPPED";
        badge.className = st.running
          ? "px-2.5 py-0.5 rounded-full text-[11px] bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
          : "px-2.5 py-0.5 rounded-full text-[11px] bg-slate-800 text-slate-400";
      }
      if (metrics) metrics.textContent = `${st.packets_received} pkts / ${st.flows_ingested} flows`;
    } catch { /* ignore */ }
  }

  async function loadSources() {
    const [rows] = await Promise.all([AegisFlowAPI.listImports(), refreshCollectorStatus()]);
    document.getElementById("imports-table-body").innerHTML =
      rows.map((i) => `<tr><td class="p-3">${esc(i.filename)}</td><td class="p-3 uppercase">${esc(i.format)}</td><td class="p-3">${esc(i.status)}</td><td class="p-3">${i.records_imported}</td><td class="p-3">${i.records_rejected}</td><td class="p-3 font-mono">${esc(i.created_at)}</td></tr>`).join("") ||
      '<tr><td colspan="6" class="p-4 text-center text-slate-500">No import jobs yet.</td></tr>';
  }

  async function loadReports() {
    const rows = await AegisFlowAPI.listReports();
    document.getElementById("reports-table-body").innerHTML =
      rows.map((r) => `<tr><td class="p-3">${esc(r.title)}</td><td class="p-3">${esc(r.report_type)}</td><td class="p-3 uppercase">${esc(r.format)}</td><td class="p-3 font-mono">${esc(r.created_at)}</td><td class="p-3"><a href="/api/reports/${r.id}/download" class="text-sky-400 hover:underline">Download</a></td></tr>`).join("") ||
      '<tr><td colspan="5" class="p-4 text-center text-slate-500">No reports generated yet.</td></tr>';
  }

  async function loadSettings() {
    const [zones, logs] = await Promise.all([AegisFlowAPI.listZones(), AegisFlowAPI.listAuditLogs()]);
    document.getElementById("zones-table-body").innerHTML =
      zones.map((z) => `<tr><td class="p-3 font-semibold">${esc(z.name)}</td><td class="p-3 font-mono text-sky-400">${esc(z.cidr)}</td><td class="p-3 text-slate-400">${esc(z.description || "-")}</td><td class="p-3"><button class="zone-del-btn text-rose-400 hover:underline" data-id="${z.id}">Delete</button></td></tr>`).join("") ||
      '<tr><td colspan="4" class="p-4 text-center text-slate-500">No zones defined yet.</td></tr>';
    document.querySelectorAll(".zone-del-btn").forEach((b) =>
      b.addEventListener("click", () => withAction(b, async () => { await AegisFlowAPI.deleteZone(b.dataset.id); showToast("Zone deleted", "info"); loadSettings(); }))
    );
    document.getElementById("audit-logs-body").innerHTML =
      logs.map((l) => `<tr><td class="p-3">${esc(l.username)}</td><td class="p-3">${esc(l.action)}</td><td class="p-3">${esc(l.resource_type)}</td><td class="p-3 font-mono">${esc(l.timestamp)}</td></tr>`).join("") ||
      '<tr><td colspan="4" class="p-4 text-center text-slate-500">No audit entries.</td></tr>';
  }

  async function runCaptureLive(btn) {
    await withAction(btn, async () => {
      const res = await AegisFlowAPI.captureLive(1.5);
      if (demoToggle) demoToggle.checked = false;
      showToast(`Captured ${res.records_imported} live host connections (${res.anomalies_detected} anomalies)`, "success");
      loadCurrentView();
    });
  }

  async function runLoadDemo(btn) {
    await withAction(btn, async () => {
      const res = await AegisFlowAPI.loadSample(true);
      if (demoToggle) demoToggle.checked = true;
      showToast(`Loaded ${res.ingest.records_imported} demo flows, ${res.anomalies} anomalies, ${res.policy_findings} violations`, "success");
      loadCurrentView();
    });
  }

  // Event bindings
  document.getElementById("btn-capture-live")?.addEventListener("click", (e) => runCaptureLive(e.currentTarget));
  document.getElementById("qs-btn-capture-live")?.addEventListener("click", (e) => runCaptureLive(e.currentTarget));
  document.getElementById("src-btn-capture-live")?.addEventListener("click", (e) => runCaptureLive(e.currentTarget));

  document.getElementById("btn-load-sample")?.addEventListener("click", (e) => runLoadDemo(e.currentTarget));
  document.getElementById("qs-btn-load-demo")?.addEventListener("click", (e) => runLoadDemo(e.currentTarget));
  document.getElementById("qs-btn-goto-sources")?.addEventListener("click", () => switchView("sources"));

  document.getElementById("btn-filter-flows")?.addEventListener("click", loadFlows);
  document.getElementById("topo-mode-select")?.addEventListener("change", loadTopology);
  document.getElementById("btn-topo-2d")?.addEventListener("click", () => { topoRenderMode = "2d"; loadTopology(); });
  document.getElementById("btn-topo-3d")?.addEventListener("click", () => { topoRenderMode = "3d"; loadTopology(); });
  document.getElementById("btn-export-png")?.addEventListener("click", () => AegisTopology2D.exportPNG());

  document.getElementById("btn-run-anomalies")?.addEventListener("click", (e) =>
    withAction(e.currentTarget, async () => { const r = await AegisFlowAPI.runAnomalies(isDemo()); showToast(`Detected ${r.anomalies_detected} anomalies`, "info"); loadAnomalies(); })
  );
  document.getElementById("btn-load-default-policies")?.addEventListener("click", (e) =>
    withAction(e.currentTarget, async () => { const r = await AegisFlowAPI.loadDefaultPolicies(); showToast(`Loaded ${r.imported} default policies`, "success"); loadPolicies(); })
  );
  document.getElementById("btn-eval-policies")?.addEventListener("click", (e) =>
    withAction(e.currentTarget, async () => { const r = await AegisFlowAPI.evaluatePolicies(isDemo()); showToast(`Evaluated ${r.policies_evaluated} policies (${r.findings_count} findings)`, "info"); loadPolicies(); })
  );
  document.getElementById("create-policy-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const portVal = document.getElementById("pol-port").value;
    await AegisFlowAPI.createPolicy({
      name: document.getElementById("pol-name").value.trim(),
      src_scope: document.getElementById("pol-src").value.trim(),
      dst_scope: document.getElementById("pol-dst").value.trim(),
      protocol: document.getElementById("pol-proto").value,
      dst_port: portVal === "" ? null : Number(portVal),
      action: document.getElementById("pol-action").value,
    });
    e.target.reset();
    showToast("Policy created", "success");
    loadPolicies();
  });

  document.getElementById("fw-vendor-select")?.addEventListener("change", loadFirewall);
  document.getElementById("btn-gen-firewall")?.addEventListener("click", (e) =>
    withAction(e.currentTarget, async () => {
      const r = await AegisFlowAPI.generateFirewallProposals(document.getElementById("fw-vendor-select").value, isDemo());
      showToast(`Generated ${r.proposals_generated} candidate firewall rules`, "success");
      loadFirewall();
    })
  );

  document.getElementById("btn-collector-start")?.addEventListener("click", (e) =>
    withAction(e.currentTarget, async () => {
      await AegisFlowAPI.startCollector(
        document.getElementById("collector-proto").value,
        document.getElementById("collector-host").value.trim(),
        Number(document.getElementById("collector-port").value)
      );
      showToast("UDP collector started", "success");
      refreshCollectorStatus();
    })
  );
  document.getElementById("btn-collector-stop")?.addEventListener("click", (e) =>
    withAction(e.currentTarget, async () => { await AegisFlowAPI.stopCollector(); showToast("UDP collector stopped", "info"); refreshCollectorStatus(); })
  );

  document.getElementById("upload-flow-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = document.getElementById("flow-file-input").files[0];
    if (!file) return;
    const msg = document.getElementById("upload-status-msg");
    msg.textContent = "Importing...";
    try {
      const res = await AegisFlowAPI.importFlowFile(file, isDemo());
      msg.textContent = `Imported ${res.records_imported} flows (rejected ${res.records_rejected}).`;
      showToast(`Imported ${res.records_imported} flows from ${file.name}`, "success");
      loadSources();
    } catch (err) {
      msg.textContent = err.message;
      showToast(err.message, "error");
    }
  });

  document.getElementById("btn-generate-report")?.addEventListener("click", (e) =>
    withAction(e.currentTarget, async () => {
      const tpl = document.getElementById("report-template-select").value;
      const fmt = document.getElementById("report-format-select").value;
      const res = await AegisFlowAPI.generateReport(tpl, fmt, isDemo());
      document.getElementById("report-status-msg").textContent = `Generated ${res.filename}`;
      showToast(`Report ready: ${res.filename}`, "success");
      loadReports();
    })
  );

  document.getElementById("create-zone-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await AegisFlowAPI.createZone({
        name: document.getElementById("zone-name").value.trim(),
        cidr: document.getElementById("zone-cidr").value.trim(),
        color: document.getElementById("zone-color").value.trim() || "#38bdf8",
        description: document.getElementById("zone-desc").value.trim(),
      });
      e.target.reset();
      showToast("Network zone added", "success");
      loadSettings();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("btn-reset-workspace")?.addEventListener("click", (e) =>
    withAction(e.currentTarget, async () => { await AegisFlowAPI.resetWorkspace(); showToast("Workspace telemetry reset", "info"); loadCurrentView(); })
  );

  document.getElementById("btn-live-monitor-toggle")?.addEventListener("click", (e) => toggleLiveMonitor(e.currentTarget));
  document.getElementById("analytics-btn-live-toggle")?.addEventListener("click", (e) => toggleLiveMonitor(e.currentTarget));

  document.getElementById("probe-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("btn-run-probe");
    await withAction(btn, async () => {
      const target = document.getElementById("probe-target").value.trim();
      const portsRaw = document.getElementById("probe-ports").value;
      const ports = portsRaw.split(",").map((s) => parseInt(s.trim(), 10)).filter((n) => !Number.isNaN(n) && n >= 1 && n <= 65535);
      const recordFlow = document.getElementById("probe-record-flow").checked;
      const res = await AegisFlowAPI.probeDestination(target, ports.length ? ports : null, recordFlow);

      document.getElementById("probe-result-panel").classList.remove("hidden");
      document.getElementById("probe-res-path").textContent = `${res.local_ip} → ${res.resolved_ip}`;
      document.getElementById("probe-res-rdns").textContent = `Reverse DNS: ${res.reverse_dns || "None"}`;
      document.getElementById("probe-res-icmp").innerHTML = res.icmp.reachable
        ? `<span class="text-emerald-400">REACHABLE (${res.icmp.avg_rtt_ms ?? "<1"} ms avg)</span>`
        : '<span class="text-rose-400">UNREACHABLE / ICMP BLOCKED</span>';
      document.getElementById("probe-res-loss").textContent = `Packet loss: ${res.icmp.packet_loss_pct}%`;
      document.getElementById("probe-res-ports-summary").textContent = `${res.open_ports_count} / ${res.ports.length} Open`;
      document.getElementById("probe-res-recorded").textContent = recordFlow ? `${res.recorded_flows} flows persisted to DB & Topology` : "Not persisted";
      document.getElementById("probe-ports-body").innerHTML = res.ports.map((p) =>
        `<tr><td class="p-3 font-mono">${p.port}</td><td class="p-3"><span class="px-2 py-0.5 rounded text-[11px] ${p.status === "open" ? "bg-emerald-500/20 text-emerald-300" : "bg-slate-800 text-slate-400"}">${esc(p.status.toUpperCase())}</span></td><td class="p-3 font-mono">${p.rtt_ms !== null ? `${p.rtt_ms} ms` : "-"}</td><td class="p-3 text-slate-300">${esc(p.details)}</td></tr>`
      ).join("");

      showToast(`Probe to ${res.resolved_ip} complete (${res.open_ports_count} open ports)`, "success");
      loadProbeView();
    });
  });

  async function loadPingPlotter() {
    try {
      const st = await AegisFlowAPI.pingPlotterStatus();
      renderPingPlotter(st);
      if (st.running && !ppPollTimer) startPingPlotterPolling();
      if (!st.running && ppPollTimer) stopPingPlotterPolling();
    } catch (err) {
      console.error("PingPlotter status error:", err);
    }
  }

  function renderPingPlotter(st) {
    const badge = document.getElementById("pp-status-badge");
    const qBadge = document.getElementById("pp-quality-badge");
    const cntEl = document.getElementById("pp-sample-counter");
    if (badge) {
      badge.textContent = st.running ? `${(st.phase || "MONITORING").toUpperCase()} (${st.target})` : (st.phase || "IDLE").toUpperCase();
      badge.className = st.running
        ? "px-2.5 py-1 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
        : "px-2.5 py-1 rounded-full bg-slate-800 text-slate-400";
    }
    if (qBadge && st.quality) {
      const q = st.quality;
      qBadge.textContent = q.score !== null ? `Quality: ${q.label} (${q.score}/100)` : `Quality: ${q.label}`;
    }
    if (cntEl) cntEl.textContent = `${st.sample_count || 0} samples`;

    const hops = st.hops || [];
    if (hops.length && (!ppSelectedHop || !hops.some((h) => h.hop === ppSelectedHop))) {
      const lastReachable = [...hops].reverse().find((h) => h.ip !== "*");
      ppSelectedHop = lastReachable ? lastReachable.hop : hops[hops.length - 1].hop;
    }

    const tbody = document.getElementById("pp-hops-body");
    if (tbody) {
      tbody.innerHTML = hops.map((h) => {
        const selected = h.hop === ppSelectedHop;
        const avg = h.avg_ms ?? 0;
        const barW = Math.min(100, Math.max(4, Math.round((avg / 150) * 100)));
        const barColor = h.loss_pct >= 20 ? "bg-rose-500" : (avg > 80 ? "bg-amber-400" : "bg-emerald-400");
        return `<tr class="cursor-pointer hover:bg-slate-800/40 ${selected ? "bg-sky-950/40" : ""}" data-hop="${h.hop}">
          <td class="p-2.5 font-mono text-slate-400">${h.hop}</td>
          <td class="p-2.5 font-mono text-sky-300">${esc(h.ip)}</td>
          <td class="p-2.5 text-slate-300">${esc(h.hostname || "-")}</td>
          <td class="p-2.5 font-mono ${h.loss_pct > 0 ? "text-rose-400" : "text-emerald-400"}">${h.loss_pct}%</td>
          <td class="p-2.5 font-mono">${h.cur_ms !== null ? `${h.cur_ms} ms` : "-"}</td>
          <td class="p-2.5 font-mono">${h.avg_ms !== null ? `${h.avg_ms} ms` : "-"}</td>
          <td class="p-2.5 font-mono text-slate-400">${h.min_ms !== null ? `${h.min_ms} ms` : "-"}</td>
          <td class="p-2.5 font-mono text-slate-400">${h.max_ms !== null ? `${h.max_ms} ms` : "-"}</td>
          <td class="p-2.5 font-mono text-indigo-300">${h.jitter_ms} ms</td>
          <td class="p-2.5"><div class="w-full h-2 bg-slate-800 rounded overflow-hidden"><div class="h-full ${barColor}" style="width:${h.ip === "*" ? 0 : barW}%"></div></div></td>
        </tr>`;
      }).join("") || `<tr><td colspan="10" class="p-4 text-center text-slate-500">${st.phase === "tracing_route" ? "Discovering route hops..." : 'Enter a destination IP/domain and click "Start Trace".'}</td></tr>`;

      tbody.querySelectorAll("tr[data-hop]").forEach((row) =>
        row.addEventListener("click", () => { ppSelectedHop = Number(row.dataset.hop); renderPingPlotter(st); })
      );
    }

    const activeHop = hops.find((h) => h.hop === ppSelectedHop) || hops[hops.length - 1];
    const lbl = document.getElementById("pp-selected-hop-label");
    if (lbl) {
      lbl.textContent = activeHop
        ? `Timeline — Hop ${activeHop.hop}: ${activeHop.ip} (${activeHop.hostname || "no rDNS"})`
        : "Continuous Latency & Packet Loss Timeline";
    }

    const canvas = document.getElementById("pp-timeline-chart");
    if (canvas && typeof Chart !== "undefined" && activeHop) {
      const hist = activeHop.history || [];
      const labels = hist.map((p) => p.ts);
      const rtts = hist.map((p) => p.rtt_ms);
      const maxRtt = Math.max(20, ...rtts.filter((v) => v !== null));
      const losses = hist.map((p) => (p.lost ? maxRtt : 0));

      if (ppChart && ppChart.data.datasets.length === 2) {
        ppChart.data.labels = labels;
        ppChart.data.datasets[0].data = rtts;
        ppChart.data.datasets[1].data = losses;
        ppChart.update("none");
      } else {
        if (ppChart) ppChart.destroy();
        ppChart = new Chart(canvas, {
          data: {
            labels,
            datasets: [
              { type: "line", label: "Latency (ms)", data: rtts, borderColor: "#38bdf8", backgroundColor: "rgba(56,189,248,0.15)", fill: true, tension: 0.25, spanGaps: false },
              { type: "bar", label: "Packet Loss", data: losses, backgroundColor: "rgba(239,68,68,0.65)", barThickness: 6 },
            ],
          },
          options: { responsive: true, maintainAspectRatio: false, animation: false, plugins: { legend: { labels: { color: "#cbd5e1" } } }, scales: { x: { ticks: { color: "#94a3b8" } }, y: { beginAtZero: true, ticks: { color: "#94a3b8" } } } },
        });
      }
    }
  }

  function startPingPlotterPolling() {
    if (ppPollTimer) return;
    ppPollTimer = setInterval(async () => {
      if (!AegisFlowAPI.getToken()) return;
      try {
        const st = await AegisFlowAPI.pingPlotterStatus();
        if (currentView === "pingplotter") renderPingPlotter(st);
        if (!st.running) stopPingPlotterPolling();
      } catch { /* ignore */ }
    }, 2000);
  }

  function stopPingPlotterPolling() {
    if (ppPollTimer) {
      clearInterval(ppPollTimer);
      ppPollTimer = null;
    }
  }

  async function loadLocalNetwork() {
    const info = await AegisFlowAPI.localNetworkInterfaces();
    document.getElementById("ln-conn-type").textContent = info.wifi ? `Wi-Fi (${info.wifi.ssid})` : (info.primary_type || "Unknown");
    document.getElementById("ln-wifi-detail").textContent = info.wifi
      ? `Signal: ${info.wifi.signal_pct || "-"} • ${info.wifi.radio_type || "Wi-Fi"} (${info.wifi.rx_mbps || "-"} Mbps)`
      : `OS: ${info.os}`;
    document.getElementById("ln-local-ip").textContent = info.primary_ip || "-";
    document.getElementById("ln-subnet").textContent = `Subnet: ${info.primary_subnet}`;
    document.getElementById("ln-gateway").textContent = info.default_gateway || "-";
    document.getElementById("ln-hostname").textContent = `Host: ${info.hostname}`;
    const subInput = document.getElementById("localnet-subnet");
    if (subInput && !subInput.value) subInput.value = info.primary_subnet;

    document.getElementById("localnet-interfaces-body").innerHTML = (info.interfaces || []).map((i) =>
      `<tr><td class="p-2.5 font-semibold">${esc(i.name)}</td><td class="p-2.5">${esc(i.connection_type)}</td><td class="p-2.5"><span class="px-2 py-0.5 rounded text-[11px] ${i.is_up ? "bg-emerald-500/20 text-emerald-300" : "bg-slate-800 text-slate-400"}">${i.is_up ? "UP" : "DOWN"}</span></td><td class="p-2.5 font-mono">${i.speed_mbps ? `${i.speed_mbps} Mbps` : "-"}</td><td class="p-2.5 font-mono text-sky-300">${esc(i.cidr || i.ipv4 || "-")}</td><td class="p-2.5 font-mono">${esc(i.mac || "-")}</td><td class="p-2.5 font-mono text-slate-400">${fmtBytes(i.bytes_recv)} / ${fmtBytes(i.bytes_sent)}</td></tr>`
    ).join("");
  }

  async function scanLocalNetwork(btn) {
    await withAction(btn, async () => {
      const subnet = document.getElementById("localnet-subnet").value.trim() || null;
      const res = await AegisFlowAPI.localNetworkDiscover(subnet);
      document.getElementById("ln-devices-count").textContent = res.devices_found;
      const body = document.getElementById("localnet-devices-body");
      body.innerHTML = (res.devices || []).map((d) =>
        `<tr>
          <td class="p-2.5 font-mono text-sky-300">${esc(d.ip)}${d.is_self ? ' <span class="text-[10px] text-emerald-400">(This PC)</span>' : ""}${d.is_gateway ? ' <span class="text-[10px] text-amber-400">(Gateway)</span>' : ""}</td>
          <td class="p-2.5">${esc(d.hostname || "-")}</td>
          <td class="p-2.5 font-mono text-slate-300">${esc(d.mac || "-")}</td>
          <td class="p-2.5">${esc(d.vendor)}</td>
          <td class="p-2.5"><span class="px-2 py-0.5 rounded bg-slate-800 text-slate-200">${esc(d.device_type)}</span></td>
          <td class="p-2.5 font-mono">${d.rtt_ms !== null ? `${d.rtt_ms} ms` : "ARP"}</td>
          <td class="p-2.5 font-mono text-slate-400">${esc((d.open_ports || []).join(", ") || "-")}</td>
          <td class="p-2.5"><button class="ln-trace-btn px-2.5 py-1 rounded bg-sky-500/20 text-sky-300 border border-sky-500/40 text-[11px]" data-ip="${esc(d.ip)}">Trace</button></td>
        </tr>`
      ).join("") || '<tr><td colspan="8" class="p-4 text-center text-slate-500">No live devices discovered on this subnet.</td></tr>';

      body.querySelectorAll(".ln-trace-btn").forEach((b) =>
        b.addEventListener("click", async () => {
          document.getElementById("pp-target").value = b.dataset.ip;
          switchView("pingplotter");
          const st = await AegisFlowAPI.pingPlotterStart(b.dataset.ip, 2.0, 20);
          renderPingPlotter(st);
          startPingPlotterPolling();
        })
      );
      showToast(`Discovered ${res.devices_found} devices on ${res.subnet}`, "success");
    });
  }

  document.getElementById("qs-btn-goto-localnet")?.addEventListener("click", () => switchView("localnet"));
  document.getElementById("qs-btn-goto-pingplotter")?.addEventListener("click", () => switchView("pingplotter"));
  document.getElementById("btn-scan-localnet")?.addEventListener("click", (e) => scanLocalNetwork(e.currentTarget));
  document.getElementById("btn-pp-start")?.addEventListener("click", (e) =>
    withAction(e.currentTarget, async () => {
      const target = document.getElementById("pp-target").value.trim();
      const interval = Number(document.getElementById("pp-interval").value || 2);
      const st = await AegisFlowAPI.pingPlotterStart(target, interval, 20);
      ppSelectedHop = null;
      renderPingPlotter(st);
      startPingPlotterPolling();
      showToast(`PingPlotter trace started for ${target}`, "success");
    })
  );
  document.getElementById("btn-pp-stop")?.addEventListener("click", (e) =>
    withAction(e.currentTarget, async () => {
      const st = await AegisFlowAPI.pingPlotterStop();
      stopPingPlotterPolling();
      renderPingPlotter(st);
      showToast("PingPlotter trace stopped", "info");
    })
  );

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    loginError.textContent = "";
    const username = document.getElementById("login-username").value.trim();
    const password = document.getElementById("login-password").value;
    try {
      const res = await AegisFlowAPI.login(username, password);
      AegisFlowAPI.setSession(res.access_token, res.user);
      userBadge.textContent = `${res.user.username} (${res.user.role})`;
      hideLoginModal();
      loadCurrentView();
    } catch (err) {
      loginError.textContent = err.message || "Authentication failed.";
    }
  });

  logoutBtn.addEventListener("click", () => {
    AegisFlowAPI.clearSession();
    userBadge.textContent = "Not signed in";
    showLoginModal();
  });

  if (typeof lucide !== "undefined") lucide.createIcons();
  refreshHealth();
  const user = AegisFlowAPI.getStoredUser();
  if (AegisFlowAPI.getToken() && user) {
    userBadge.textContent = `${user.username} (${user.role})`;
    AegisFlowAPI.liveMonitorStatus().then((st) => {
      updateLiveMonitorUI(st);
      if (st.running) startLivePolling();
    }).catch(() => {});
    loadOverview();
  } else {
    showLoginModal();
  }
});
