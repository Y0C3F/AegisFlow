/**
 * AegisFlow API Client
 */
const AegisFlowAPI = (() => {
  const TOKEN_KEY = "aegisflow_jwt_token";
  const USER_KEY = "aegisflow_user";

  function getToken() {
    return localStorage.getItem(TOKEN_KEY);
  }
  function setSession(token, user) {
    localStorage.setItem(TOKEN_KEY, token);
    localStorage.setItem(USER_KEY, JSON.stringify(user));
  }
  function clearSession() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
  }
  function getStoredUser() {
    try {
      const raw = localStorage.getItem(USER_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  async function request(path, options = {}) {
    const isFormData = options.body instanceof FormData;
    const headers = isFormData ? { ...(options.headers || {}) } : { "Content-Type": "application/json", ...(options.headers || {}) };
    const token = getToken();
    if (token) headers["Authorization"] = `Bearer ${token}`;

    const resp = await fetch(path, { ...options, headers });
    if (resp.status === 401) {
      clearSession();
      window.dispatchEvent(new CustomEvent("aegisflow:auth-required"));
    }
    const ct = resp.headers.get("content-type") || "";
    const data = ct.includes("application/json") ? await resp.json() : await resp.text();
    if (!resp.ok) {
      throw new Error(typeof data === "object" && data?.detail ? data.detail : `HTTP ${resp.status}`);
    }
    return data;
  }

  return {
    getToken,
    setSession,
    clearSession,
    getStoredUser,
    health: () => request("/api/health"),
    login: (username, password) =>
      request("/api/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
    overview: (demo = false) => request(`/api/dashboard/overview?demo=${demo}`),
    analyticsSummary: (demo = false) => request(`/api/analytics/summary?demo=${demo}`),
    communicationMatrix: (demo = false) => request(`/api/analytics/pairs?demo=${demo}`),
    topology: (mode = "full", demo = false) => request(`/api/analytics/topology?mode=${mode}&demo=${demo}`),
    listFlows: (demo = false, search = "", protocol = "") => {
      const params = new URLSearchParams({ demo: String(demo), limit: "200" });
      if (search) params.set("search", search);
      if (protocol) params.set("protocol", protocol);
      return request(`/api/flows?${params.toString()}`);
    },
    importFlowFile: (file, demo = false) => {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("demo", String(demo));
      return request("/api/flows/import", { method: "POST", body: fd });
    },
    loadSample: (demo = true) => request(`/api/flows/load-sample?demo=${demo}`, { method: "POST" }),
    captureLive: (seconds = 1.5) => request(`/api/flows/capture-live?sample_seconds=${seconds}`, { method: "POST" }),
    liveMonitorStatus: () => request("/api/flows/live-monitor/status"),
    liveMonitorStart: (interval_sec = 2.0) =>
      request("/api/flows/live-monitor/start", { method: "POST", body: JSON.stringify({ interval_sec }) }),
    liveMonitorStop: () => request("/api/flows/live-monitor/stop", { method: "POST" }),
    probeDestination: (target, ports, record_flow = true) =>
      request("/api/flows/probe", { method: "POST", body: JSON.stringify({ target, ports, record_flow }) }),
    probeHistory: () => request("/api/flows/probe/history"),
    pingPlotterStart: (target, interval_sec = 2.0, max_hops = 20) =>
      request("/api/flows/pingplotter/start", { method: "POST", body: JSON.stringify({ target, interval_sec, max_hops }) }),
    pingPlotterStop: () => request("/api/flows/pingplotter/stop", { method: "POST" }),
    pingPlotterStatus: () => request("/api/flows/pingplotter/status"),
    localNetworkInterfaces: () => request("/api/flows/local-network/interfaces"),
    localNetworkDiscover: (subnet = null) =>
      request("/api/flows/local-network/discover", { method: "POST", body: JSON.stringify({ subnet }) }),
    listDevices: (demo = false) => request(`/api/devices?demo=${demo}`),
    listAnomalies: (demo = false) => request(`/api/anomalies?demo=${demo}`),
    runAnomalies: (demo = false) => request(`/api/anomalies/run?demo=${demo}`, { method: "POST" }),
    listPolicies: () => request("/api/policies"),
    createPolicy: (payload) => request("/api/policies", { method: "POST", body: JSON.stringify(payload) }),
    loadDefaultPolicies: () => request("/api/policies/load-defaults", { method: "POST" }),
    evaluatePolicies: (demo = false) => request(`/api/policies/evaluate?demo=${demo}`, { method: "POST" }),
    listPolicyFindings: (demo = false) => request(`/api/policies/findings?demo=${demo}`),
    listFirewallProposals: (vendor = "generic") => request(`/api/policies/firewall-proposals?vendor=${vendor}`),
    generateFirewallProposals: (vendor = "generic", demo = false) =>
      request(`/api/policies/firewall-proposals/generate?vendor=${vendor}&demo=${demo}`, { method: "POST" }),
    updateProposalStatus: (id, approval_status) =>
      request(`/api/policies/firewall-proposals/${id}/status`, {
        method: "POST",
        body: JSON.stringify({ approval_status }),
      }),
    listReportTemplates: () => request("/api/reports/templates"),
    listReports: () => request("/api/reports"),
    generateReport: (template, format, demo = false) =>
      request("/api/reports/generate", { method: "POST", body: JSON.stringify({ template, format, demo }) }),
    listZones: () => request("/api/settings/zones"),
    createZone: (payload) => request("/api/settings/zones", { method: "POST", body: JSON.stringify(payload) }),
    deleteZone: (id) => request(`/api/settings/zones/${id}`, { method: "DELETE" }),
    getCollectorStatus: () => request("/api/settings/collector/status"),
    startCollector: (protocol, host, port) =>
      request("/api/settings/collector/start", { method: "POST", body: JSON.stringify({ protocol, host, port }) }),
    stopCollector: () => request("/api/settings/collector/stop", { method: "POST" }),
    listImports: () => request("/api/settings/imports"),
    listAuditLogs: () => request("/api/settings/audit-logs"),
    resetWorkspace: () => request("/api/settings/reset", { method: "POST" }),
  };
})();
