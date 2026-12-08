/**
 * AegisFlow 2D Network Topology Renderer (Cytoscape.js)
 */
const AegisTopology2D = (() => {
  let cy = null;

  function render(containerId, topoData, onSelectNode) {
    const container = document.getElementById(containerId);
    if (!container || typeof cytoscape === "undefined") return;

    const elements = [];
    for (const n of topoData.nodes || []) {
      elements.push({
        data: {
          id: n.id,
          label: n.label || n.id,
          color: n.color || "#38bdf8",
          bytes: n.bytes_total || 0,
          flows: n.flow_count || 0,
          zone: n.zone || "Unknown",
          risky: !!n.is_risky,
        },
        position: { x: (n.x || 0) * 1.4, y: (n.y || 0) * 1.4 },
      });
    }
    for (const e of topoData.edges || []) {
      elements.push({
        data: {
          id: e.id,
          source: e.source,
          target: e.target,
          bytes: e.bytes || 0,
          flows: e.flows || 0,
          protocols: (e.protocols || []).join(", "),
          color: e.risky ? "#ef4444" : "#38bdf8",
        },
      });
    }

    if (cy) cy.destroy();
    cy = cytoscape({
      container,
      elements,
      layout: { name: "preset", fit: true, padding: 36 },
      style: [
        {
          selector: "node",
          style: {
            "background-color": "data(color)",
            label: "data(label)",
            color: "#cbd5e1",
            "font-size": "10px",
            "text-valign": "bottom",
            "text-margin-y": 5,
            width: 24,
            height: 24,
            "border-width": 2,
            "border-color": "#0f172a",
          },
        },
        {
          selector: "edge",
          style: {
            width: 2,
            "line-color": "data(color)",
            "target-arrow-color": "data(color)",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            opacity: 0.72,
          },
        },
        {
          selector: ":selected",
          style: {
            "border-color": "#f8fafc",
            "border-width": 3,
          },
        },
      ],
    });

    if (onSelectNode) {
      cy.on("tap", "node", (evt) => onSelectNode(evt.target.data()));
    }
  }

  function exportPNG() {
    if (!cy) return;
    const png = cy.png({ bg: "#070b14", full: true, scale: 2 });
    const a = document.createElement("a");
    a.href = png;
    a.download = "aegisflow_topology.png";
    a.click();
  }

  return { render, exportPNG };
})();
