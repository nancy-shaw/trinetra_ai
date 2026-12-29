import cytoscape from "cytoscape";
import { Maximize2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { PageHeader, Panel, Severity, SimulatedTag, formatTime } from "../components/ui.jsx";
import useApi from "../hooks/useApi.js";

// Shape and colour both show risk, so the map does not rely on colour alone
const RISK = {
  safe: { label: "Safe", color: "#3fa37a", shape: "ellipse", mark: "●" },
  suspicious: { label: "Suspicious", color: "#d99a2b", shape: "diamond", mark: "◆" },
  high_risk: { label: "High risk", color: "#d5544f", shape: "triangle", mark: "▲" },
};

const STYLE = [
  { selector: "node", style: {
    label: "data(label)", color: "#e6edf5", "font-family": "JetBrains Mono, monospace", "font-size": 12, "line-height": 1.5,
    "text-wrap": "wrap", "text-valign": "bottom", "text-margin-y": 8, width: 36, height: 36,
    "text-background-color": "#151f2e", "text-background-opacity": 0.95, "text-background-padding": 3,
    "background-color": "data(color)", shape: "data(shape)" } },
  { selector: "node[type = 'router']", style: { width: 56, height: 56, "border-width": 4, "border-color": "#22d3ee" } },
  { selector: "node[status = 'simulated_blocked']", style: { "border-width": 4, "border-style": "dashed", "border-color": "#e6edf5" } },
  { selector: "node:selected", style: { "underlay-color": "#ffffff", "underlay-opacity": 0.25, "underlay-padding": 12, "underlay-shape": "ellipse" } },
  { selector: "edge", style: { width: 1, "line-color": "#3a4c68", "curve-style": "bezier" } },
  { selector: "edge.hover", style: { width: 2, "line-color": "#3b82f6", label: "data(protocol)", color: "#e6edf5",
    "font-size": 10, "text-background-color": "#0b1220", "text-background-opacity": 1, "text-background-padding": 3 } },
];

// Gateway in the middle, every other device spaced evenly on an ellipse
function toElements({ nodes, edges }) {
  const hub = nodes.find((d) => d.device_type === "router");
  const ring = nodes.filter((d) => d !== hub);
  const rx = Math.max(320, ring.length * 45), ry = Math.max(230, ring.length * 32);
  const position = (d) => {
    if (d === hub) return { x: 0, y: 0 };
    const angle = (2 * Math.PI * ring.indexOf(d)) / ring.length - Math.PI / 2;
    return { x: rx * Math.cos(angle), y: ry * Math.sin(angle) };
  };
  return [
    ...nodes.map((d) => ({ position: position(d), data: {
      id: `d${d.id}`, deviceId: d.id, type: d.device_type, status: d.status, label: `${d.hostname}\n${d.ip_address}`,
      tip: `${d.hostname}\n${d.ip_address}\nRisk: ${RISK[d.risk_level].label}`,
      color: RISK[d.risk_level].color, shape: RISK[d.risk_level].shape } })),
    ...edges.map((e) => ({ data: {
      id: `e${e.id}`, source: `d${e.source}`, target: `d${e.target}`, protocol: e.protocol, tip: `Connection: ${e.protocol}` } })),
  ];
}

export default function Topology() {
  const topology = useApi("/topology");
  const alerts = useApi("/alerts");
  const [selected, setSelected] = useState(null);
  const [tip, setTip] = useState(null);
  const box = useRef(null);
  const graph = useRef(null);
  // Redraw only when something visible on the map changes, not on every refresh
  const signature = topology.data ? JSON.stringify(toElements(topology.data)) : "";

  useEffect(() => {
    if (!signature) return;
    const cy = cytoscape({
      container: box.current, elements: JSON.parse(signature), style: STYLE,
      layout: { name: "preset", padding: 40 }, minZoom: 0.3, maxZoom: 2.5,
    });
    cy.on("tap", "node", (event) => setSelected(event.target.data("deviceId")));
    graph.current = cy;
    document.fonts.ready.then(() => !cy.destroyed() && cy.style().update());
    cy.on("mouseover", "node, edge", (e) => {
      e.target.addClass("hover");
      const { x, y } = e.renderedPosition;
      setTip({ text: e.target.data("tip"), x, y, flipX: x > cy.width() / 2, flipY: y > cy.height() / 2 });
    });
    cy.on("mouseout", "node, edge", (e) => { e.target.removeClass("hover"); setTip(null); });
    cy.on("pan zoom drag", () => setTip(null));
    cy.on("tap", (e) => e.target === cy && setSelected(null));
    const observer = new ResizeObserver(() => { cy.resize(); cy.fit(undefined, 40); });
    observer.observe(box.current);
    return () => { observer.disconnect(); setTip(null); cy.destroy(); graph.current = null; };
  }, [signature]);

  useEffect(() => {
    graph.current?.nodes().unselect();
    graph.current?.$id(`d${selected}`).select();
  }, [selected, signature]);

  const nodes = topology.data?.nodes || [];
  const device = nodes.find((d) => d.id === selected);
  const related = (alerts.data || []).filter((a) => a.device_id === selected);

  return (
    <div className="space-y-4 max-w-7xl mx-auto">
      <PageHeader title="Network Map" description="Select a device to inspect it. Drag to move, scroll to zoom.">
        {nodes.some((d) => d.data_source === "simulated") && <SimulatedTag />}
        <button onClick={() => graph.current?.fit(undefined, 40)} className="flex items-center gap-2 border border-info/50 hover:bg-info/15 px-3 py-2 font-medium">
          <Maximize2 size={14} /> Fit to screen
        </button>
      </PageHeader>

      {topology.error && <p role="alert" className="border border-danger rounded p-3">Could not load the map: {topology.error}</p>}

      <ul className="flex flex-wrap gap-4 text-muted">
        {Object.values(RISK).map((r) => (
          <li key={r.label}><span style={{ color: r.color }}>{r.mark}</span> {r.label}</li>
        ))}
        <li>Cyan ring: gateway</li>
        <li>Dashed outline: blocked (simulated)</li>
        <li>White halo: selected</li>
      </ul>

      <div className="grid lg:grid-cols-[1fr_18rem] gap-4">
        <div className="relative min-w-0">
          <div ref={box} className="bg-panel border border-line rounded-lg h-[calc(100vh-13rem)] min-h-96" />
          {tip && <div role="tooltip" style={{ left: tip.x, top: tip.y, transform: `translate(${tip.flipX ? "calc(-100% - 12px)" : "12px"}, ${tip.flipY ? "calc(-100% - 12px)" : "12px"})` }} className="whitespace-pre absolute pointer-events-none bg-base border border-line rounded px-2 py-1 font-mono text-xs">{tip.text}</div>}
        </div>
        <Panel title="Device details">
          <select aria-label="Choose a device" value={selected ?? ""}
            onChange={(e) => setSelected(Number(e.target.value) || null)}
            className="w-full bg-base border border-line rounded p-2 mb-3">
            <option value="">Select a device or click the map</option>
            {nodes.map((d) => <option key={d.id} value={d.id}>{d.hostname}</option>)}
          </select>
          {device && (
            <>
              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
                {[["IP", device.ip_address], ["MAC", device.mac_address || "Unknown"], ["Type", device.device_type],
                  ["Risk", RISK[device.risk_level].label],
                  ["Status", device.status === "active" ? "Active" : "Blocked (simulated)"],
                  ["Source", device.data_source], ["Last seen", formatTime(device.last_seen)]].map(([k, v]) => (
                  <div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="break-all font-mono text-xs">{v}</dd></div>
                ))}
              </dl>
              <h3 className="font-semibold mt-4 mb-2">Alerts for this device</h3>
              {related.length ? (
                <ul className="space-y-2">
                  {related.map((a) => (
                    <li key={a.id} className="flex justify-between gap-2"><span>{a.category}</span><Severity level={a.severity} /></li>
                  ))}
                </ul>
              ) : <p className="text-muted">No alerts for this device.</p>}
            </>
          )}
        </Panel>
      </div>
    </div>
  );
}
