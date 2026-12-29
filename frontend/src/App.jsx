import { Bell, FileText, History as HistoryIcon, LayoutDashboard, Menu, Network, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import Alerts from "./pages/Alerts.jsx";
import History from "./pages/History.jsx";
import Incidents from "./pages/Incidents.jsx";
import useApi from "./hooks/useApi.js";
import Overview from "./pages/Overview.jsx";
import Topology from "./pages/Topology.jsx";

const PAGES = {
  overview: { label: "Dashboard", icon: LayoutDashboard, page: Overview },
  topology: { label: "Network Map", icon: Network, page: Topology },
  alerts: { label: "Threat Alerts", icon: Bell, page: Alerts },
  incidents: { label: "Incidents", icon: FileText, page: Incidents },
  history: { label: "Response Log", icon: HistoryIcon, page: History },
};

// Hash looks like #page or #page/id
function readHash() {
  const [page, id] = window.location.hash.slice(1).split("/");
  return { active: PAGES[page] ? page : "overview", id: Number(id) || null };
}

export default function App() {
  const [{ active, id }, setRoute] = useState(readHash);

  useEffect(() => {
    const update = () => setRoute(readHash());
    window.addEventListener("hashchange", update);
    return () => window.removeEventListener("hashchange", update);
  }, []);

  const [menu, setMenu] = useState(false);
  const health = useApi("/health");
  const devices = useApi("/devices");
  const Page = PAGES[active].page;
  return (
    <div className="min-h-screen md:flex">
      <aside className="bg-side border-b md:border-b-0 md:border-r border-line md:w-64 shrink-0 md:sticky md:top-0 md:h-screen flex flex-col p-4">
        <div className="flex items-center gap-3 px-1">
          <span className="bg-info/15 text-info rounded-lg p-2 shrink-0"><ShieldCheck size={24} /></span>
          <div className="min-w-0">
            <p className="text-xl font-bold tracking-wider text-white leading-tight">TRINETRA</p>
            <p className="text-[11px] text-muted">Network Security Intelligence</p>
          </div>
          <button aria-label="Toggle menu" aria-expanded={menu} onClick={() => setMenu(!menu)} className="md:hidden ml-auto p-2"><Menu size={20} /></button>
        </div>
        <div className={`${menu ? "flex" : "hidden"} md:flex flex-col flex-1`}>
          <nav className="mt-6 space-y-1">
            {Object.entries(PAGES).map(([key, { label, icon: Icon }]) => (
              <a key={key} href={`#${key}`} onClick={() => setMenu(false)} aria-current={key === active ? "page" : undefined}
                className={`flex items-center gap-3 rounded-md border-l-2 px-3 py-2.5 font-medium ${key === active ? "border-info bg-info/15 text-white [&>svg]:text-info" : "border-transparent text-muted hover:bg-white/5 hover:text-ink"}`}>
                <Icon size={18} /> {label}
              </a>
            ))}
          </nav>
          <dl className="mt-6 md:mt-auto border border-line bg-panel/60 rounded-lg p-3 text-xs space-y-2">
            <div className="flex justify-between"><dt className="text-muted">API connection</dt>
              <dd className={health.error ? "text-danger" : "text-safe"}>{health.error ? "Unreachable" : health.data ? "Connected" : "Checking"}</dd></div>
            {devices.data?.some((d) => d.data_source === "simulated") && (
              <div className="flex justify-between"><dt className="text-muted">Environment</dt><dd className="text-warn">Simulation</dd></div>
            )}
          </dl>
        </div>
      </aside>
      <main className="flex-1 p-4 md:p-8 min-w-0">
        <Page key={`${active}-${id}`} id={id} />
      </main>
    </div>
  );
}
