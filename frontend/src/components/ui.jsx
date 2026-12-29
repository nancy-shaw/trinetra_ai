const TONES = {
  critical: "text-danger bg-danger/15 border-danger/60",
  high: "text-danger bg-danger/5 border-danger/30",
  medium: "text-warn bg-warn/10 border-warn/30",
  low: "text-info bg-info/10 border-info/30",
  new: "text-info bg-info/10 border-info/30",
  pending: "text-warn bg-warn/10 border-warn/30",
  reviewed: "text-muted bg-white/5 border-line",
  rejected: "text-muted bg-white/5 border-line",
  resolved: "text-safe bg-safe/10 border-safe/30",
  approved: "text-safe bg-safe/10 border-safe/30",
};

export function Badge({ value }) {
  return <span className={`inline-block border rounded px-2 py-0.5 text-xs font-medium capitalize ${TONES[value]}`}>{value}</span>;
}

export const Severity = ({ level }) => <Badge value={level} />;

export function Panel({ title, className = "", children }) {
  return (
    <section className={`bg-panel border border-line rounded-lg p-5 min-w-0 shadow-sm ${className}`}>
      <h2 className="font-semibold mb-4">{title}</h2>
      {children}
    </section>
  );
}

export function PageHeader({ title, description, children }) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-3 pb-2">
      <div>
        <h1 className="text-xl font-semibold">{title}</h1>
        <p className="text-muted mt-1">{description}</p>
      </div>
      <div className="flex flex-wrap items-center gap-3">{children}</div>
    </header>
  );
}

export const SimulatedTag = () => (
  <span className="border border-warn/40 bg-warn/10 text-warn rounded px-2 py-1 text-xs font-medium">Simulated data</span>
);

export const formatTime = (value) =>
  new Date(value).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
