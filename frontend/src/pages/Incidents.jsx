import { useState } from "react";
import { Badge, PageHeader, Panel, Severity, formatTime } from "../components/ui.jsx";
import useApi from "../hooks/useApi.js";
import { request } from "../services/api.js";

const button = "border rounded px-3 py-1.5 hover:bg-line disabled:opacity-50";

function Report({ id }) {
  const { data: i, error, reload } = useApi(`/incidents/${id}`);
  const [reason, setReason] = useState("");
  const [choice, setChoice] = useState(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  async function confirm() {
    setBusy(true);
    try {
      await request(`/incidents/${id}/${choice}`, { method: "POST", body: JSON.stringify({ reason }) });
      setMessage(choice === "approve"
        ? "Simulated block approved. Only the dashboard record changed; no network traffic was blocked."
        : "Proposed block rejected. The device status is unchanged.");
      setChoice(null);
    } catch (e) {
      setMessage(e.message);
    } finally {
      setBusy(false);
      reload();
    }
  }

  if (!i) return <p className="text-muted">{error || "Loading report"}</p>;
  const facts = [
    ["Affected device", `${i.device_name} (${i.device_ip})`], ["Detected activity", i.detected_activity],
    ["Detected", formatTime(i.detected_at)], ["MITRE ATT&CK", i.mitre_technique || "Not provided"],
    ["Device status", i.device_status === "active" ? "Active" : "Blocked (simulated)"],
    ["Response status", <Badge value={i.response_status} />], ["Data", i.data_source],
  ];

  return (
    <Panel title={`Incident report ${i.code}`}>
      <Severity level={i.severity} />
      <dl className="grid sm:grid-cols-[12rem_1fr] gap-x-3 gap-y-1 my-3">
        {facts.map(([k, v]) => <div key={k} className="contents"><dt className="text-muted">{k}</dt><dd>{v}</dd></div>)}
      </dl>
      {[["What happened", i.explanation], ["Potential impact", i.impact], ["Recommended response", i.recommendation]].map(([title, text]) => (
        <div key={title} className="mt-3 max-w-prose">
          <h3 className="font-semibold">{title}</h3>
          <p>{text}</p>
        </div>
      ))}

      {i.response_status === "pending" && (
        <div className="border-t border-line mt-4 pt-4 space-y-2">
          <label className="block">Reason for your decision (at least 3 characters)
            <textarea className="block w-full bg-base border border-line rounded p-2 mt-1" maxLength={500}
              value={reason} onChange={(e) => setReason(e.target.value)} />
          </label>
          {!choice ? (
            <div className="flex flex-wrap gap-2">
              <button className={`${button} border-danger`} disabled={reason.trim().length < 3 || i.device_status !== "active"}
                onClick={() => setChoice("approve")}>Approve simulated block</button>
              <button className={`${button} border-line`} disabled={reason.trim().length < 3}
                onClick={() => setChoice("reject")}>Reject block</button>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <span>Confirm: {choice} the simulated block of {i.device_name}?</span>
              <button className={`${button} border-danger`} disabled={busy} onClick={confirm}>Confirm {choice}</button>
              <button className={`${button} border-line`} disabled={busy} onClick={() => setChoice(null)}>Cancel</button>
            </div>
          )}
          {i.device_status !== "active" && <p className="text-muted">This device is already blocked in the simulation.</p>}
        </div>
      )}
      {message && <p role="status" className="border border-info rounded p-3 mt-3">{message}</p>}
    </Panel>
  );
}

export default function Incidents({ id }) {
  const list = useApi("/incidents");
  return (
    <div className="space-y-4 max-w-6xl mx-auto">
      <PageHeader title="Incidents" description="Review reports and decide on the proposed simulated block" />
      {list.error && <p role="alert" className="border border-danger rounded p-3">{list.error}</p>}
      {id && <Report id={id} />}
      <Panel title="All incident reports">
        {list.data?.length === 0 && <p className="text-muted">No reports yet. Open an alert and create one.</p>}
 <div className="overflow-x-auto">
          <table className="w-full whitespace-nowrap">
            <thead><tr>{["Incident", "Threat", "Affected device", "Severity", "Detected", "Response", ""].map((h, n) => <th key={n}>{h}</th>)}</tr></thead>
            <tbody>
              {(list.data || []).map((i) => (
                <tr key={i.id}>
                  <td className="font-mono">{i.code}</td><td>{i.detected_activity}</td><td>{i.device_name}</td>
                  <td><Severity level={i.severity} /></td><td className="font-mono text-xs">{formatTime(i.detected_at)}</td>
                  <td><Badge value={i.response_status} /></td>
                  <td><a className="text-info hover:underline" href={`#incidents/${i.id}`}>Open report</a></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
