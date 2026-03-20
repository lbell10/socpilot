"use client";

import { useState } from "react";

type Severity = "Low" | "Medium" | "High" | "Critical" | "Unknown";

type Iocs = {
  ips: string[];
  domains: string[];
  urls: string[];
  users: string[];
  hashes: string[];
  processes: string[];
};

type AnalysisResult = {
  summary: string;
  severity: Severity | string;
  confidence: string;
  why_it_matters: string;
  mitre_attack: string;
  iocs: Iocs;
  investigation_steps: string[];
  recommended_actions: string[];
  analyst_notes: string;
};

const emptyIocs: Iocs = {
  ips: [],
  domains: [],
  urls: [],
  users: [],
  hashes: [],
  processes: [],
};

export default function Home() {
  const [inputType, setInputType] = useState("Security Alert");
  const [userInput, setUserInput] = useState("");
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [rawResult, setRawResult] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);

  const handleAnalyze = async () => {
    if (!userInput.trim()) {
      setError("Please paste some data first.");
      setResult(null);
      return;
    }

    try {
      setLoading(true);
      setError("");
      setResult(null);
      setRawResult("");
      setCopied(false);

      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          inputType,
          data: userInput,
        }),
      });

      const dataRes = await res.json();

      if (!res.ok) {
        throw new Error(dataRes.error || "Failed to analyze input.");
      }

      const safeResult: AnalysisResult = {
        ...dataRes.result,
        iocs: dataRes.result?.iocs || emptyIocs,
      };

      setResult(safeResult);
      setRawResult(JSON.stringify(safeResult, null, 2));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong.");
      setResult(null);
      setRawResult("");
    } finally {
      setLoading(false);
    }
  };

  const handleCopyNotes = async () => {
    if (!result?.analyst_notes) return;

    try {
      await navigator.clipboard.writeText(result.analyst_notes);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setError("Failed to copy analyst notes.");
    }
  };

  const handleExportReport = () => {
    if (!result) return;

    const report = `
SOCPilot Incident Report
========================

Input Type:
${inputType}

Summary:
${result.summary}

Severity:
${result.severity}

Confidence:
${result.confidence}

Why It Matters:
${result.why_it_matters}

MITRE ATT&CK:
${result.mitre_attack}

IOCs
----
IPs: ${result.iocs?.ips?.join(", ") || "None"}
Domains: ${result.iocs?.domains?.join(", ") || "None"}
URLs: ${result.iocs?.urls?.join(", ") || "None"}
Users: ${result.iocs?.users?.join(", ") || "None"}
Hashes: ${result.iocs?.hashes?.join(", ") || "None"}
Processes: ${result.iocs?.processes?.join(", ") || "None"}

Investigation Steps:
${(result.investigation_steps || []).map((s, i) => `${i + 1}. ${s}`).join("\n")}

Recommended Actions:
${(result.recommended_actions || []).map((s, i) => `${i + 1}. ${s}`).join("\n")}

Analyst Notes:
${result.analyst_notes}
`.trim();

    const blob = new Blob([report], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "socpilot-report.txt";
    a.click();
    URL.revokeObjectURL(url);
  };

  const severity = normalizeSeverity(result?.severity);

  return (
    <main className="min-h-screen bg-[#081120] text-white">
      <div className="mx-auto max-w-7xl px-6 py-8">
        <div className="mb-8 flex items-center justify-between border-b border-cyan-900/40 pb-4">
          <div>
            <h1 className="text-4xl font-bold tracking-tight text-cyan-300">
              SOCPilot
            </h1>
            <p className="mt-2 text-sm text-slate-400">
              AI-powered SOC triage assistant for alerts, logs, indicators, and investigation support.
            </p>
          </div>

          <div className="hidden md:flex items-center gap-3">
            <div className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-slate-300">
              Status: <span className="text-emerald-400">Operational</span>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-slate-300">
              Mode: <span className="text-cyan-300">Triage</span>
            </div>
          </div>
        </div>

        <div className="grid gap-6 lg:grid-cols-12">
          <section className="lg:col-span-4">
            <div className="rounded-2xl border border-slate-800 bg-slate-950/80 p-5 shadow-2xl shadow-cyan-950/10">
              <div className="mb-5">
                <h2 className="text-lg font-semibold text-slate-100">
                  Alert Intake
                </h2>
                <p className="mt-1 text-sm text-slate-400">
                  Submit an alert, log, email artifact, IP/domain, or process activity for AI triage.
                </p>
              </div>

              <label className="mb-2 block text-xs font-semibold uppercase tracking-wide text-slate-400">
                Input Type
              </label>
              <select
                value={inputType}
                onChange={(e) => setInputType(e.target.value)}
                className="mb-4 w-full rounded-xl border border-slate-700 bg-slate-900 px-4 py-3 text-sm text-white outline-none transition focus:border-cyan-500"
              >
                <option>Security Alert</option>
                <option>Log Entry</option>
                <option>Suspicious Email</option>
                <option>IP / Domain</option>
                <option>Process / Command</option>
              </select>

              <label className="mb-2 block text-xs font-semibold uppercase tracking-wide text-slate-400">
                Raw Event Data
              </label>
              <textarea
                value={userInput}
                onChange={(e) => setUserInput(e.target.value)}
                placeholder="Paste security event details, log snippets, suspicious activity, or an indicator..."
                className="mb-4 h-56 w-full rounded-xl border border-slate-700 bg-slate-900 px-4 py-3 text-sm text-white outline-none transition focus:border-cyan-500"
              />

              <div className="flex flex-wrap gap-3">
                <button
                  type="button"
                  onClick={() =>
                    setUserInput(
                      "Multiple failed login attempts detected for user jdoe from IP 185.220.101.4 followed by a successful login 2 minutes later."
                    )
                  }
                  className="rounded-xl border border-slate-700 bg-slate-900 px-4 py-3 text-sm font-medium text-slate-300 transition hover:border-cyan-700 hover:bg-slate-800"
                >
                  Load Sample
                </button>

                <button
                  onClick={handleAnalyze}
                  disabled={loading}
                  className="rounded-xl bg-cyan-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-cyan-500 disabled:cursor-not-allowed disabled:bg-cyan-800"
                >
                  {loading ? "Analyzing..." : "Analyze Alert"}
                </button>
              </div>

              {error && (
                <div className="mt-4 rounded-xl border border-red-900/50 bg-red-950/30 px-4 py-3 text-sm text-red-300">
                  {error}
                </div>
              )}
            </div>
          </section>

          <section className="lg:col-span-8">
            <div className="grid gap-6">
              <div className="grid gap-4 md:grid-cols-4">
                <StatCard
                  label="Case Status"
                  value={result ? "Analyzed" : "Awaiting Input"}
                  accent="cyan"
                />
                <StatCard
                  label="Severity"
                  value={severity}
                  accent={severityAccent(severity)}
                />
                <StatCard
                  label="Confidence"
                  value={result?.confidence || "N/A"}
                  accent="amber"
                />
                <StatCard
                  label="Framework"
                  value="MITRE ATT&CK"
                  accent="violet"
                />
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-950/80 p-5 shadow-2xl shadow-cyan-950/10">
                <div className="mb-5 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
                  <div>
                    <h2 className="text-lg font-semibold text-slate-100">
                      Triage Report
                    </h2>
                    <p className="mt-1 text-sm text-slate-400">
                      Structured SOC-style analysis generated from the submitted input.
                    </p>
                  </div>

                  <div className="flex gap-2">
                    <button
                      onClick={handleCopyNotes}
                      disabled={!result}
                      className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-semibold text-slate-300 transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {copied ? "Copied" : "Copy Notes"}
                    </button>

                    <button
                      onClick={handleExportReport}
                      disabled={!result}
                      className="rounded-lg border border-cyan-800 bg-cyan-950/30 px-3 py-2 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-900/40 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      Export Report
                    </button>

                    <div className={`rounded-full border px-3 py-2 text-xs font-semibold uppercase tracking-wide ${getSeverityStyles(severity)}`}>
                      {severity} Severity
                    </div>
                  </div>
                </div>

                {!result ? (
                  <div className="rounded-xl border border-dashed border-slate-700 bg-slate-900/60 p-8 text-center text-sm text-slate-500">
                    No triage report yet. Submit an alert to generate investigation guidance.
                  </div>
                ) : (
                  <div className="grid gap-4 md:grid-cols-2">
                    <SectionCard title="Summary" content={result.summary} />
                    <SectionCard title="Why It Matters" content={result.why_it_matters} />
                    <SectionCard title="MITRE ATT&CK" content={result.mitre_attack} />
                    <SectionCard title="Analyst Notes" content={result.analyst_notes} />
                    <ListCard title="Investigation Steps" items={result.investigation_steps || []} />
                    <ListCard title="Recommended Actions" items={result.recommended_actions || []} />
                  </div>
                )}
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-950/80 p-5">
                <h3 className="mb-4 text-sm font-semibold uppercase tracking-wide text-slate-400">
                  IOC Extraction
                </h3>

                {!result ? (
                  <div className="rounded-xl border border-dashed border-slate-700 bg-slate-900/60 p-6 text-sm text-slate-500">
                    No indicators extracted yet.
                  </div>
                ) : (
                  <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
                    <IocCard title="IPs" items={result.iocs?.ips || []} />
                    <IocCard title="Domains" items={result.iocs?.domains || []} />
                    <IocCard title="URLs" items={result.iocs?.urls || []} />
                    <IocCard title="Users" items={result.iocs?.users || []} />
                    <IocCard title="Hashes" items={result.iocs?.hashes || []} />
                    <IocCard title="Processes" items={result.iocs?.processes || []} />
                  </div>
                )}
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-950/80 p-5">
                <h3 className="mb-3 text-sm font-semibold uppercase tracking-wide text-slate-400">
                  Raw JSON Output
                </h3>
                <pre className="overflow-x-auto whitespace-pre-wrap rounded-xl border border-slate-800 bg-slate-900 p-4 text-sm text-slate-300">
                  {rawResult || "No output yet."}
                </pre>
              </div>
            </div>
          </section>
        </div>
      </div>
    </main>
  );
}

function StatCard({
  label,
  value,
  accent,
}: {
  label: string;
  value: string;
  accent: "cyan" | "emerald" | "amber" | "red" | "violet" | "slate";
}) {
  const accentMap: Record<string, string> = {
    cyan: "text-cyan-300 border-cyan-900/40",
    emerald: "text-emerald-300 border-emerald-900/40",
    amber: "text-amber-300 border-amber-900/40",
    red: "text-red-300 border-red-900/40",
    violet: "text-violet-300 border-violet-900/40",
    slate: "text-slate-300 border-slate-800",
  };

  return (
    <div className={`rounded-2xl border bg-slate-950/80 p-4 ${accentMap[accent]}`}>
      <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
      <p className="mt-2 text-lg font-semibold">{value}</p>
    </div>
  );
}

function SectionCard({
  title,
  content,
}: {
  title: string;
  content: string;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
      <h3 className="mb-3 text-sm font-semibold uppercase tracking-wide text-slate-400">
        {title}
      </h3>
      <p className="text-sm leading-6 text-slate-200">
        {content || "No data available."}
      </p>
    </div>
  );
}

function ListCard({
  title,
  items,
}: {
  title: string;
  items: string[];
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
      <h3 className="mb-3 text-sm font-semibold uppercase tracking-wide text-slate-400">
        {title}
      </h3>
      {items.length ? (
        <ul className="space-y-2 text-sm text-slate-200">
          {items.map((item, index) => (
            <li key={index} className="rounded-lg bg-slate-950 px-3 py-2">
              {item}
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-slate-500">No data available.</p>
      )}
    </div>
  );
}

function IocCard({
  title,
  items,
}: {
  title: string;
  items: string[];
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
      <h3 className="mb-3 text-sm font-semibold uppercase tracking-wide text-cyan-300">
        {title}
      </h3>
      {items.length ? (
        <ul className="space-y-2 text-sm text-slate-200">
          {items.map((item, index) => (
            <li key={index} className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 break-all">
              {item}
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-slate-500">None found.</p>
      )}
    </div>
  );
}

function normalizeSeverity(value?: string): Severity {
  const v = (value || "").trim().toLowerCase();

  if (v.includes("critical")) return "Critical";
  if (v.includes("high")) return "High";
  if (v.includes("medium")) return "Medium";
  if (v.includes("low")) return "Low";

  return "Unknown";
}

function getSeverityStyles(severity: Severity) {
  switch (severity) {
    case "Critical":
      return "border-red-700 bg-red-950/40 text-red-300";
    case "High":
      return "border-orange-700 bg-orange-950/40 text-orange-300";
    case "Medium":
      return "border-amber-700 bg-amber-950/40 text-amber-300";
    case "Low":
      return "border-emerald-700 bg-emerald-950/40 text-emerald-300";
    default:
      return "border-slate-700 bg-slate-900 text-slate-300";
  }
}

function severityAccent(
  severity: Severity
): "cyan" | "emerald" | "amber" | "red" | "violet" | "slate" {
  switch (severity) {
    case "Critical":
      return "red";
    case "High":
      return "red";
    case "Medium":
      return "amber";
    case "Low":
      return "emerald";
    default:
      return "slate";
  }
}