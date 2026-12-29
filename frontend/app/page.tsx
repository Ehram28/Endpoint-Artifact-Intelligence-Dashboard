"use client";

/**
 * Endpoint Artifact Intelligence Dashboard — single-page investigator UI.
 * Views: Overview / Timeline / Explorer / IOCs, scoped to the active
 * case, backed by the FastAPI backend.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import {
  API_BASE,
  createCase,
  deleteCase,
  downloadReport,
  fetchCases,
  fetchHealth,
  fetchStats,
  ingestFile,
  loadSampleData,
  type Artifact,
  type CaseInfo,
  type Stats,
} from "@/lib/api";
import Header, { type ActionResult } from "@/components/Header";
import Overview from "@/components/Overview";
import Timeline from "@/components/Timeline";
import Explorer from "@/components/Explorer";
import IocPanel from "@/components/IocPanel";
import ArtifactDetail from "@/components/ArtifactDetail";

type Tab = "overview" | "timeline" | "explorer" | "iocs";

const TABS: { id: Tab; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "timeline", label: "Timeline" },
  { id: "explorer", label: "Artifact Explorer" },
  { id: "iocs", label: "IOCs" },
];

const CASE_STORAGE_KEY = "eaid.activeCaseId";

export default function Home() {
  const [online, setOnline] = useState<boolean | null>(null);
  const [cases, setCases] = useState<CaseInfo[]>([]);
  const [caseId, setCaseId] = useState<number | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [refreshKey, setRefreshKey] = useState(0);
  const [busy, setBusy] = useState(false);
  const [reportBusy, setReportBusy] = useState(false);
  const [notice, setNotice] = useState<ActionResult | null>(null);
  const [selected, setSelected] = useState<Artifact | null>(null);
  const [explorerFlaggedOnly, setExplorerFlaggedOnly] = useState(false);
  const noticeTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const showNotice = useCallback((result: ActionResult) => {
    setNotice(result);
    if (noticeTimer.current) clearTimeout(noticeTimer.current);
    noticeTimer.current = setTimeout(() => setNotice(null), 8000);
  }, []);

  const refreshCases = useCallback(async (): Promise<CaseInfo[]> => {
    try {
      const result = await fetchCases();
      setCases(result.items);
      return result.items;
    } catch {
      return [];
    }
  }, []);

  const refreshStats = useCallback(async (forCaseId: number | null) => {
    if (forCaseId == null) return;
    try {
      setStats(await fetchStats(forCaseId));
    } catch {
      /* offline state is driven by the health poll */
    }
  }, []);

  // Initial case selection: stored choice, else first case with
  // artifacts, else the Default case.
  const initialiseCases = useCallback(async () => {
    const items = await refreshCases();
    if (items.length === 0) return;
    setCaseId((current) => {
      if (current != null && items.some((c) => c.id === current)) {
        return current;
      }
      const stored = Number(
        window.localStorage.getItem(CASE_STORAGE_KEY) ?? NaN,
      );
      if (items.some((c) => c.id === stored)) return stored;
      const withArtifacts = items.find((c) => c.artifact_count > 0);
      return (withArtifacts ?? items[0]).id;
    });
  }, [refreshCases]);

  // Backend health poll — drives the status dot and offline/empty states,
  // and auto-recovers when the backend comes back.
  useEffect(() => {
    let cancelled = false;
    const check = async () => {
      try {
        await fetchHealth();
        if (!cancelled) {
          setOnline((was) => {
            if (was !== true) void initialiseCases();
            return true;
          });
        }
      } catch {
        if (!cancelled) setOnline(false);
      }
    };
    void check();
    const id = setInterval(check, 10000);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [initialiseCases]);

  useEffect(() => {
    if (online && caseId != null) {
      window.localStorage.setItem(CASE_STORAGE_KEY, String(caseId));
      void refreshStats(caseId);
    }
  }, [online, caseId, refreshKey, refreshStats]);

  const handleCaseChange = useCallback((nextCaseId: number) => {
    setCaseId(nextCaseId);
    setStats(null);
    setSelected(null);
    setExplorerFlaggedOnly(false);
  }, []);

  const handleCreateCase = useCallback(
    async (name: string, description: string): Promise<boolean> => {
      try {
        const created = await createCase(name, description);
        await refreshCases();
        handleCaseChange(created.id);
        showNotice({
          kind: "success",
          text: `Case "${created.name}" created and selected. Upload evidence to fill it.`,
        });
        return true;
      } catch (e) {
        showNotice({
          kind: "error",
          text: `Could not create case: ${e instanceof Error ? e.message : "unknown error"}`,
        });
        return false;
      }
    },
    [handleCaseChange, refreshCases, showNotice],
  );

  const handleDeleteCase = useCallback(async () => {
    if (caseId == null) return;
    const deleted = cases.find((c) => c.id === caseId);
    try {
      await deleteCase(caseId);
      const items = await refreshCases();
      const fallback =
        items.find((c) => c.artifact_count > 0) ?? items[0] ?? null;
      if (fallback) handleCaseChange(fallback.id);
      setRefreshKey((k) => k + 1);
      showNotice({
        kind: "success",
        text: `Case "${deleted?.name ?? caseId}" deleted with all its artifacts.`,
      });
    } catch (e) {
      showNotice({
        kind: "error",
        text: `Could not delete case: ${e instanceof Error ? e.message : "unknown error"}`,
      });
    }
  }, [caseId, cases, handleCaseChange, refreshCases, showNotice]);

  const handleLoadSample = useCallback(async () => {
    setBusy(true);
    try {
      const result = await loadSampleData();
      await refreshCases();
      setCaseId(result.case.id);
      setStats(result.stats);
      setRefreshKey((k) => k + 1);
      showNotice({
        kind: "success",
        text:
          result.inserted > 0
            ? `Sample case loaded: ${result.inserted} artifacts inserted (${result.skipped_duplicates} duplicates skipped), IOCs seeded.`
            : `Sample case already loaded — ${result.skipped_duplicates} duplicates skipped, nothing new inserted.`,
      });
    } catch (e) {
      showNotice({
        kind: "error",
        text: `Could not load sample data: ${e instanceof Error ? e.message : "unknown error"}`,
      });
    } finally {
      setBusy(false);
    }
  }, [refreshCases, showNotice]);

  const handleUpload = useCallback(
    async (files: FileList) => {
      setBusy(true);
      let inserted = 0;
      let skipped = 0;
      const failures: string[] = [];
      for (const file of Array.from(files)) {
        try {
          const result = await ingestFile(file, caseId ?? undefined);
          inserted += result.inserted;
          skipped += result.skipped_duplicates;
        } catch (e) {
          failures.push(
            `${file.name}: ${e instanceof Error ? e.message : "failed"}`,
          );
        }
      }
      await refreshCases();
      setRefreshKey((k) => k + 1);
      if (failures.length === 0) {
        showNotice({
          kind: "success",
          text: `Ingest complete: ${inserted} artifacts inserted, ${skipped} duplicates skipped.`,
        });
      } else {
        showNotice({
          kind: "error",
          text: `Ingested ${inserted} artifacts (${skipped} duplicates skipped). Failed: ${failures.join("; ")}`,
        });
      }
      setBusy(false);
    },
    [caseId, refreshCases, showNotice],
  );

  const handleDownloadReport = useCallback(async () => {
    setReportBusy(true);
    try {
      await downloadReport(caseId ?? undefined);
      showNotice({ kind: "success", text: "PDF investigation report downloaded." });
    } catch (e) {
      showNotice({
        kind: "error",
        text: `Could not build PDF report: ${e instanceof Error ? e.message : "unknown error"}`,
      });
    } finally {
      setReportBusy(false);
    }
  }, [caseId, showNotice]);

  // Lightweight refresh after note/bookmark/IOC changes: stats + case
  // counts, without remounting the current view.
  const handleChanged = useCallback(() => {
    void refreshCases();
    void refreshStats(caseId);
  }, [caseId, refreshCases, refreshStats]);

  const activeCase = cases.find((c) => c.id === caseId) ?? null;
  const isEmpty = online === true && stats !== null && stats.total === 0;

  return (
    <div className="flex min-h-screen flex-col">
      <Header
        online={online}
        busy={busy}
        cases={cases}
        caseId={caseId}
        onCaseChange={handleCaseChange}
        onCreateCase={handleCreateCase}
        onDeleteCase={handleDeleteCase}
        onLoadSample={handleLoadSample}
        onUpload={handleUpload}
        onDownloadReport={handleDownloadReport}
        reportBusy={reportBusy}
      />

      {notice && (
        <div
          role="status"
          className={`border-b px-4 py-2.5 text-center text-sm sm:px-6 ${
            notice.kind === "success"
              ? "border-accent-dim bg-accent-dim/20 text-accent"
              : "border-danger/40 bg-danger/10 text-danger"
          }`}
        >
          {notice.text}
        </div>
      )}

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-5 sm:px-6">
        {online === false ? (
          <OfflineState />
        ) : online === null || stats === null || caseId === null ? (
          <p className="py-16 text-center font-mono text-sm text-muted">
            Connecting to backend at {API_BASE}…
          </p>
        ) : (
          <>
            <nav
              className="mb-5 flex gap-1 border-b border-line"
              aria-label="Dashboard views"
            >
              {TABS.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setTab(t.id)}
                  aria-current={tab === t.id ? "page" : undefined}
                  className={`-mb-px border-b-2 px-3.5 py-2 text-sm font-medium transition-colors ${
                    tab === t.id
                      ? "border-accent text-accent"
                      : "border-transparent text-muted hover:text-fg"
                  }`}
                >
                  {t.label}
                  {t.id === "explorer" && stats.flagged > 0 && (
                    <span className="ms-2 rounded-full bg-danger/15 px-1.5 py-0.5 font-mono text-[11px] text-danger">
                      {stats.flagged}
                    </span>
                  )}
                  {t.id === "iocs" && stats.ioc_matched_artifacts > 0 && (
                    <span className="ms-2 rounded-full bg-warn/15 px-1.5 py-0.5 font-mono text-[11px] text-warn">
                      {stats.ioc_matched_artifacts}
                    </span>
                  )}
                </button>
              ))}
            </nav>

            {isEmpty && tab !== "iocs" ? (
              <EmptyState
                busy={busy}
                caseName={activeCase?.name ?? "this case"}
                onLoadSample={handleLoadSample}
                onUpload={handleUpload}
              />
            ) : (
              <>
                {tab === "overview" && (
                  <Overview
                    stats={stats}
                    caseId={caseId}
                    refreshKey={refreshKey}
                    onSelect={setSelected}
                    onExploreFlagged={() => {
                      setExplorerFlaggedOnly(true);
                      setTab("explorer");
                    }}
                  />
                )}
                {tab === "timeline" && (
                  <Timeline
                    caseId={caseId}
                    refreshKey={refreshKey}
                    onSelect={setSelected}
                    onChanged={handleChanged}
                  />
                )}
                {tab === "explorer" && (
                  <Explorer
                    caseId={caseId}
                    refreshKey={refreshKey}
                    flaggedOnly={explorerFlaggedOnly}
                    onFlaggedOnlyChange={setExplorerFlaggedOnly}
                    onSelect={setSelected}
                    onNotice={showNotice}
                    onChanged={handleChanged}
                  />
                )}
                {tab === "iocs" && (
                  <IocPanel
                    caseId={caseId}
                    refreshKey={refreshKey}
                    onChanged={() => {
                      handleChanged();
                      setRefreshKey((k) => k + 1);
                    }}
                    onNotice={showNotice}
                  />
                )}
              </>
            )}
          </>
        )}
      </main>

      <footer className="border-t border-line px-4 py-3 sm:px-6">
        <p className="mx-auto max-w-7xl font-mono text-[11px] text-faint">
          Endpoint Artifact Intelligence Dashboard · API {API_BASE} · all
          timestamps UTC
          {activeCase && <> · case: {activeCase.name}</>}
        </p>
      </footer>

      {selected && (
        <ArtifactDetail
          artifact={selected}
          onClose={() => setSelected(null)}
          onUpdated={(updated) => {
            setSelected(updated);
            handleChanged();
            setRefreshKey((k) => k + 1);
          }}
        />
      )}
    </div>
  );
}

function OfflineState() {
  return (
    <div className="mx-auto mt-10 max-w-xl rounded-lg border border-danger/40 bg-panel px-6 py-8 text-center">
      <svg
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        className="mx-auto h-10 w-10 text-danger"
        aria-hidden
      >
        <path d="m2 2 20 20" />
        <path d="M8.5 16.5a5 5 0 0 1 7 0" />
        <path d="M2 8.82a15 15 0 0 1 4.17-2.65" />
        <path d="M10.66 5c4.01-.36 8.14.9 11.34 3.76" />
        <path d="M16.85 11.25a10 10 0 0 1 2.22 1.68" />
        <path d="M5 13a10 10 0 0 1 5.24-2.76" />
        <path d="M12 20h.01" />
      </svg>
      <h2 className="mt-3 text-lg font-semibold text-fg">Backend offline</h2>
      <p className="mt-1.5 text-sm text-muted">
        The dashboard cannot reach the API at{" "}
        <span className="font-mono text-fg">{API_BASE}</span>. If this is
        the public demo, the free demo server may be waking up — that can
        take about a minute, and this page reconnects automatically.
        Running locally? Start the backend:
      </p>
      <pre className="mt-4 overflow-x-auto rounded border border-line bg-ink px-4 py-3 text-left font-mono text-[13px] text-accent">
        {`cd backend\nuvicorn app.main:app --port 8000`}
      </pre>
    </div>
  );
}

function EmptyState({
  busy,
  caseName,
  onLoadSample,
  onUpload,
}: {
  busy: boolean;
  caseName: string;
  onLoadSample: () => void;
  onUpload: (files: FileList) => void;
}) {
  const fileInput = useRef<HTMLInputElement>(null);
  return (
    <div className="mx-auto mt-10 max-w-xl rounded-lg border border-line bg-panel px-6 py-10 text-center">
      <svg
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        className="mx-auto h-10 w-10 text-accent"
        aria-hidden
      >
        <circle cx="11" cy="11" r="7" />
        <path d="m21 21-4.3-4.3" />
        <path d="M8 11h6" />
      </svg>
      <h2 className="mt-3 text-lg font-semibold text-fg">No artifacts yet</h2>
      <p className="mt-1.5 text-sm text-muted">
        Case <span className="font-medium text-fg">{caseName}</span> is
        empty. Load the built-in sample investigation — a coherent
        after-hours intrusion storyline across Prefetch, LNK, Event Log,
        browser, Jump List, registry, Recycle Bin, ShimCache, Amcache,
        ShellBags, $MFT and Windows Timeline artifacts, with seeded IOCs —
        or upload your own evidence files (.pf, .lnk, .evtx, Chrome/Edge
        History, *.automaticDestinations-ms, NTUSER.DAT / SYSTEM /
        Amcache.hve hives, $I files, $MFT, ActivitiesCache.db, JSON
        imports) into this case.
      </p>
      <div className="mt-5 flex flex-wrap justify-center gap-2.5">
        <button
          type="button"
          onClick={onLoadSample}
          disabled={busy}
          className="rounded border border-accent-dim bg-accent-dim/30 px-4 py-2 text-sm font-medium text-accent transition-colors hover:bg-accent-dim/50 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {busy ? "Loading…" : "Load sample data"}
        </button>
        <button
          type="button"
          onClick={() => fileInput.current?.click()}
          disabled={busy}
          className="rounded border border-line bg-panel2 px-4 py-2 text-sm font-medium text-fg transition-colors hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-40"
        >
          Upload evidence
        </button>
        <input
          ref={fileInput}
          type="file"
          multiple
          className="hidden"
          onChange={(e) => {
            if (e.target.files && e.target.files.length > 0) {
              onUpload(e.target.files);
            }
            e.target.value = "";
          }}
        />
      </div>
    </div>
  );
}
