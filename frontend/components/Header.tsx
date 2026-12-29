"use client";

/**
 * Top bar: title, case switcher (+ new/delete case), backend status,
 * sample-data loader, evidence upload, PDF report.
 */

import { useRef, useState } from "react";
import { API_BASE, type AuthState, type CaseInfo } from "@/lib/api";

export interface ActionResult {
  kind: "success" | "error";
  text: string;
}

interface HeaderProps {
  online: boolean | null; // null = first check not finished yet
  authState: AuthState | null;
  canMutate: boolean;
  onLogin: () => void;
  onLogout: () => void;
  onChangePassword: () => void;
  busy: boolean;
  cases: CaseInfo[];
  caseId: number | null;
  onCaseChange: (caseId: number) => void;
  onCreateCase: (name: string, description: string) => Promise<boolean>;
  onDeleteCase: () => Promise<void>;
  onLoadSample: () => void;
  onUpload: (files: FileList) => void;
  onDownloadReport: () => void;
  reportBusy: boolean;
}

export default function Header({
  online,
  authState,
  canMutate,
  onLogin,
  onLogout,
  onChangePassword,
  busy,
  cases,
  caseId,
  onCaseChange,
  onCreateCase,
  onDeleteCase,
  onLoadSample,
  onUpload,
  onDownloadReport,
  reportBusy,
}: HeaderProps) {
  const fileInput = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [dialog, setDialog] = useState<"new" | "delete" | null>(null);
  const [newName, setNewName] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [dialogBusy, setDialogBusy] = useState(false);

  const activeCase = cases.find((c) => c.id === caseId) ?? null;

  const submitNewCase = async () => {
    if (!newName.trim()) return;
    setDialogBusy(true);
    const ok = await onCreateCase(newName.trim(), newDescription.trim());
    setDialogBusy(false);
    if (ok) {
      setDialog(null);
      setNewName("");
      setNewDescription("");
    }
  };

  const submitDeleteCase = async () => {
    setDialogBusy(true);
    await onDeleteCase();
    setDialogBusy(false);
    setDialog(null);
  };

  return (
    <header className="border-b border-line bg-panel">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-5 gap-y-3 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-3">
          <svg
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
            className="h-7 w-7 text-accent"
            aria-hidden
          >
            <path d="M12 22s8-3.6 8-10V5l-8-3-8 3v7c0 6.4 8 10 8 10Z" />
            <circle cx="11" cy="11" r="3" />
            <path d="m13.2 13.2 2.3 2.3" />
          </svg>
          <div>
            <h1 className="text-base leading-tight font-semibold tracking-tight text-fg sm:text-lg">
              Endpoint Artifact Intelligence Dashboard
            </h1>
            <p className="font-mono text-[11px] tracking-wide text-faint uppercase">
              Digital forensics · incident response
            </p>
          </div>
        </div>

        <div className="ms-auto flex flex-wrap items-center gap-2.5">
          {/* Case switcher */}
          {authState && (
          <label className="inline-flex items-center gap-2 text-sm text-muted">
            <span className="font-mono text-[11px] tracking-wide text-faint uppercase">
              Case
            </span>
            <select
              value={caseId ?? ""}
              disabled={online === false || cases.length === 0}
              onChange={(e) => onCaseChange(Number(e.target.value))}
              className="max-w-64 rounded border border-line bg-ink px-2 py-1.5 text-sm text-fg focus:border-accent/60 focus:outline-none disabled:opacity-40"
              aria-label="Active case"
            >
              {cases.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.artifact_count})
                </option>
              ))}
            </select>
          </label>
          )}
          {canMutate && (
            <>
          <button
            type="button"
            onClick={() => setDialog("new")}
            disabled={online === false}
            className="rounded border border-line bg-panel2 px-2.5 py-1.5 text-sm font-medium text-fg transition-colors hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-40"
            title="Create a new investigation case"
          >
            + New case
          </button>
          <button
            type="button"
            onClick={() => setDialog("delete")}
            disabled={online === false || activeCase === null}
            className="rounded border border-line bg-panel2 px-2.5 py-1.5 text-sm font-medium text-muted transition-colors hover:border-danger/50 hover:text-danger disabled:cursor-not-allowed disabled:opacity-40"
            title="Delete the active case and all its artifacts"
          >
            Delete case
          </button>

            </>
          )}

          <span
            className="inline-flex items-center gap-2 rounded border border-line bg-ink px-2.5 py-1.5 font-mono text-xs text-muted"
            title={`Backend: ${API_BASE}`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                online === null
                  ? "bg-faint"
                  : online
                    ? "status-dot-live bg-accent"
                    : "bg-danger"
              }`}
              aria-hidden
            />
            {online === null
              ? "Checking backend…"
              : online
                ? "Backend online"
                : "Backend offline"}
          </span>

          {canMutate && (
            <>
          <button
            type="button"
            onClick={onLoadSample}
            disabled={busy || online === false}
            className="rounded border border-accent-dim bg-accent-dim/30 px-3 py-1.5 text-sm font-medium text-accent transition-colors hover:bg-accent-dim/50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Load sample data
          </button>

          <button
            type="button"
            onClick={() => fileInput.current?.click()}
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              if (e.dataTransfer.files.length > 0) onUpload(e.dataTransfer.files);
            }}
            disabled={busy || online === false}
            className={`rounded border px-3 py-1.5 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${
              dragging
                ? "border-accent bg-accent/15 text-accent"
                : "border-line bg-panel2 text-fg hover:border-accent/50"
            }`}
            title="Upload .pf, .lnk, .evtx, Chrome/Edge History, Jump Lists (*.automaticDestinations-ms), registry hives (NTUSER.DAT/SYSTEM/Amcache.hve), Recycle Bin $I files, $MFT, ActivitiesCache.db, or JSON imports — into the active case"
          >
            Upload evidence
          </button>
            </>
          )}
          {authState && (
          <button
            type="button"
            onClick={onDownloadReport}
            disabled={reportBusy || online === false}
            className="rounded border border-line bg-panel2 px-3 py-1.5 text-sm font-medium text-fg transition-colors hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-40"
            title="Download a PDF investigation report for the active case"
          >
            {reportBusy ? "Building PDF…" : "PDF report"}
          </button>
          )}
          {authState?.authenticated && authState.user ? (
            <span className="inline-flex flex-wrap items-center gap-2">
              <span className="rounded border border-accent-dim bg-accent-dim/20 px-2.5 py-1.5 font-mono text-xs text-accent">
                {authState.user.username} · {authState.user.role}
              </span>
              <button
                type="button"
                onClick={onChangePassword}
                className="rounded border border-line bg-panel2 px-2.5 py-1.5 text-sm font-medium text-fg transition-colors hover:border-accent/50"
              >
                Change password
              </button>
              <button
                type="button"
                onClick={onLogout}
                className="rounded border border-line bg-panel2 px-2.5 py-1.5 text-sm font-medium text-fg transition-colors hover:border-danger/50 hover:text-danger"
              >
                Log out
              </button>
            </span>
          ) : authState?.access_mode === "demo" ? (
            <button
              type="button"
              onClick={onLogin}
              className="rounded border border-accent-dim bg-accent-dim/30 px-3 py-1.5 text-sm font-medium text-accent transition-colors hover:bg-accent-dim/50"
            >
              Log in
            </button>
          ) : authState?.access_mode === "open_local" ? (
            <span
              className="rounded border border-warn/40 bg-warn/10 px-2.5 py-1.5 font-mono text-xs text-warn"
              title="No users are configured; this local instance is open."
            >
              Local open mode
            </span>
          ) : null}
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

      {dialog && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 p-4 sm:p-8"
          onClick={() => setDialog(null)}
          role="dialog"
          aria-modal="true"
          aria-label={dialog === "new" ? "New case" : "Delete case"}
        >
          <div
            className="w-full max-w-md rounded-lg border border-line bg-panel shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            {dialog === "new" ? (
              <div className="px-5 py-4">
                <h2 className="text-base font-semibold text-fg">
                  New investigation case
                </h2>
                <label className="mt-4 block text-sm text-muted">
                  Case name
                  <input
                    type="text"
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void submitNewCase();
                    }}
                    placeholder="e.g. WS-FINANCE-07 — Dec 2026"
                    autoFocus
                    className="mt-1 w-full rounded border border-line bg-ink px-3 py-2 text-sm text-fg placeholder:text-faint focus:border-accent/60 focus:outline-none"
                  />
                </label>
                <label className="mt-3 block text-sm text-muted">
                  Description (optional)
                  <textarea
                    value={newDescription}
                    onChange={(e) => setNewDescription(e.target.value)}
                    rows={2}
                    className="mt-1 w-full rounded border border-line bg-ink px-3 py-2 text-sm text-fg placeholder:text-faint focus:border-accent/60 focus:outline-none"
                  />
                </label>
                <div className="mt-5 flex justify-end gap-2.5">
                  <button
                    type="button"
                    onClick={() => setDialog(null)}
                    className="rounded border border-line bg-panel2 px-3.5 py-1.5 text-sm font-medium text-fg transition-colors hover:border-accent/50"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={() => void submitNewCase()}
                    disabled={dialogBusy || !newName.trim()}
                    className="rounded border border-accent-dim bg-accent-dim/30 px-3.5 py-1.5 text-sm font-medium text-accent transition-colors hover:bg-accent-dim/50 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    {dialogBusy ? "Creating…" : "Create case"}
                  </button>
                </div>
              </div>
            ) : (
              <div className="px-5 py-4">
                <h2 className="text-base font-semibold text-fg">Delete case?</h2>
                <p className="mt-2 text-sm text-muted">
                  This permanently deletes{" "}
                  <span className="font-medium text-fg">{activeCase?.name}</span>{" "}
                  with its {activeCase?.artifact_count ?? 0} artifacts, IOCs,
                  notes and bookmarks. This cannot be undone.
                </p>
                <div className="mt-5 flex justify-end gap-2.5">
                  <button
                    type="button"
                    onClick={() => setDialog(null)}
                    className="rounded border border-line bg-panel2 px-3.5 py-1.5 text-sm font-medium text-fg transition-colors hover:border-accent/50"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={() => void submitDeleteCase()}
                    disabled={dialogBusy}
                    className="rounded border border-danger/50 bg-danger/10 px-3.5 py-1.5 text-sm font-medium text-danger transition-colors hover:bg-danger/20 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    {dialogBusy ? "Deleting…" : "Delete case"}
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </header>
  );
}
