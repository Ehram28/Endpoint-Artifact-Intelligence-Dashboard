"use client";

/** Top bar: title, backend status, sample-data loader, evidence upload. */

import { useRef, useState } from "react";
import { API_BASE } from "@/lib/api";

export interface ActionResult {
  kind: "success" | "error";
  text: string;
}

interface HeaderProps {
  online: boolean | null; // null = first check not finished yet
  busy: boolean;
  onLoadSample: () => void;
  onUpload: (files: FileList) => void;
  onDownloadReport: () => void;
  reportBusy: boolean;
}

export default function Header({
  online,
  busy,
  onLoadSample,
  onUpload,
  onDownloadReport,
  reportBusy,
}: HeaderProps) {
  const fileInput = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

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
            title="Upload .pf, .lnk, .evtx, Chrome/Edge History, Jump Lists (*.automaticDestinations-ms), registry hives (NTUSER.DAT/SYSTEM/Amcache.hve), Recycle Bin $I files, $MFT, ActivitiesCache.db, or JSON imports"
          >
            Upload evidence
          </button>
          <button
            type="button"
            onClick={onDownloadReport}
            disabled={reportBusy || online === false}
            className="rounded border border-line bg-panel2 px-3 py-1.5 text-sm font-medium text-fg transition-colors hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-40"
            title="Download a PDF investigation report (summary, flagged findings, timeline)"
          >
            {reportBusy ? "Building PDF…" : "PDF report"}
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
    </header>
  );
}
