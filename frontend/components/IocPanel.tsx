"use client";

/**
 * IOC panel: case-scoped indicators of compromise — list with match
 * counts, add one (type auto-detected), bulk import (CSV / JSON /
 * one-per-line text), delete. Matches flag artifacts across the case.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import {
  createIoc,
  deleteIoc,
  fetchIocs,
  importIocs,
  type Ioc,
} from "@/lib/api";
import type { ActionResult } from "./Header";

interface IocPanelProps {
  canMutate: boolean;
  caseId: number;
  refreshKey: number;
  onChanged: () => void;
  onNotice: (result: ActionResult) => void;
}

const IOC_TYPES = ["auto", "sha1", "md5", "ip", "domain", "filename"] as const;

export default function IocPanel({
  canMutate,
  caseId,
  refreshKey,
  onChanged,
  onNotice,
}: IocPanelProps) {
  const [iocs, setIocs] = useState<Ioc[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [value, setValue] = useState("");
  const [type, setType] = useState<string>("auto");
  const [label, setLabel] = useState("");
  const [importText, setImportText] = useState("");
  const [busy, setBusy] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    try {
      const result = await fetchIocs(caseId);
      setIocs(result.items);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed");
    }
  }, [caseId]);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  const handleAdd = async () => {
    if (!value.trim()) return;
    setBusy(true);
    try {
      const ioc = await createIoc({
        value: value.trim(),
        type: type === "auto" ? undefined : type,
        label: label.trim(),
        caseId,
      });
      onNotice({
        kind: "success",
        text: ioc.created
          ? `IOC added (${ioc.type}: ${ioc.value}) — ${ioc.match_count} artifact${ioc.match_count === 1 ? "" : "s"} matched.`
          : `IOC already exists (${ioc.type}: ${ioc.value}) — ${ioc.match_count} matches.`,
      });
      setValue("");
      setLabel("");
      await load();
      onChanged();
    } catch (e) {
      onNotice({
        kind: "error",
        text: `Could not add IOC: ${e instanceof Error ? e.message : "unknown error"}`,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleImport = async (content: string) => {
    if (!content.trim()) return;
    setBusy(true);
    try {
      const result = await importIocs(content, caseId);
      const parts = [
        `${result.added} IOC${result.added === 1 ? "" : "s"} added`,
        `${result.duplicates} duplicates skipped`,
      ];
      if (result.errors.length > 0) {
        parts.push(`errors: ${result.errors.join("; ")}`);
      }
      onNotice({
        kind: result.errors.length > 0 ? "error" : "success",
        text: `IOC import: ${parts.join(", ")}.`,
      });
      setImportText("");
      await load();
      onChanged();
    } catch (e) {
      onNotice({
        kind: "error",
        text: `IOC import failed: ${e instanceof Error ? e.message : "unknown error"}`,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (ioc: Ioc) => {
    setBusy(true);
    try {
      await deleteIoc(ioc.id);
      onNotice({
        kind: "success",
        text: `IOC removed (${ioc.type}: ${ioc.value}); its ${ioc.match_count} match${ioc.match_count === 1 ? "" : "es"} un-flagged.`,
      });
      await load();
      onChanged();
    } catch (e) {
      onNotice({
        kind: "error",
        text: `Could not delete IOC: ${e instanceof Error ? e.message : "unknown error"}`,
      });
    } finally {
      setBusy(false);
    }
  };

  const totalMatches = (iocs ?? []).reduce((sum, i) => sum + i.match_count, 0);

  return (
    <div className="grid gap-5 lg:grid-cols-5">
      {/* IOC list */}
      <section className="rounded-lg border border-line bg-panel px-5 py-4 lg:col-span-3">
        <h2 className="flex items-center gap-2 text-sm font-semibold tracking-wide text-fg uppercase">
          Indicators of compromise
          {iocs !== null && iocs.length > 0 && (
            <span className="rounded-full bg-warn/15 px-1.5 py-0.5 font-mono text-[11px] text-warn">
              {iocs.length} IOCs · {totalMatches} matches
            </span>
          )}
        </h2>
        <p className="mt-1.5 text-xs text-muted">
          IOCs are scoped to this case. Matches flag artifacts (distinct
          “IOC match” reason) at ingest and retroactively when an IOC is
          added; removing an IOC un-flags artifacts it alone had flagged.
          {!canMutate && " This view is read-only for your role."}
        </p>
        {error ? (
          <p className="mt-4 rounded border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger">
            Could not load IOCs: {error}
          </p>
        ) : iocs === null ? (
          <p className="mt-4 font-mono text-sm text-muted">Loading IOCs…</p>
        ) : iocs.length === 0 ? (
          <p className="mt-4 text-sm text-muted">
            No IOCs in this case yet. Add an IP, domain, file hash or file
            name — or import a list.
          </p>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="w-full min-w-[520px] text-left text-sm">
              <thead>
                <tr className="border-b border-line font-mono text-[11px] tracking-wider text-faint uppercase">
                  <th className="py-2 pe-3 font-medium">Type</th>
                  <th className="py-2 pe-3 font-medium">Indicator</th>
                  <th className="py-2 pe-3 font-medium">Label</th>
                  <th className="py-2 pe-3 font-medium">Matches</th>
                  <th className="py-2 font-medium" aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {iocs.map((ioc) => (
                  <tr key={ioc.id} className="border-b border-line/50 last:border-0">
                    <td className="py-2.5 pe-3">
                      <span className="inline-flex rounded border border-warn/50 bg-warn/10 px-1.5 py-0.5 font-mono text-[11px] leading-none text-warn uppercase">
                        {ioc.type}
                      </span>
                    </td>
                    <td className="max-w-56 py-2.5 pe-3 font-mono text-[13px] break-all text-fg">
                      {ioc.value}
                    </td>
                    <td className="py-2.5 pe-3 text-muted">{ioc.label || "—"}</td>
                    <td className="py-2.5 pe-3 font-mono text-fg">
                      {ioc.match_count}
                    </td>
                    <td className="py-2.5 text-right">
                      {canMutate && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleDelete(ioc)}
                        className="rounded border border-line px-2 py-1 text-xs font-medium text-muted transition-colors hover:border-danger/50 hover:text-danger disabled:opacity-40"
                        title={`Remove IOC ${ioc.value}`}
                      >
                        Delete
                      </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Add + import */}
      {canMutate && (
      <div className="space-y-5 lg:col-span-2">
        <section className="rounded-lg border border-line bg-panel px-5 py-4">
          <h2 className="text-sm font-semibold tracking-wide text-fg uppercase">
            Add IOC
          </h2>
          <label className="mt-3 block text-sm text-muted">
            Indicator value
            <input
              type="text"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void handleAdd();
              }}
              placeholder="IP, domain, SHA1/MD5 hash, or file name"
              className="mt-1 w-full rounded border border-line bg-ink px-3 py-2 font-mono text-sm text-fg placeholder:text-faint focus:border-accent/60 focus:outline-none"
            />
          </label>
          <div className="mt-3 grid grid-cols-2 gap-3">
            <label className="block text-sm text-muted">
              Type
              <select
                value={type}
                onChange={(e) => setType(e.target.value)}
                className="mt-1 w-full rounded border border-line bg-ink px-2 py-2 text-sm text-fg focus:border-accent/60 focus:outline-none"
              >
                {IOC_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t === "auto" ? "Auto-detect" : t.toUpperCase()}
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-sm text-muted">
              Label (optional)
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="e.g. C2 server"
                className="mt-1 w-full rounded border border-line bg-ink px-3 py-2 text-sm text-fg placeholder:text-faint focus:border-accent/60 focus:outline-none"
              />
            </label>
          </div>
          <button
            type="button"
            onClick={() => void handleAdd()}
            disabled={busy || !value.trim()}
            className="mt-4 rounded border border-accent-dim bg-accent-dim/30 px-3.5 py-1.5 text-sm font-medium text-accent transition-colors hover:bg-accent-dim/50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Add &amp; match
          </button>
        </section>

        <section className="rounded-lg border border-line bg-panel px-5 py-4">
          <h2 className="text-sm font-semibold tracking-wide text-fg uppercase">
            Import IOCs
          </h2>
          <p className="mt-1.5 text-xs text-muted">
            CSV (<span className="font-mono">type,value,label</span>), JSON
            list, or one indicator per line. Types are auto-detected when
            omitted.
          </p>
          <textarea
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
            rows={5}
            placeholder={"203.0.113.9\nbad-domain.example\n7c4a8d09ca3762af61e59520943dc26494f8941b"}
            className="mt-3 w-full rounded border border-line bg-ink px-3 py-2 font-mono text-[13px] text-fg placeholder:text-faint focus:border-accent/60 focus:outline-none"
            aria-label="IOC import content"
          />
          <div className="mt-3 flex flex-wrap gap-2.5">
            <button
              type="button"
              onClick={() => void handleImport(importText)}
              disabled={busy || !importText.trim()}
              className="rounded border border-accent-dim bg-accent-dim/30 px-3.5 py-1.5 text-sm font-medium text-accent transition-colors hover:bg-accent-dim/50 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Import pasted list
            </button>
            <button
              type="button"
              onClick={() => fileInput.current?.click()}
              disabled={busy}
              className="rounded border border-line bg-panel2 px-3.5 py-1.5 text-sm font-medium text-fg transition-colors hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Import from file
            </button>
            <input
              ref={fileInput}
              type="file"
              accept=".csv,.json,.txt,text/plain,text/csv,application/json"
              className="hidden"
              onChange={async (e) => {
                const file = e.target.files?.[0];
                e.target.value = "";
                if (file) await handleImport(await file.text());
              }}
            />
          </div>
        </section>
      </div>
      )}
    </div>
  );
}
