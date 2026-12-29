"use client";

/** Artifact explorer: search, type/flagged/bookmarked filters, stars, export. */

import { useCallback, useEffect, useRef, useState } from "react";
import {
  SOURCE_TYPES,
  exportArtifacts,
  fetchArtifacts,
  updateArtifact,
  type Artifact,
  type ArtifactPage,
} from "@/lib/api";
import { formatDateTime, typeLabel } from "@/lib/format";
import { FlagBadge, IocBadge, StarButton, TechniqueChips, TypeBadge } from "./ui";
import type { ActionResult } from "./Header";

const PAGE_SIZE = 15;

interface ExplorerProps {
  canMutate: boolean;
  caseId: number;
  refreshKey: number;
  flaggedOnly: boolean;
  onFlaggedOnlyChange: (value: boolean) => void;
  onSelect: (artifact: Artifact) => void;
  onNotice: (result: ActionResult) => void;
  onChanged: () => void;
}

export default function Explorer({
  canMutate,
  caseId,
  refreshKey,
  flaggedOnly,
  onFlaggedOnlyChange,
  onSelect,
  onNotice,
  onChanged,
}: ExplorerProps) {
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [type, setType] = useState("");
  const [page, setPage] = useState(0);
  const [result, setResult] = useState<ArtifactPage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState<"csv" | "json" | null>(null);
  const [bookmarkedOnly, setBookmarkedOnly] = useState(false);
  const requestSeq = useRef(0);

  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search.trim()), 300);
    return () => clearTimeout(t);
  }, [search]);

  useEffect(() => {
    setPage(0);
  }, [debouncedSearch, type, flaggedOnly, bookmarkedOnly, caseId, refreshKey]);

  const load = useCallback(async () => {
    const seq = ++requestSeq.current;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchArtifacts({
        caseId,
        type: type || undefined,
        search: debouncedSearch || undefined,
        flagged: flaggedOnly,
        bookmarked: bookmarkedOnly,
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
      });
      if (requestSeq.current === seq) setResult(data);
    } catch (e) {
      if (requestSeq.current === seq) {
        setError(e instanceof Error ? e.message : "Request failed");
      }
    } finally {
      if (requestSeq.current === seq) setLoading(false);
    }
  }, [caseId, type, debouncedSearch, flaggedOnly, bookmarkedOnly, page]);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  const total = result?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const rangeStart = total === 0 ? 0 : page * PAGE_SIZE + 1;
  const rangeEnd = Math.min(total, (page + 1) * PAGE_SIZE);

  const handleExport = useCallback(
    async (format: "csv" | "json") => {
      setExporting(format);
      try {
        await exportArtifacts(format, {
          caseId,
          type: type || undefined,
          search: debouncedSearch || undefined,
          flagged: flaggedOnly,
          bookmarked: bookmarkedOnly,
        });
        onNotice({
          kind: "success",
          text: `Exported ${total} artifact${total === 1 ? "" : "s"} as ${format.toUpperCase()} (current filters applied).`,
        });
      } catch (e) {
        onNotice({
          kind: "error",
          text: `Export failed: ${e instanceof Error ? e.message : "unknown error"}`,
        });
      } finally {
        setExporting(null);
      }
    },
    [caseId, type, debouncedSearch, flaggedOnly, bookmarkedOnly, total, onNotice],
  );


  const handleToggleBookmark = useCallback(
    async (item: Artifact) => {
      if (item.id == null) return;
      try {
        const updated = await updateArtifact(item.id, {
          bookmarked: !item.bookmarked,
        });
        setResult((prev) =>
          prev
            ? {
                ...prev,
                items: prev.items.map((i) =>
                  i.id === updated.id ? updated : i,
                ),
              }
            : prev,
        );
        onChanged();
        if (bookmarkedOnly && !updated.bookmarked) void load();
      } catch (e) {
        onNotice({
          kind: "error",
          text: `Could not update bookmark: ${e instanceof Error ? e.message : "unknown error"}`,
        });
      }
    },
    [bookmarkedOnly, load, onChanged, onNotice],
  );

  return (
    <div>
      {/* Controls */}
      <div className="mb-4 flex flex-wrap items-center gap-2.5">
        <div className="relative min-w-56 flex-1">
          <svg
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            className="pointer-events-none absolute top-1/2 left-2.5 h-4 w-4 -translate-y-1/2 text-faint"
            aria-hidden
          >
            <circle cx="11" cy="11" r="7" />
            <path d="m21 21-4.3-4.3" />
          </svg>
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search titles and details — user, IP, file, domain…"
            className="w-full rounded border border-line bg-panel py-2 ps-9 pe-3 text-sm text-fg placeholder:text-faint focus:border-accent/60 focus:outline-none"
            aria-label="Search artifacts"
          />
        </div>

        <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter by source type">
          <FilterChip
            label="All"
            active={type === ""}
            onClick={() => setType("")}
          />
          {SOURCE_TYPES.map((t) => (
            <FilterChip
              key={t}
              label={typeLabel(t)}
              active={type === t}
              onClick={() => setType(type === t ? "" : t)}
            />
          ))}
        </div>

        <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-muted select-none">
          <input
            type="checkbox"
            checked={flaggedOnly}
            onChange={(e) => onFlaggedOnlyChange(e.target.checked)}
            className="h-4 w-4 accent-emerald-400"
          />
          Flagged only
        </label>

        <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-muted select-none">
          <input
            type="checkbox"
            checked={bookmarkedOnly}
            onChange={(e) => setBookmarkedOnly(e.target.checked)}
            className="h-4 w-4 accent-amber-400"
          />
          Bookmarked only
        </label>

        <div className="ms-auto flex items-center gap-1.5">
          <span className="font-mono text-[11px] tracking-wide text-faint uppercase">
            Export
          </span>
          {(["csv", "json"] as const).map((format) => (
            <button
              key={format}
              type="button"
              disabled={exporting !== null || total === 0}
              onClick={() => void handleExport(format)}
              className="rounded border border-line bg-panel px-2.5 py-1.5 text-xs font-medium text-fg transition-colors hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-40"
              title={`Download the ${total} filtered artifacts as ${format.toUpperCase()}`}
            >
              {exporting === format ? "Exporting…" : format.toUpperCase()}
            </button>
          ))}
        </div>
      </div>

      {error ? (
        <p className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger">
          Could not load artifacts: {error}
        </p>
      ) : (
        <div className="overflow-hidden rounded-lg border border-line bg-panel">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-sm">
              <thead>
                <tr className="border-b border-line bg-panel2 font-mono text-[11px] tracking-wider text-faint uppercase">
                  <th className="px-4 py-2.5 font-medium">Time (UTC)</th>
                  <th className="px-4 py-2.5 font-medium">Source</th>
                  <th className="px-4 py-2.5 font-medium">Artifact</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-2 py-2.5 font-medium" aria-label="Bookmark" />
                </tr>
              </thead>
              <tbody className={loading ? "opacity-50" : ""}>
                {(result?.items ?? []).map((item) => (
                  <tr
                    key={item.id ?? item.timestamp + item.title}
                    onClick={() => onSelect(item)}
                    className="cursor-pointer border-b border-line/50 transition-colors last:border-0 hover:bg-panel2"
                  >
                    <td className="px-4 py-2.5 font-mono text-xs whitespace-nowrap text-muted">
                      {formatDateTime(item.timestamp)}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <TypeBadge type={item.source_type} />
                    </td>
                    <td className="max-w-md px-4 py-2.5">
                      <span className="block truncate font-medium text-fg" title={item.title}>
                        {item.title}
                      </span>
                      {item.source_file && (
                        <span className="block truncate font-mono text-[11px] text-faint">
                          {item.source_file}
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-2.5">
                      <span className="flex flex-wrap items-center gap-1.5">
                        {item.flagged ? (
                          <FlagBadge count={item.flag_reasons.length} />
                        ) : (
                          <span className="font-mono text-[11px] text-faint">—</span>
                        )}
                        <IocBadge artifact={item} />
                        <TechniqueChips artifact={item} />
                        {item.note && (
                          <span
                            title={item.note}
                            className="inline-flex shrink-0 items-center rounded border border-line bg-panel2 px-1.5 py-0.5 font-mono text-[11px] leading-none text-muted"
                          >
                            NOTE
                          </span>
                        )}
                      </span>
                    </td>
                    <td className="px-2 py-2.5">
                      <StarButton
                        bookmarked={item.bookmarked}
                        disabled={!canMutate}
                        onToggle={() => void handleToggleBookmark(item)}
                      />
                    </td>
                  </tr>
                ))}
                {result !== null && result.items.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-4 py-10 text-center text-muted">
                      No artifacts match these filters.
                    </td>
                  </tr>
                )}
                {result === null && (
                  <tr>
                    <td colSpan={5} className="px-4 py-10 text-center font-mono text-muted">
                      Loading artifacts…
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="flex flex-wrap items-center gap-3 border-t border-line px-4 py-2.5 text-sm text-muted">
            <span className="font-mono text-xs">
              {rangeStart}–{rangeEnd} of {total}
            </span>
            <div className="ms-auto flex items-center gap-2">
              <button
                type="button"
                disabled={page === 0 || loading}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                className="rounded border border-line px-2.5 py-1 text-xs font-medium text-fg transition-colors hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-40"
              >
                ← Prev
              </button>
              <span className="font-mono text-xs">
                Page {page + 1} / {pageCount}
              </span>
              <button
                type="button"
                disabled={page + 1 >= pageCount || loading}
                onClick={() => setPage((p) => p + 1)}
                className="rounded border border-line px-2.5 py-1 text-xs font-medium text-fg transition-colors hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Next →
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function FilterChip({
  label,
  active,
  onClick,
}: {
  label: string;
  active: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={`rounded border px-2.5 py-1.5 text-xs font-medium transition-colors ${
        active
          ? "border-accent-dim bg-accent-dim/30 text-accent"
          : "border-line bg-panel text-muted hover:border-accent/40 hover:text-fg"
      }`}
    >
      {label}
    </button>
  );
}
