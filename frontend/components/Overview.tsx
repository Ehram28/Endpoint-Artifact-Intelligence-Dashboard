"use client";

/** Overview: headline stats + per-source counts with CSS bars. */

import { useEffect, useState } from "react";
import {
  SOURCE_TYPES,
  fetchArtifacts,
  type Artifact,
  type Stats,
} from "@/lib/api";
import {
  TYPE_DESCRIPTIONS,
  formatDateTime,
  typeLabel,
  typeStyle,
} from "@/lib/format";
import { FlagBadge, FlagReasons, TypeBadge } from "./ui";

interface OverviewProps {
  stats: Stats;
  refreshKey: number;
  onSelect: (artifact: Artifact) => void;
  onExploreFlagged: () => void;
}

export default function Overview({
  stats,
  refreshKey,
  onSelect,
  onExploreFlagged,
}: OverviewProps) {
  const [flaggedItems, setFlaggedItems] = useState<Artifact[]>([]);

  useEffect(() => {
    let cancelled = false;
    fetchArtifacts({ flagged: true, limit: 500 })
      .then((page) => {
        if (!cancelled) setFlaggedItems(page.items);
      })
      .catch(() => {
        if (!cancelled) setFlaggedItems([]);
      });
    return () => {
      cancelled = true;
    };
  }, [refreshKey]);

  const maxCount = Math.max(
    1,
    ...SOURCE_TYPES.map((t) => stats.by_type[t] ?? 0),
  );
  const flaggedByType = new Map<string, number>();
  for (const item of flaggedItems) {
    flaggedByType.set(
      item.source_type,
      (flaggedByType.get(item.source_type) ?? 0) + 1,
    );
  }
  const flaggedPct =
    stats.total > 0 ? Math.round((stats.flagged / stats.total) * 100) : 0;

  return (
    <div className="space-y-5">
      {/* Headline stat cards */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="rounded-lg border border-line bg-panel px-4 py-3">
          <p className="font-mono text-[11px] tracking-wider text-faint uppercase">
            Total artifacts
          </p>
          <p className="mt-1 font-mono text-3xl font-semibold text-fg">
            {stats.total}
          </p>
          <p className="mt-0.5 text-xs text-muted">across all sources</p>
        </div>
        <div className="rounded-lg border border-danger/30 bg-panel px-4 py-3">
          <p className="font-mono text-[11px] tracking-wider text-faint uppercase">
            Flagged
          </p>
          <p className="mt-1 font-mono text-3xl font-semibold text-danger">
            {stats.flagged}
          </p>
          <p className="mt-0.5 text-xs text-muted">
            {flaggedPct}% of artifacts need review
          </p>
        </div>
        <div className="rounded-lg border border-line bg-panel px-4 py-3">
          <p className="font-mono text-[11px] tracking-wider text-faint uppercase">
            Earliest event
          </p>
          <p className="mt-1.5 font-mono text-base font-medium text-fg">
            {formatDateTime(stats.earliest)}
          </p>
          <p className="mt-0.5 text-xs text-muted">first recorded activity</p>
        </div>
        <div className="rounded-lg border border-line bg-panel px-4 py-3">
          <p className="font-mono text-[11px] tracking-wider text-faint uppercase">
            Latest event
          </p>
          <p className="mt-1.5 font-mono text-base font-medium text-fg">
            {formatDateTime(stats.latest)}
          </p>
          <p className="mt-0.5 text-xs text-muted">most recent activity</p>
        </div>
      </div>

      <div className="grid gap-5 lg:grid-cols-5">
        {/* Counts by source */}
        <section className="rounded-lg border border-line bg-panel px-5 py-4 lg:col-span-2">
          <h2 className="text-sm font-semibold tracking-wide text-fg uppercase">
            Artifacts by source
          </h2>
          <div className="mt-4 space-y-2.5">
            {SOURCE_TYPES.map((type) => {
              const count = stats.by_type[type] ?? 0;
              const flagged = flaggedByType.get(type) ?? 0;
              const s = typeStyle(type);
              return (
                <div key={type}>
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="flex items-center gap-2">
                      <TypeBadge type={type} />
                      <span className="hidden text-xs text-faint xl:inline">
                        {TYPE_DESCRIPTIONS[type]}
                      </span>
                    </span>
                    <span className="font-mono text-sm text-fg">
                      {count}
                      {flagged > 0 && (
                        <span className="text-danger"> · {flagged} flagged</span>
                      )}
                    </span>
                  </div>
                  <div className="mt-1.5 h-2 overflow-hidden rounded bg-ink">
                    <div
                      className={`h-full rounded ${s.bar} transition-[width] duration-500`}
                      style={{ width: `${(count / maxCount) * 100}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
          <p className="mt-4 border-t border-line/60 pt-3 text-xs text-muted">
            Flag rules: execution or shortcuts under Temp / Downloads /
            AppData, removable-media targets, failed-logon bursts,
            file-sharing visits, deleted executables/archives, unsigned
            binaries, and $MFT timestomping. Every flag carries its reason.
          </p>
        </section>

        {/* Flagged highlights */}
        <section className="rounded-lg border border-line bg-panel px-5 py-4 lg:col-span-3">
          <div className="flex items-center justify-between gap-3">
            <h2 className="flex items-center gap-2 text-sm font-semibold tracking-wide text-fg uppercase">
              Flagged activity
              {stats.flagged > 0 && <FlagBadge count={stats.flagged} />}
            </h2>
            {stats.flagged > 0 && (
              <button
                type="button"
                onClick={onExploreFlagged}
                className="text-xs font-medium text-accent hover:underline"
              >
                Open in explorer →
              </button>
            )}
          </div>
          {flaggedItems.length === 0 ? (
            <p className="mt-4 text-sm text-muted">
              Nothing flagged. Either the endpoint is clean, or no evidence
              has been loaded yet.
            </p>
          ) : (
            <ul className="mt-3 divide-y divide-line/60">
              {[...flaggedItems]
                .sort((a, b) => a.timestamp.localeCompare(b.timestamp))
                .slice(0, 6)
                .map((item) => (
                  <li key={item.id ?? item.timestamp + item.title}>
                    <button
                      type="button"
                      onClick={() => onSelect(item)}
                      className="block w-full rounded px-2 py-2.5 text-left transition-colors hover:bg-panel2"
                    >
                      <span className="flex flex-wrap items-center gap-2">
                        <TypeBadge type={item.source_type} />
                        <span className="font-mono text-xs text-muted">
                          {formatDateTime(item.timestamp)}
                        </span>
                      </span>
                      <span className="mt-1 block text-sm font-medium break-words text-fg">
                        {item.title}
                      </span>
                      <FlagReasons artifact={item} />
                    </button>
                  </li>
                ))}
            </ul>
          )}
          {flaggedItems.length > 6 && (
            <p className="mt-2 text-xs text-faint">
              Showing 6 of {flaggedItems.length} flagged artifacts — see the
              explorer for the full list.
            </p>
          )}
        </section>
      </div>
    </div>
  );
}
