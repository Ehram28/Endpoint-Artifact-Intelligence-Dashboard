"use client";

/** Chronological timeline, grouped by date then hour (UTC). */

import { useEffect, useMemo, useState } from "react";
import { fetchTimeline, updateArtifact, type Artifact } from "@/lib/api";
import {
  dateKey,
  formatDate,
  formatTime,
  hourKey,
  hourLabel,
  typeStyle,
} from "@/lib/format";
import {
  DetailFields,
  FlagBadge,
  FlagReasons,
  IocBadge,
  StarButton,
  TechniqueChips,
  TypeBadge,
} from "./ui";

interface TimelineProps {
  canMutate: boolean;
  caseId: number;
  refreshKey: number;
  onSelect: (artifact: Artifact) => void;
  onChanged: () => void;
}

interface HourGroup {
  hour: string;
  label: string;
  items: Artifact[];
}
interface DateGroup {
  date: string;
  label: string;
  hours: HourGroup[];
}

function groupTimeline(items: Artifact[]): DateGroup[] {
  const sorted = [...items].sort((a, b) =>
    a.timestamp.localeCompare(b.timestamp),
  );
  const dates = new Map<string, Map<string, Artifact[]>>();
  for (const item of sorted) {
    const d = dateKey(item.timestamp);
    const h = hourKey(item.timestamp);
    if (!dates.has(d)) dates.set(d, new Map());
    const hours = dates.get(d)!;
    if (!hours.has(h)) hours.set(h, []);
    hours.get(h)!.push(item);
  }
  return [...dates.entries()].map(([date, hours]) => ({
    date,
    label: formatDate(`${date}T00:00:00Z`),
    hours: [...hours.entries()].map(([hour, hourItems]) => ({
      hour,
      label: hourLabel(hourItems[0].timestamp),
      items: hourItems,
    })),
  }));
}

export default function Timeline({ canMutate, caseId, refreshKey, onSelect, onChanged }: TimelineProps) {
  const [items, setItems] = useState<Artifact[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [flaggedOnly, setFlaggedOnly] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setError(null);
    fetchTimeline(caseId)
      .then((result) => {
        if (!cancelled) setItems(result.items);
      })
      .catch((e: Error) => {
        if (!cancelled) setError(e.message);
      });
    return () => {
      cancelled = true;
    };
  }, [caseId, refreshKey]);

  const visible = useMemo(
    () => (items ?? []).filter((i) => !flaggedOnly || i.flagged),
    [items, flaggedOnly],
  );
  const groups = useMemo(() => groupTimeline(visible), [visible]);
  const flaggedCount = (items ?? []).filter((i) => i.flagged).length;

  const handleToggleBookmark = async (item: Artifact) => {
    if (item.id == null) return;
    try {
      const updated = await updateArtifact(item.id, {
        bookmarked: !item.bookmarked,
      });
      setItems((prev) =>
        prev ? prev.map((i) => (i.id === updated.id ? updated : i)) : prev,
      );
      onChanged();
    } catch {
      /* bookmark toggle failures leave the timeline unchanged */
    }
  };

  if (error) {
    return (
      <p className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger">
        Could not load the timeline: {error}
      </p>
    );
  }
  if (items === null) {
    return <p className="py-10 text-center font-mono text-sm text-muted">Loading timeline…</p>;
  }

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <p className="text-sm text-muted">
          <span className="font-mono text-fg">{visible.length}</span> events
          {flaggedCount > 0 && (
            <>
              {" · "}
              <span className="font-mono text-danger">{flaggedCount} flagged</span>
            </>
          )}{" "}
          · all times UTC
        </p>
        <label className="ms-auto inline-flex cursor-pointer items-center gap-2 text-sm text-muted select-none">
          <input
            type="checkbox"
            checked={flaggedOnly}
            onChange={(e) => setFlaggedOnly(e.target.checked)}
            className="h-4 w-4 accent-emerald-400"
          />
          Flagged only
        </label>
      </div>

      {visible.length === 0 ? (
        <p className="rounded-lg border border-line bg-panel px-4 py-8 text-center text-sm text-muted">
          No events match this view.
        </p>
      ) : (
        groups.map((dateGroup) => (
          <section key={dateGroup.date} className="mb-6">
            <h2 className="mb-2 flex items-center gap-3 text-sm font-semibold tracking-wide text-fg uppercase">
              {dateGroup.label}
              <span className="h-px flex-1 bg-line" aria-hidden />
            </h2>
            {dateGroup.hours.map((hourGroup) => (
              <div key={hourGroup.hour} className="mb-3 flex gap-3 sm:gap-4">
                <div className="w-16 shrink-0 pt-2.5 text-right font-mono text-xs text-faint">
                  {hourGroup.label}
                </div>
                <ol className="min-w-0 flex-1 space-y-2 border-l border-line ps-3 sm:ps-4">
                  {hourGroup.items.map((item) => {
                    const s = typeStyle(item.source_type);
                    const isOpen = expanded === item.id;
                    return (
                      <li key={item.id ?? item.timestamp + item.title} className="relative">
                        <span
                          className={`absolute top-3.5 -left-[17px] h-2 w-2 rounded-full ring-4 ring-ink sm:-left-[21px] ${
                            item.flagged ? "bg-danger" : s.dot
                          }`}
                          aria-hidden
                        />
                        <div
                          className={`rounded-lg border bg-panel ${
                            item.flagged
                              ? "border-danger/40"
                              : "border-line"
                          }`}
                        >
                          <div
                            role="button"
                            tabIndex={0}
                            onClick={() =>
                              setExpanded(isOpen ? null : item.id)
                            }
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                setExpanded(isOpen ? null : item.id);
                              }
                            }}
                            className="block w-full cursor-pointer px-3.5 py-2.5 text-left"
                            aria-expanded={isOpen}
                          >
                            <span className="flex flex-wrap items-center gap-2">
                              <span className="font-mono text-xs text-muted">
                                {formatTime(item.timestamp)}
                              </span>
                              <TypeBadge type={item.source_type} />
                              {item.flagged && (
                                <FlagBadge count={item.flag_reasons.length} />
                              )}
                              <IocBadge artifact={item} />
                              <TechniqueChips artifact={item} />
                              <span className="ms-auto flex items-center gap-1">
                                <StarButton
                                  bookmarked={item.bookmarked}
                                  disabled={!canMutate}
                                  onToggle={() =>
                                    void handleToggleBookmark(item)
                                  }
                                />
                                <span className="font-mono text-xs text-faint">
                                  {isOpen ? "▾" : "▸"}
                                </span>
                              </span>
                            </span>
                            <span className="mt-1 block text-sm font-medium break-words text-fg">
                              {item.title}
                            </span>
                            <FlagReasons artifact={item} />
                          </div>
                          {isOpen && (
                            <div className="border-t border-line/60 px-3.5 py-2">
                              <DetailFields details={item.details} />
                              <div className="flex flex-wrap items-center gap-3 py-2">
                                {item.source_file && (
                                  <span className="font-mono text-xs break-all text-faint">
                                    Source: {item.source_file}
                                  </span>
                                )}
                                <button
                                  type="button"
                                  onClick={() => onSelect(item)}
                                  className="ms-auto text-xs font-medium text-accent hover:underline"
                                >
                                  Open full record →
                                </button>
                              </div>
                            </div>
                          )}
                        </div>
                      </li>
                    );
                  })}
                </ol>
              </div>
            ))}
          </section>
        ))
      )}
    </div>
  );
}
