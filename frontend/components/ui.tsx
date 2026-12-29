"use client";

/** Small shared UI pieces: badges, ATT&CK chips, IOC marker, star, fields. */

import type { Artifact } from "@/lib/api";
import { humaniseKey, typeLabel, typeStyle } from "@/lib/format";

export function TypeBadge({ type }: { type: string }) {
  const s = typeStyle(type);
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1.5 rounded border px-1.5 py-0.5 font-mono text-[11px] leading-none ${s.text} ${s.bg} ${s.border}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${s.dot}`} aria-hidden />
      {typeLabel(type)}
    </span>
  );
}

export function FlagIcon({ className = "h-3.5 w-3.5" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden
    >
      <path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" />
      <path d="M12 9v4" />
      <path d="M12 17h.01" />
    </svg>
  );
}

export function FlagBadge({ count }: { count?: number }) {
  return (
    <span className="inline-flex shrink-0 items-center gap-1 rounded border border-danger/40 bg-danger/10 px-1.5 py-0.5 font-mono text-[11px] leading-none text-danger">
      <FlagIcon className="h-3 w-3" />
      FLAGGED{count && count > 1 ? ` ×${count}` : ""}
    </span>
  );
}

/** MITRE ATT&CK technique chips for a flagged artifact. */
export function TechniqueChips({ artifact }: { artifact: Artifact }) {
  if (artifact.attack_techniques.length === 0) return null;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {artifact.attack_techniques.map((technique) => (
        <span
          key={technique.id}
          title={`${technique.name} (${technique.tactic})`}
          className="inline-flex shrink-0 items-center rounded border border-accent-dim bg-accent-dim/20 px-1.5 py-0.5 font-mono text-[11px] leading-none text-accent"
        >
          {technique.id}
        </span>
      ))}
    </span>
  );
}

/** Badge shown when an artifact matches one or more case IOCs. */
export function IocBadge({ artifact }: { artifact: Artifact }) {
  if (artifact.ioc_matches.length === 0) return null;
  const title = artifact.ioc_matches
    .map((m) => `${m.type}: ${m.value}${m.label ? ` — ${m.label}` : ""}`)
    .join("\n");
  return (
    <span
      title={title}
      className="inline-flex shrink-0 items-center gap-1 rounded border border-warn/50 bg-warn/10 px-1.5 py-0.5 font-mono text-[11px] leading-none text-warn"
    >
      <svg
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        className="h-3 w-3"
        aria-hidden
      >
        <circle cx="12" cy="12" r="9" />
        <circle cx="12" cy="12" r="5" />
        <circle cx="12" cy="12" r="1" fill="currentColor" />
      </svg>
      IOC{artifact.ioc_matches.length > 1 ? ` ×${artifact.ioc_matches.length}` : ""}
    </span>
  );
}

/** Bookmark star toggle. */
export function StarButton({
  bookmarked,
  onToggle,
  disabled = false,
}: {
  bookmarked: boolean;
  onToggle: () => void;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      aria-pressed={bookmarked}
      aria-label={bookmarked ? "Remove bookmark" : "Bookmark artifact"}
      disabled={disabled}
      title={
        disabled
          ? bookmarked
            ? "Bookmarked (read-only)"
            : "Bookmark unavailable in read-only mode"
          : bookmarked
            ? "Bookmarked — click to remove"
            : "Bookmark artifact"
      }
      onClick={(e) => {
        e.stopPropagation();
        onToggle();
      }}
      className={`shrink-0 rounded p-1 transition-colors disabled:cursor-not-allowed ${
        bookmarked ? "text-warn" : "text-faint hover:text-warn"
      }`}
    >
      <svg
        viewBox="0 0 24 24"
        fill={bookmarked ? "currentColor" : "none"}
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinejoin="round"
        className="h-4 w-4"
        aria-hidden
      >
        <path d="M12 3.6l2.5 5.2 5.7.7-4.2 4 1.1 5.6L12 16.4l-5.1 2.7L8 13.5l-4.2-4 5.7-.7L12 3.6Z" />
      </svg>
    </button>
  );
}

export function FlagReasons({ artifact }: { artifact: Artifact }) {
  if (!artifact.flagged || artifact.flag_reasons.length === 0) return null;
  return (
    <ul className="mt-1.5 space-y-0.5">
      {artifact.flag_reasons.map((reason) => (
        <li
          key={reason}
          className="flex items-start gap-1.5 text-xs text-warn"
        >
          <FlagIcon className="mt-px h-3 w-3 shrink-0" />
          <span>{reason}</span>
        </li>
      ))}
    </ul>
  );
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function DetailValue({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") {
    return <span className="text-faint">—</span>;
  }
  if (typeof value === "boolean") {
    return <span className="font-mono text-[13px]">{value ? "true" : "false"}</span>;
  }
  if (typeof value === "number") {
    return <span className="font-mono text-[13px]">{value.toLocaleString()}</span>;
  }
  if (typeof value === "string") {
    const looksTechnical =
      /[\\/:]/.test(value) || value.length > 42 || /^[0-9a-f]{16,}$/i.test(value);
    return (
      <span
        className={`break-all ${looksTechnical ? "font-mono text-[13px]" : "text-sm"}`}
      >
        {value}
      </span>
    );
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return <span className="text-faint">—</span>;
    if (value.every((v) => typeof v !== "object" || v === null)) {
      return (
        <ul className="space-y-0.5">
          {value.map((v, i) => (
            <li key={i} className="break-all font-mono text-[13px]">
              {String(v)}
            </li>
          ))}
        </ul>
      );
    }
    return (
      <pre className="overflow-x-auto rounded bg-ink p-2 font-mono text-xs text-muted">
        {JSON.stringify(value, null, 2)}
      </pre>
    );
  }
  if (isPlainObject(value)) {
    return <DetailFields details={value} nested />;
  }
  return <span className="font-mono text-[13px]">{String(value)}</span>;
}

/** Render an artifact's details dict as readable key/value rows. */
export function DetailFields({
  details,
  nested = false,
}: {
  details: Record<string, unknown>;
  nested?: boolean;
}) {
  const entries = Object.entries(details).filter(
    ([, v]) => v !== null && v !== undefined && v !== "",
  );
  if (entries.length === 0) {
    return <p className="text-sm text-faint">No additional details recorded.</p>;
  }
  return (
    <dl
      className={
        nested
          ? "space-y-1.5 rounded border border-line bg-ink/60 p-2.5"
          : "divide-y divide-line/60"
      }
    >
      {entries.map(([key, value]) => (
        <div
          key={key}
          className={
            nested
              ? "grid grid-cols-[130px_1fr] gap-3"
              : "grid grid-cols-[170px_1fr] gap-3 py-2"
          }
        >
          <dt className="pt-px text-xs font-medium tracking-wide text-muted uppercase">
            {humaniseKey(key)}
          </dt>
          <dd className="min-w-0 text-fg">
            <DetailValue value={value} />
          </dd>
        </div>
      ))}
    </dl>
  );
}
