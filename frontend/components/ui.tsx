"use client";

/** Small shared UI pieces: type badge, flag marker, detail field renderer. */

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
