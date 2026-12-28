/** Display helpers: timestamps, labels, colours per artifact source type. */

import type { SourceType } from "./api";

export const TYPE_LABELS: Record<string, string> = {
  prefetch: "Prefetch",
  lnk: "LNK / Recent",
  evtx: "Event Log",
  browser: "Browser",
  jumplist: "Jump List",
  registry: "Registry",
  recyclebin: "Recycle Bin",
  shimcache: "ShimCache",
  amcache: "Amcache",
  shellbags: "ShellBags",
  mft: "$MFT",
  win_timeline: "Win Timeline",
};

export const TYPE_DESCRIPTIONS: Record<string, string> = {
  prefetch: "Program execution",
  lnk: "Shortcuts & recent files",
  evtx: "Logon events (4624/4625/4634/4672)",
  browser: "Chrome / Edge history",
  jumplist: "Recent items per application",
  registry: "UserAssist · USB · Run keys · RecentDocs",
  recyclebin: "Deleted files ($I metadata)",
  shimcache: "AppCompatCache execution evidence",
  amcache: "Program/file presence + SHA1",
  shellbags: "Folders browsed in Explorer",
  mft: "NTFS file records · timestomping",
  win_timeline: "ActivitiesCache app/file activity",
};

/** Tailwind classes per source type (solid colours, no gradients). */
export const TYPE_STYLES: Record<
  string,
  { text: string; bg: string; border: string; dot: string; bar: string }
> = {
  prefetch: {
    text: "text-type-prefetch",
    bg: "bg-type-prefetch/10",
    border: "border-type-prefetch/40",
    dot: "bg-type-prefetch",
    bar: "bg-type-prefetch",
  },
  lnk: {
    text: "text-type-lnk",
    bg: "bg-type-lnk/10",
    border: "border-type-lnk/40",
    dot: "bg-type-lnk",
    bar: "bg-type-lnk",
  },
  evtx: {
    text: "text-type-evtx",
    bg: "bg-type-evtx/10",
    border: "border-type-evtx/40",
    dot: "bg-type-evtx",
    bar: "bg-type-evtx",
  },
  browser: {
    text: "text-type-browser",
    bg: "bg-type-browser/10",
    border: "border-type-browser/40",
    dot: "bg-type-browser",
    bar: "bg-type-browser",
  },
  jumplist: {
    text: "text-type-jumplist",
    bg: "bg-type-jumplist/10",
    border: "border-type-jumplist/40",
    dot: "bg-type-jumplist",
    bar: "bg-type-jumplist",
  },
  registry: {
    text: "text-type-registry",
    bg: "bg-type-registry/10",
    border: "border-type-registry/40",
    dot: "bg-type-registry",
    bar: "bg-type-registry",
  },
  recyclebin: {
    text: "text-type-recyclebin",
    bg: "bg-type-recyclebin/10",
    border: "border-type-recyclebin/40",
    dot: "bg-type-recyclebin",
    bar: "bg-type-recyclebin",
  },
  shimcache: {
    text: "text-type-shimcache",
    bg: "bg-type-shimcache/10",
    border: "border-type-shimcache/40",
    dot: "bg-type-shimcache",
    bar: "bg-type-shimcache",
  },
  amcache: {
    text: "text-type-amcache",
    bg: "bg-type-amcache/10",
    border: "border-type-amcache/40",
    dot: "bg-type-amcache",
    bar: "bg-type-amcache",
  },
  shellbags: {
    text: "text-type-shellbags",
    bg: "bg-type-shellbags/10",
    border: "border-type-shellbags/40",
    dot: "bg-type-shellbags",
    bar: "bg-type-shellbags",
  },
  mft: {
    text: "text-type-mft",
    bg: "bg-type-mft/10",
    border: "border-type-mft/40",
    dot: "bg-type-mft",
    bar: "bg-type-mft",
  },
  win_timeline: {
    text: "text-type-wintimeline",
    bg: "bg-type-wintimeline/10",
    border: "border-type-wintimeline/40",
    dot: "bg-type-wintimeline",
    bar: "bg-type-wintimeline",
  },
};

export function typeStyle(type: string) {
  return TYPE_STYLES[type] ?? TYPE_STYLES.evtx;
}

export function typeLabel(type: string): string {
  return TYPE_LABELS[type] ?? type;
}

const DATE_FMT = new Intl.DateTimeFormat("en-GB", {
  weekday: "short",
  day: "2-digit",
  month: "short",
  year: "numeric",
  timeZone: "UTC",
});

const TIME_FMT = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
  timeZone: "UTC",
});

const DATETIME_FMT = new Intl.DateTimeFormat("en-GB", {
  day: "2-digit",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
  timeZone: "UTC",
});

/** "Fri, 18 Dec 2026" (UTC — artifact timestamps are stored in UTC). */
export function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : DATE_FMT.format(d);
}

/** "23:14:05" (UTC). */
export function formatTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : TIME_FMT.format(d);
}

/** "18 Dec 2026, 23:14 UTC". */
export function formatDateTime(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : `${DATETIME_FMT.format(d)} UTC`;
}

/** Grouping keys for the timeline (UTC). */
export function dateKey(iso: string): string {
  return iso.slice(0, 10);
}
export function hourKey(iso: string): string {
  return iso.slice(0, 13);
}
export function hourLabel(iso: string): string {
  return `${iso.slice(11, 13)}:00 UTC`;
}

/** snake_case / camelCase -> "Title Case" for detail field labels. */
export function humaniseKey(key: string): string {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .replace(/\bIp\b/g, "IP")
    .replace(/\bUrl\b/g, "URL")
    .replace(/\bId\b/g, "ID")
    .replace(/\bExe\b/g, "EXE");
}

export type { SourceType };
