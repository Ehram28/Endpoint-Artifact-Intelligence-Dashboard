/**
 * API client for the FastAPI backend.
 *
 * Contract (backend/app/main.py + models.py):
 *   GET  /health                    -> { status, service }
 *   GET  /api/stats                 -> Stats
 *   GET  /api/artifacts?...         -> { total, limit, offset, items }
 *   GET  /api/artifacts/{id}        -> Artifact
 *   GET  /api/timeline?...          -> { total, items }
 *   GET  /api/export?format=csv|json (same filters as /api/artifacts)
 *   GET  /api/report                -> PDF investigation report
 *   POST /api/ingest (multipart)    -> IngestResult
 *   POST /api/sample-data           -> SampleResult
 */

export const API_BASE =
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

export const SOURCE_TYPES = [
  "prefetch",
  "lnk",
  "evtx",
  "browser",
  "jumplist",
  "registry",
  "recyclebin",
  "shimcache",
  "amcache",
  "shellbags",
  "mft",
  "win_timeline",
] as const;
export type SourceType = (typeof SOURCE_TYPES)[number];

export interface Artifact {
  id: number | null;
  source_type: SourceType | string;
  timestamp: string; // ISO-8601 UTC
  title: string;
  details: Record<string, unknown>;
  flagged: boolean;
  flag_reasons: string[];
  source_file: string;
}

export interface Stats {
  total: number;
  by_type: Partial<Record<SourceType, number>>;
  flagged: number;
  earliest: string | null;
  latest: string | null;
}

export interface ArtifactPage {
  total: number;
  limit: number;
  offset: number;
  items: Artifact[];
}

export interface TimelineResult {
  total: number;
  items: Artifact[];
}

export interface IngestResult {
  file: string;
  parsed: number;
  inserted: number;
  skipped_duplicates: number;
}

export interface SampleResult {
  files: number;
  parsed: number;
  inserted: number;
  skipped_duplicates: number;
  errors: string[];
  stats: Stats;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: { Accept: "application/json", ...(init?.headers ?? {}) },
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "Backend unreachable");
  }
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      /* keep default message */
    }
    throw new ApiError(res.status, detail);
  }
  return (await res.json()) as T;
}

export function fetchHealth(): Promise<{ status: string; service: string }> {
  return request("/health");
}

export function fetchStats(): Promise<Stats> {
  return request("/api/stats");
}

export interface ArtifactQuery {
  type?: string;
  search?: string;
  flagged?: boolean;
  limit?: number;
  offset?: number;
}

export function fetchArtifacts(query: ArtifactQuery): Promise<ArtifactPage> {
  const params = new URLSearchParams();
  if (query.type) params.set("type", query.type);
  if (query.search) params.set("search", query.search);
  if (query.flagged) params.set("flagged", "true");
  params.set("limit", String(query.limit ?? 25));
  params.set("offset", String(query.offset ?? 0));
  return request(`/api/artifacts?${params.toString()}`);
}

export function fetchTimeline(limit = 1000): Promise<TimelineResult> {
  return request(`/api/timeline?limit=${limit}`);
}

export function loadSampleData(): Promise<SampleResult> {
  return request("/api/sample-data", { method: "POST" });
}

export function ingestFile(file: File): Promise<IngestResult> {
  const form = new FormData();
  form.append("file", file);
  return request("/api/ingest", { method: "POST", body: form });
}

/** Download a backend file response via blob + object URL. */
async function download(path: string, fallbackName: string): Promise<void> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, { cache: "no-store" });
  } catch {
    throw new ApiError(0, "Backend unreachable");
  }
  if (!res.ok) {
    let detail = `Download failed (${res.status})`;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      /* keep default message */
    }
    throw new ApiError(res.status, detail);
  }
  const disposition = res.headers.get("Content-Disposition") ?? "";
  const match = /filename="?([^";]+)"?/.exec(disposition);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = match?.[1] ?? fallbackName;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    URL.revokeObjectURL(url);
  }
}

export interface ExportQuery {
  type?: string;
  search?: string;
  flagged?: boolean;
}

/** Export artifacts as CSV/JSON, respecting the explorer filters. */
export function exportArtifacts(
  format: "csv" | "json",
  query: ExportQuery,
): Promise<void> {
  const params = new URLSearchParams({ format });
  if (query.type) params.set("type", query.type);
  if (query.search) params.set("search", query.search);
  if (query.flagged) params.set("flagged", "true");
  return download(`/api/export?${params.toString()}`, `artifacts.${format}`);
}

/** Download the PDF investigation report (all artifacts). */
export function downloadReport(): Promise<void> {
  return download("/api/report", "artifact-report.pdf");
}
