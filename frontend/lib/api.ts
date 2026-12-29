/**
 * API client for the FastAPI backend.
 *
 * Contract (backend/app/main.py + models.py). Phase 5: artifact
 * queries are case-scoped via `case_id` (omitted = Default case).
 *   GET    /health                    -> { status, service, demo_mode, auth_enabled, access_mode }
 *   POST   /api/auth/login            -> { access_token, user, expires_at }
 *   POST   /api/auth/logout           -> { logged_out }
 *   GET    /api/auth/me               -> AuthState
 *   POST   /api/auth/change-password  -> { password_changed }
 *   GET/POST/PATCH/DELETE /api/users  -> admin user management
 *   GET    /api/cases                 -> { items, default_case_id }
 *   POST   /api/cases                 -> Case
 *   PATCH  /api/cases/{id}            -> Case
 *   DELETE /api/cases/{id}            -> { deleted_case_id, deleted_artifacts }
 *   GET    /api/stats?case_id=        -> Stats
 *   GET    /api/artifacts?...         -> { total, limit, offset, items }
 *   GET    /api/artifacts/{id}        -> Artifact
 *   PATCH  /api/artifacts/{id}        -> Artifact (note / bookmarked)
 *   GET    /api/timeline?...          -> { total, items }
 *   GET    /api/export?format=csv|json (same filters as /api/artifacts)
 *   GET    /api/report?case_id=       -> PDF investigation report
 *   GET    /api/iocs?case_id=         -> { case_id, items }
 *   POST   /api/iocs                  -> Ioc & { created }
 *   POST   /api/iocs/import           -> { added, duplicates, errors, iocs }
 *   DELETE /api/iocs/{id}             -> { deleted_ioc_id }
 *   POST   /api/ingest (multipart)    -> IngestResult
 *   POST   /api/sample-data           -> SampleResult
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

export interface AttackTechnique {
  id: string;
  name: string;
  tactic: string;
}

export interface IocMatch {
  id: number;
  type: string;
  value: string;
  label: string;
}

export interface Artifact {
  id: number | null;
  case_id: number | null;
  source_type: SourceType | string;
  timestamp: string; // ISO-8601 UTC
  title: string;
  details: Record<string, unknown>;
  flagged: boolean;
  flag_reasons: string[];
  attack_techniques: AttackTechnique[];
  ioc_matches: IocMatch[];
  note: string;
  bookmarked: boolean;
  source_file: string;
}

export interface CaseInfo {
  id: number;
  name: string;
  description: string;
  created_at: string;
  artifact_count: number;
  flagged_count: number;
}

export interface TechniqueSummary extends AttackTechnique {
  count: number;
}

export interface Stats {
  case_id: number;
  total: number;
  by_type: Partial<Record<SourceType, number>>;
  flagged: number;
  bookmarked: number;
  ioc_matched_artifacts: number;
  attack_techniques: TechniqueSummary[];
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
  case_id: number;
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
  case: CaseInfo;
  stats: Stats;
}

export interface Ioc {
  id: number;
  case_id: number;
  type: string;
  value: string;
  label: string;
  created_at: string;
  match_count: number;
}

export interface IocImportResult {
  added: number;
  duplicates: number;
  errors: string[];
  iocs: Ioc[];
}

export type Role = "admin" | "analyst" | "viewer";
export type AccessMode = "authenticated" | "demo" | "open_local";

export interface AuthUser {
  id: number;
  username: string;
  role: Role;
  is_active: boolean;
  created_at: string;
}

export interface AuthState {
  authenticated: boolean;
  anonymous: boolean;
  user: AuthUser | null;
  role: Role;
  access_mode: AccessMode;
  auth_enabled: boolean;
  demo_mode: boolean;
  can_mutate: boolean;
  is_admin: boolean;
}

export interface Health {
  status: string;
  service: string;
  demo_mode: boolean;
  auth_enabled: boolean;
  access_mode: AccessMode;
}

export interface LoginResult {
  access_token: string;
  token_type: string;
  expires_at: string;
  user: AuthUser;
}

const AUTH_TOKEN_KEY = "eaid.authToken";
export const UNAUTHORIZED_EVENT = "eaid:unauthorized";
let authToken: string | null = null;

export function getAuthToken(): string | null {
  if (authToken) return authToken;
  if (typeof window !== "undefined") {
    authToken = window.localStorage.getItem(AUTH_TOKEN_KEY);
  }
  return authToken;
}

export function setAuthToken(token: string | null): void {
  authToken = token;
  if (typeof window !== "undefined") {
    if (token) window.localStorage.setItem(AUTH_TOKEN_KEY, token);
    else window.localStorage.removeItem(AUTH_TOKEN_KEY);
  }
}

function authHeaders(): Record<string, string> {
  const token = getAuthToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function notifyUnauthorized(path: string): void {
  if (typeof window === "undefined" || path === "/api/auth/login") return;
  const hadToken = getAuthToken() !== null;
  setAuthToken(null);
  if (hadToken) window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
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
      headers: {
        Accept: "application/json",
        ...authHeaders(),
        ...(init?.headers ?? {}),
      },
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "Backend unreachable");
  }
  if (!res.ok) {
    if (res.status === 401) notifyUnauthorized(path);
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

function jsonInit(method: string, body: unknown): RequestInit {
  return {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
}

export function fetchHealth(): Promise<Health> {
  return request("/health");
}

// -- authentication ----------------------------------------------------------

export async function login(
  username: string,
  password: string,
): Promise<LoginResult> {
  const result = await request<LoginResult>(
    "/api/auth/login",
    jsonInit("POST", { username, password }),
  );
  setAuthToken(result.access_token);
  return result;
}

export async function logout(): Promise<void> {
  try {
    await request("/api/auth/logout", { method: "POST" });
  } finally {
    setAuthToken(null);
  }
}

export function fetchMe(): Promise<AuthState> {
  return request("/api/auth/me");
}

export function changePassword(
  currentPassword: string,
  newPassword: string,
): Promise<{ password_changed: boolean }> {
  return request(
    "/api/auth/change-password",
    jsonInit("POST", {
      current_password: currentPassword,
      new_password: newPassword,
    }),
  );
}

// -- user management (admin) ---------------------------------------------------

export function fetchUsers(): Promise<{ items: AuthUser[] }> {
  return request("/api/users");
}

export function createUser(payload: {
  username: string;
  password: string;
  role: Role;
}): Promise<AuthUser> {
  return request("/api/users", jsonInit("POST", payload));
}

export function updateUser(
  userId: number,
  patch: { role?: Role; is_active?: boolean; password?: string },
): Promise<AuthUser> {
  return request(`/api/users/${userId}`, jsonInit("PATCH", patch));
}

export function deleteUser(
  userId: number,
): Promise<{ deleted_user_id: number }> {
  return request(`/api/users/${userId}`, { method: "DELETE" });
}

// -- cases ---------------------------------------------------------------

export function fetchCases(): Promise<{
  items: CaseInfo[];
  default_case_id: number;
}> {
  return request("/api/cases");
}

export function createCase(
  name: string,
  description = "",
): Promise<CaseInfo> {
  return request("/api/cases", jsonInit("POST", { name, description }));
}

export function deleteCase(
  caseId: number,
): Promise<{ deleted_case_id: number; deleted_artifacts: number }> {
  return request(`/api/cases/${caseId}`, { method: "DELETE" });
}

// -- artifacts -------------------------------------------------------------

export function fetchStats(caseId?: number): Promise<Stats> {
  const params = new URLSearchParams();
  if (caseId != null) params.set("case_id", String(caseId));
  const qs = params.toString();
  return request(`/api/stats${qs ? `?${qs}` : ""}`);
}

export interface ArtifactQuery {
  caseId?: number;
  type?: string;
  search?: string;
  flagged?: boolean;
  bookmarked?: boolean;
  limit?: number;
  offset?: number;
}

export function fetchArtifacts(query: ArtifactQuery): Promise<ArtifactPage> {
  const params = new URLSearchParams();
  if (query.caseId != null) params.set("case_id", String(query.caseId));
  if (query.type) params.set("type", query.type);
  if (query.search) params.set("search", query.search);
  if (query.flagged) params.set("flagged", "true");
  if (query.bookmarked) params.set("bookmarked", "true");
  params.set("limit", String(query.limit ?? 25));
  params.set("offset", String(query.offset ?? 0));
  return request(`/api/artifacts?${params.toString()}`);
}

export function fetchTimeline(
  caseId?: number,
  limit = 1000,
): Promise<TimelineResult> {
  const params = new URLSearchParams({ limit: String(limit) });
  if (caseId != null) params.set("case_id", String(caseId));
  return request(`/api/timeline?${params.toString()}`);
}

export function updateArtifact(
  artifactId: number,
  patch: { note?: string; bookmarked?: boolean },
): Promise<Artifact> {
  return request(`/api/artifacts/${artifactId}`, jsonInit("PATCH", patch));
}

export function loadSampleData(): Promise<SampleResult> {
  return request("/api/sample-data", { method: "POST" });
}

export function ingestFile(file: File, caseId?: number): Promise<IngestResult> {
  const form = new FormData();
  form.append("file", file);
  if (caseId != null) form.append("case_id", String(caseId));
  return request("/api/ingest", { method: "POST", body: form });
}

// -- IOCs ------------------------------------------------------------------

export function fetchIocs(
  caseId?: number,
): Promise<{ case_id: number; items: Ioc[] }> {
  const params = new URLSearchParams();
  if (caseId != null) params.set("case_id", String(caseId));
  const qs = params.toString();
  return request(`/api/iocs${qs ? `?${qs}` : ""}`);
}

export function createIoc(payload: {
  value: string;
  type?: string;
  label?: string;
  caseId?: number;
}): Promise<Ioc & { created: boolean }> {
  return request(
    "/api/iocs",
    jsonInit("POST", {
      value: payload.value,
      type: payload.type ?? null,
      label: payload.label ?? "",
      case_id: payload.caseId ?? null,
    }),
  );
}

export function importIocs(
  content: string,
  caseId?: number,
): Promise<IocImportResult> {
  return request(
    "/api/iocs/import",
    jsonInit("POST", { content, case_id: caseId ?? null }),
  );
}

export function deleteIoc(iocId: number): Promise<{ deleted_ioc_id: number }> {
  return request(`/api/iocs/${iocId}`, { method: "DELETE" });
}

// -- downloads ---------------------------------------------------------------

/** Download a backend file response via blob + object URL. */
async function download(path: string, fallbackName: string): Promise<void> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      cache: "no-store",
      headers: authHeaders(),
    });
  } catch {
    throw new ApiError(0, "Backend unreachable");
  }
  if (!res.ok) {
    if (res.status === 401) notifyUnauthorized(path);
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
  caseId?: number;
  type?: string;
  search?: string;
  flagged?: boolean;
  bookmarked?: boolean;
}

/** Export artifacts as CSV/JSON, respecting the explorer filters. */
export function exportArtifacts(
  format: "csv" | "json",
  query: ExportQuery,
): Promise<void> {
  const params = new URLSearchParams({ format });
  if (query.caseId != null) params.set("case_id", String(query.caseId));
  if (query.type) params.set("type", query.type);
  if (query.search) params.set("search", query.search);
  if (query.flagged) params.set("flagged", "true");
  if (query.bookmarked) params.set("bookmarked", "true");
  return download(`/api/export?${params.toString()}`, `artifacts.${format}`);
}

/** Download the PDF investigation report for a case. */
export function downloadReport(caseId?: number): Promise<void> {
  const params = new URLSearchParams();
  if (caseId != null) params.set("case_id", String(caseId));
  const qs = params.toString();
  return download(`/api/report${qs ? `?${qs}` : ""}`, "artifact-report.pdf");
}
