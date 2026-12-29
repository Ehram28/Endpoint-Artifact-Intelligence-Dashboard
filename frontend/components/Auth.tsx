"use client";

/** Login view, admin user management and change-password dialog. */

import { useCallback, useEffect, useState } from "react";
import {
  changePassword,
  createUser,
  deleteUser,
  fetchUsers,
  login,
  updateUser,
  type AuthUser,
  type Role,
} from "@/lib/api";
import type { ActionResult } from "./Header";

const ROLES: Role[] = ["viewer", "analyst", "admin"];
const inputClass =
  "mt-1 w-full rounded border border-line bg-ink px-3 py-2 text-sm text-fg placeholder:text-faint focus:border-accent/60 focus:outline-none";
const primaryButton =
  "rounded border border-accent-dim bg-accent-dim/30 px-3.5 py-1.5 text-sm font-medium text-accent transition-colors hover:bg-accent-dim/50 disabled:cursor-not-allowed disabled:opacity-40";
const secondaryButton =
  "rounded border border-line bg-panel2 px-3.5 py-1.5 text-sm font-medium text-fg transition-colors hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-40";

export function LoginView({
  demoMode,
  onLoggedIn,
  onCancel,
}: {
  demoMode: boolean;
  onLoggedIn: () => Promise<void>;
  onCancel?: () => void;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    if (!username.trim() || !password) return;
    setBusy(true);
    setError(null);
    try {
      await login(username.trim(), password);
      await onLoggedIn();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Login failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto mt-10 w-full max-w-md rounded-lg border border-line bg-panel px-6 py-8 shadow-2xl">
      <div className="flex items-center gap-3">
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
          className="h-8 w-8 text-accent"
          aria-hidden
        >
          <rect x="4" y="11" width="16" height="10" rx="2" />
          <path d="M8 11V7a4 4 0 0 1 8 0v4" />
          <circle cx="12" cy="16" r="1" fill="currentColor" />
        </svg>
        <div>
          <h2 className="text-lg font-semibold text-fg">Investigator login</h2>
          <p className="text-sm text-muted">
            {demoMode
              ? "Log in as an analyst or admin to make changes."
              : "Authentication is required to access this dashboard."}
          </p>
        </div>
      </div>

      <form
        className="mt-6"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <label className="block text-sm text-muted">
          Username
          <input
            type="text"
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoFocus
            className={inputClass}
          />
        </label>
        <label className="mt-4 block text-sm text-muted">
          Password
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className={inputClass}
          />
        </label>
        {error && (
          <p
            role="alert"
            className="mt-4 rounded border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
          >
            {error}
          </p>
        )}
        <div className="mt-6 flex flex-wrap gap-2.5">
          <button
            type="submit"
            disabled={busy || !username.trim() || !password}
            className={primaryButton}
          >
            {busy ? "Logging in…" : "Log in"}
          </button>
          {onCancel && (
            <button type="button" onClick={onCancel} className={secondaryButton}>
              Back to read-only demo
            </button>
          )}
        </div>
      </form>
    </div>
  );
}

export function ChangePasswordDialog({
  onClose,
  onNotice,
}: {
  onClose: () => void;
  onNotice: (result: ActionResult) => void;
}) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    if (newPassword !== confirmPassword) {
      setError("New passwords do not match.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await changePassword(currentPassword, newPassword);
      onNotice({
        kind: "success",
        text: "Password changed. Other sessions have been signed out.",
      });
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Password change failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 p-4 sm:p-8"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Change password"
    >
      <div
        className="w-full max-w-md rounded-lg border border-line bg-panel px-5 py-4 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <h2 className="text-base font-semibold text-fg">Change password</h2>
        <p className="mt-1 text-sm text-muted">
          Minimum 12 characters. Your current session stays signed in; other
          sessions are revoked.
        </p>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <label className="mt-4 block text-sm text-muted">
            Current password
            <input
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              autoFocus
              className={inputClass}
            />
          </label>
          <label className="mt-3 block text-sm text-muted">
            New password
            <input
              type="password"
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="mt-3 block text-sm text-muted">
            Confirm new password
            <input
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className={inputClass}
            />
          </label>
          {error && (
            <p role="alert" className="mt-3 text-sm text-danger">
              {error}
            </p>
          )}
          <div className="mt-5 flex justify-end gap-2.5">
            <button type="button" onClick={onClose} className={secondaryButton}>
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy || !currentPassword || !newPassword}
              className={primaryButton}
            >
              {busy ? "Changing…" : "Change password"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function UsersPanel({
  currentUser,
  onNotice,
}: {
  currentUser: AuthUser;
  onNotice: (result: ActionResult) => void;
}) {
  const [users, setUsers] = useState<AuthUser[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [resetPasswords, setResetPasswords] = useState<Record<number, string>>(
    {},
  );

  const load = useCallback(async () => {
    try {
      const result = await fetchUsers();
      setUsers(result.items);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const run = async (action: () => Promise<string>) => {
    setBusy(true);
    try {
      const text = await action();
      onNotice({ kind: "success", text });
      await load();
    } catch (e) {
      onNotice({
        kind: "error",
        text: e instanceof Error ? e.message : "User update failed",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid gap-5 lg:grid-cols-5">
      <section className="rounded-lg border border-line bg-panel px-5 py-4 lg:col-span-3">
        <h2 className="text-sm font-semibold tracking-wide text-fg uppercase">
          Users and roles
        </h2>
        <p className="mt-1.5 text-xs text-muted">
          Admins manage users. Analysts can change cases, evidence, notes and
          IOCs. Viewers are read-only but can export reports.
        </p>
        {error ? (
          <p className="mt-4 rounded border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger">
            Could not load users: {error}
          </p>
        ) : users === null ? (
          <p className="mt-4 font-mono text-sm text-muted">Loading users…</p>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="w-full min-w-[680px] text-left text-sm">
              <thead>
                <tr className="border-b border-line font-mono text-[11px] tracking-wider text-faint uppercase">
                  <th className="py-2 pe-3 font-medium">Username</th>
                  <th className="py-2 pe-3 font-medium">Role</th>
                  <th className="py-2 pe-3 font-medium">Status</th>
                  <th className="py-2 pe-3 font-medium">Reset password</th>
                  <th className="py-2 font-medium" aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {users.map((user) => {
                  const isSelf = user.id === currentUser.id;
                  return (
                    <tr key={user.id} className="border-b border-line/50 last:border-0">
                      <td className="py-2.5 pe-3 font-medium text-fg">
                        {user.username}
                        {isSelf && (
                          <span className="ms-2 font-mono text-[11px] text-faint">
                            you
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 pe-3">
                        <select
                          value={user.role}
                          disabled={busy || isSelf}
                          onChange={(e) =>
                            void run(async () => {
                              await updateUser(user.id, {
                                role: e.target.value as Role,
                              });
                              return `${user.username} is now ${e.target.value}.`;
                            })
                          }
                          className="rounded border border-line bg-ink px-2 py-1.5 text-sm text-fg disabled:opacity-40"
                          aria-label={`Role for ${user.username}`}
                        >
                          {ROLES.map((r) => (
                            <option key={r} value={r}>
                              {r}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="py-2.5 pe-3">
                        <button
                          type="button"
                          disabled={busy || isSelf}
                          onClick={() =>
                            void run(async () => {
                              await updateUser(user.id, {
                                is_active: !user.is_active,
                              });
                              return `${user.username} ${user.is_active ? "deactivated" : "activated"}.`;
                            })
                          }
                          className="rounded border border-line px-2 py-1 text-xs font-medium text-fg disabled:opacity-40"
                        >
                          {user.is_active ? "Active" : "Inactive"}
                        </button>
                      </td>
                      <td className="py-2.5 pe-3">
                        <div className="flex gap-1.5">
                          <input
                            type="password"
                            autoComplete="new-password"
                            value={resetPasswords[user.id] ?? ""}
                            onChange={(e) =>
                              setResetPasswords((prev) => ({
                                ...prev,
                                [user.id]: e.target.value,
                              }))
                            }
                            placeholder={isSelf ? "Use Change password" : "New password"}
                            disabled={isSelf}
                            className="w-36 rounded border border-line bg-ink px-2 py-1.5 text-sm text-fg placeholder:text-faint"
                            aria-label={`Reset password for ${user.username}`}
                          />
                          <button
                            type="button"
                            disabled={busy || isSelf || !(resetPasswords[user.id] ?? "")}
                            onClick={() =>
                              void run(async () => {
                                await updateUser(user.id, {
                                  password: resetPasswords[user.id],
                                });
                                setResetPasswords((prev) => ({
                                  ...prev,
                                  [user.id]: "",
                                }));
                                return `Password reset for ${user.username}; their sessions were revoked.`;
                              })
                            }
                            className="rounded border border-line px-2 py-1 text-xs font-medium text-fg disabled:opacity-40"
                          >
                            Reset
                          </button>
                        </div>
                      </td>
                      <td className="py-2.5 text-right">
                        <button
                          type="button"
                          disabled={busy || isSelf}
                          onClick={() => {
                            if (
                              window.confirm(
                                `Delete user ${user.username}? This cannot be undone.`,
                              )
                            ) {
                              void run(async () => {
                                await deleteUser(user.id);
                                return `User ${user.username} deleted.`;
                              });
                            }
                          }}
                          className="rounded border border-line px-2 py-1 text-xs font-medium text-muted hover:border-danger/50 hover:text-danger disabled:opacity-40"
                        >
                          Delete
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="rounded-lg border border-line bg-panel px-5 py-4 lg:col-span-2">
        <h2 className="text-sm font-semibold tracking-wide text-fg uppercase">
          Create user
        </h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void run(async () => {
              const created = await createUser({
                username: username.trim(),
                password,
                role,
              });
              setUsername("");
              setPassword("");
              setRole("viewer");
              return `User ${created.username} created as ${created.role}.`;
            });
          }}
        >
          <label className="mt-3 block text-sm text-muted">
            Username
            <input
              type="text"
              autoComplete="off"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="mt-3 block text-sm text-muted">
            Temporary password
            <input
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className={inputClass}
            />
            <span className="mt-1 block text-xs text-faint">
              Minimum 12 characters. Ask the user to change it after login.
            </span>
          </label>
          <label className="mt-3 block text-sm text-muted">
            Role
            <select
              value={role}
              onChange={(e) => setRole(e.target.value as Role)}
              className={inputClass}
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </label>
          <button
            type="submit"
            disabled={busy || !username.trim() || !password}
            className={`${primaryButton} mt-4`}
          >
            Create user
          </button>
        </form>
      </section>
    </div>
  );
}
