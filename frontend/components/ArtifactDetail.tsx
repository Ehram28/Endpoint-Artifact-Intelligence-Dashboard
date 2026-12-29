"use client";

/**
 * Modal with the full record for one artifact: flags + ATT&CK
 * techniques, IOC matches, analyst note editor, bookmark toggle,
 * and the structured detail fields.
 */

import { useEffect, useState } from "react";
import { updateArtifact, type Artifact } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import {
  DetailFields,
  FlagBadge,
  FlagReasons,
  IocBadge,
  StarButton,
  TechniqueChips,
  TypeBadge,
} from "./ui";

export default function ArtifactDetail({
  artifact: initialArtifact,
  canMutate,
  onClose,
  onUpdated,
}: {
  artifact: Artifact;
  canMutate: boolean;
  onClose: () => void;
  onUpdated: (artifact: Artifact) => void;
}) {
  const [artifact, setArtifact] = useState(initialArtifact);
  const [note, setNote] = useState(initialArtifact.note);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const applyUpdate = async (patch: { note?: string; bookmarked?: boolean }) => {
    if (artifact.id == null) return;
    setSaving(true);
    setError(null);
    try {
      const updated = await updateArtifact(artifact.id, patch);
      setArtifact(updated);
      setNote(updated.note);
      onUpdated(updated);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Update failed");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/70 p-4 sm:p-8"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Artifact detail"
    >
      <div
        className="w-full max-w-2xl rounded-lg border border-line bg-panel shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b border-line px-5 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <TypeBadge type={artifact.source_type} />
              {artifact.flagged && (
                <FlagBadge count={artifact.flag_reasons.length} />
              )}
              <IocBadge artifact={artifact} />
              <TechniqueChips artifact={artifact} />
              <span className="font-mono text-xs text-faint">
                #{artifact.id ?? "—"}
              </span>
              <StarButton
                bookmarked={artifact.bookmarked}
                disabled={!canMutate}
                onToggle={() =>
                  void applyUpdate({ bookmarked: !artifact.bookmarked })
                }
              />
            </div>
            <h2 className="mt-2 text-base font-semibold break-words text-fg">
              {artifact.title}
            </h2>
            <p className="mt-1 font-mono text-xs text-muted">
              {formatDateTime(artifact.timestamp)}
              {artifact.source_file && (
                <>
                  {"  ·  "}
                  <span className="break-all">{artifact.source_file}</span>
                </>
              )}
            </p>
            <FlagReasons artifact={artifact} />
            {artifact.attack_techniques.length > 0 && (
              <ul className="mt-2 space-y-0.5">
                {artifact.attack_techniques.map((technique) => (
                  <li key={technique.id} className="text-xs text-muted">
                    <span className="font-mono text-accent">{technique.id}</span>{" "}
                    {technique.name}{" "}
                    <span className="text-faint">({technique.tactic})</span>
                  </li>
                ))}
              </ul>
            )}
            {artifact.ioc_matches.length > 0 && (
              <ul className="mt-2 space-y-0.5">
                {artifact.ioc_matches.map((match) => (
                  <li key={match.id} className="text-xs text-warn">
                    IOC {match.type}:{" "}
                    <span className="font-mono break-all">{match.value}</span>
                    {match.label && (
                      <span className="text-muted"> — {match.label}</span>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close detail"
            className="shrink-0 rounded border border-line px-2 py-1 font-mono text-sm text-muted transition-colors hover:border-accent/50 hover:text-fg"
          >
            ✕
          </button>
        </div>

        <div className="max-h-[65vh] overflow-y-auto px-5 py-3">
          {/* Analyst note */}
          <div className="border-b border-line/60 pb-4">
            <label
              htmlFor="artifact-note"
              className="text-xs font-medium tracking-wide text-muted uppercase"
            >
              Analyst note
            </label>
            <textarea
              id="artifact-note"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              rows={3}
              placeholder={
                canMutate
                  ? "Add investigation notes for this artifact…"
                  : "No analyst note. Log in as an analyst to add one."
              }
              readOnly={!canMutate}
              className="mt-1.5 w-full rounded border border-line bg-ink px-3 py-2 text-sm text-fg placeholder:text-faint focus:border-accent/60 focus:outline-none"
            />
            <div className="mt-2 flex items-center gap-3">
              {canMutate && (
              <button
                type="button"
                disabled={saving || note === artifact.note}
                onClick={() => void applyUpdate({ note })}
                className="rounded border border-accent-dim bg-accent-dim/30 px-3 py-1.5 text-sm font-medium text-accent transition-colors hover:bg-accent-dim/50 disabled:cursor-not-allowed disabled:opacity-40"
              >
                {saving ? "Saving…" : "Save note"}
              </button>
              )}
              {artifact.bookmarked && (
                <span className="text-xs text-warn">Bookmarked</span>
              )}
              {error && <span className="text-xs text-danger">{error}</span>}
            </div>
          </div>

          <DetailFields details={artifact.details} />
        </div>
      </div>
    </div>
  );
}
