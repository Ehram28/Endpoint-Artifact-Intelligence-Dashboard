"use client";

/** Modal with the full record for one artifact. */

import { useEffect } from "react";
import type { Artifact } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { DetailFields, FlagBadge, FlagReasons, TypeBadge } from "./ui";

export default function ArtifactDetail({
  artifact,
  onClose,
}: {
  artifact: Artifact;
  onClose: () => void;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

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
              <span className="font-mono text-xs text-faint">
                #{artifact.id ?? "—"}
              </span>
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
          <DetailFields details={artifact.details} />
        </div>
      </div>
    </div>
  );
}
