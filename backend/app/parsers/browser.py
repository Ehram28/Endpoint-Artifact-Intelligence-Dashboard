"""Chrome / Edge browser history parser.

The History file is a SQLite database that the browser keeps locked, so
it is always copied to a temp file before reading.
"""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from ..common import chrome_time_to_datetime, isoformat_utc
from ..models import ArtifactRecord

# File-sharing / paste sites that commonly appear in exfiltration cases.
FLAGGED_DOMAINS = {
    "mega" + ".nz",
    "wetransfer" + ".com",
    "sendspace" + ".com",
    "file" + ".io",
    "mediafire" + ".com",
    "gofile" + ".io",
    "filebin" + ".net",
    "catbox" + ".moe",
    "temp" + ".sh",
    "pastebin" + ".com",
    "paste" + ".ee",
    "hastebin" + ".com",
    "0x0" + ".st",
}


class BrowserError(ValueError):
    """Raised when a file is not a readable Chrome/Edge History database."""


def flagged_domain_for(url: str) -> str | None:
    """Return the matched flagged domain for *url*, if any."""
    host = (urlparse(url).hostname or "").lower()
    for domain in FLAGGED_DOMAINS:
        if host == domain or host.endswith("." + domain):
            return domain
    return None


def parse_browser_history(path: str | Path) -> list[ArtifactRecord]:
    """Parse a Chrome/Edge History SQLite file into artifact records."""
    path = Path(path)
    with tempfile.TemporaryDirectory() as tmp:
        copy_path = Path(tmp) / "History.copy"
        try:
            shutil.copyfile(path, copy_path)
        except OSError as exc:
            raise BrowserError(f"{path.name}: could not copy history file ({exc})") from exc

        try:
            conn = sqlite3.connect(f"file:{copy_path}?mode=ro", uri=True)
            try:
                rows = conn.execute(
                    """
                    SELECT url, title, visit_count, last_visit_time
                    FROM urls
                    WHERE last_visit_time > 0
                    ORDER BY last_visit_time
                    """
                ).fetchall()
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise BrowserError(
                f"{path.name}: not a Chrome/Edge History database ({exc})"
            ) from exc

    records: list[ArtifactRecord] = []
    for url, title, visit_count, last_visit_time in rows:
        visited_at = chrome_time_to_datetime(last_visit_time)
        if visited_at is None:
            continue
        domain = (urlparse(url).hostname or "").lower()
        record = ArtifactRecord(
            source_type="browser",
            timestamp=visited_at,
            title=f"Visited {title or url}",
            details={
                "url": url,
                "page_title": title,
                "domain": domain,
                "visit_count": visit_count,
                "last_visit_time": isoformat_utc(visited_at),
            },
            source_file=str(path),
        )
        matched = flagged_domain_for(url)
        if matched:
            record.add_flag(
                f"Visit to {matched}, a file-sharing/paste site often used "
                "for data exfiltration"
            )
        records.append(record)
    return records
