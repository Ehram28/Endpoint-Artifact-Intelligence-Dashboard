# Real Evidence Test Guide — Endpoint Artifact Intelligence Dashboard

Goal: test the parsers against real Windows artifact files from your own machine.
All files below are copies — nothing on your system is modified. Work on copies only.

## 1. Collect evidence files (Windows, your own PC)

Create a folder `C:\Users\nawzi\Desktop\evidence-test\` and copy into it:

| Artifact | Where it lives | Notes |
|---|---|---|
| Prefetch `.pf` | `C:\Windows\Prefetch\*.pf` | Pick 3–5 files. Needs admin to open the folder. These are MAM-compressed on Win10/11 — the real decompression test. |
| Jump Lists | `%AppData%\Microsoft\Windows\Recent\AutomaticDestinations\*.automaticDestinations-ms` | Pick 2–3 largest files. |
| LNK / Recent | `%AppData%\Microsoft\Windows\Recent\*.lnk` | Pick 3–5. |
| Recycle Bin `$I` | `C:\$Recycle.Bin\<your SID>\$I*` | Hidden system folder; enable "show hidden + protected OS files" or use PowerShell below. Only exists if you have deleted files recently. |
| Browser History | `%LocalAppData%\Google\Chrome\User Data\Default\History` | Close Chrome first (file is locked while Chrome runs), then copy. Copy as `History` with no extension. |
| Event Log | Event Viewer → Windows Logs → Security → Save All Events As… `security.evtx` | Or PowerShell: `wevtutil epl Security C:\Users\nawzi\Desktop\evidence-test\security.evtx` (admin). |
| NTUSER.DAT | `C:\Users\nawzi\NTUSER.DAT` | Locked while you are logged in. Easiest real test: use your Ubuntu VM's Windows… no — instead create a second local user, log in once, log out, then copy that user's NTUSER.DAT as admin. Or skip for now; UserAssist/ShellBags wait. |
| Amcache.hve | `C:\Windows\AppCompat\Programs\Amcache.hve` | Locked while Windows runs. Copy via admin PowerShell may fail; if it fails, note it and move on. |
| SYSTEM hive | `C:\Windows\System32\config\SYSTEM` | Locked. Same note as Amcache — skip if copy fails (ShimCache + USB history wait for a VM image). |

PowerShell copy examples (run as Administrator where needed):

```powershell
mkdir C:\Users\nawzi\Desktop\evidence-test
Copy-Item C:\Windows\Prefetch\*.pf C:\Users\nawzi\Desktop\evidence-test\ -ErrorAction SilentlyContinue
Copy-Item "$env:AppData\Microsoft\Windows\Recent\AutomaticDestinations\*.automaticDestinations-ms" C:\Users\nawzi\Desktop\evidence-test\
Copy-Item "$env:AppData\Microsoft\Windows\Recent\*.lnk" C:\Users\nawzi\Desktop\evidence-test\
```

## 2. Ingest and check

1. Start backend (`uvicorn app.main:app --port 8000`) and frontend (`npm run dev`).
2. In the dashboard, use **Upload evidence** and select the copied files (multi-select works).
3. For each file type, check:
   - Did it ingest without errors? Note the inserted/error counts from the notice.
   - Do timestamps look right (compare one Prefetch last-run time with the file's modified time)?
   - Do paths/titles read sensibly (no garbled text, no `?` everywhere)?
4. Export the PDF report and eyeball it once.

## 3. Report back

Send Remy: which file types worked, which errored (screenshot or the error text),
and roughly how many artifacts each produced. Anything that breaks gets fixed —
that is the point of the test. Do NOT send the evidence files themselves unless
you are comfortable; error messages and counts are enough.

## Safety notes

- Only copy files; never move/delete originals in `C:\Windows` or profile folders.
- Your real browser history and event logs contain personal data — they stay on
  your machine; the dashboard stores them in its local SQLite DB only.
- When done, you can delete `evidence-test` and the dashboard DB
  (`backend\data\`) to wipe the test data.
