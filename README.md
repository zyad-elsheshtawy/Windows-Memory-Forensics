# Digital Forensics Investigation — Image B (`imageB.elf`)

- **Live Interactive Presentation (72 Slides):** https://zyad-elsheshtawy.github.io/Windows-Memory-Forensics-ImageB/
- **Examiner / Team Lead:** Zyad Mohamed Elsheshtawy
- **Evidence Image (Read-Only):** `05_Evidence_And_Tools\imageB.elf` (`3,498,973,628` bytes)
- **Verified SHA-256:** `5da145c5ddb9d264d73c20136fcfa0713518fe84f333f8fd6a61c3e45dff57fc`
- **Target System:** Windows 10 x64 Build 19041 (`10.0.19044.1288`) | Host: `DESKTOP-64NDEB7` | Account: `Farah` | Capture Time: `2026-12-17 03:27:28 UTC`
- **Primary Tool:** Volatility 3 Framework `2.28.0`

---

## Directory Layout

1. **`01_Reports/`**
   - `ImageB_Answer_Sheet_Completed.pdf` / `.docx` — Main 34-page 6-member team forensic report.
   - `ExportCsv_Execution_DeepDive_Report.pdf` / `.docx` — Standalone 8-page deep-dive report proving non-execution of PowerShell Line 9 (`Export-Csv C:\ops_b\procs_b.csv`).
   - `ImageB_Team_Report_Zyad.pdf` / `.html` — Team presentation HTML & PDF edition.
   - `study_notes.docx` — Separate Arabic study & discussion notes.

2. **`02_Screenshots/`**
   - `Main_Report_Figs_01-23/` — All 23 cropped & red-box annotated screenshots for the main report.
   - `ExportCsv_DeepDive_Figs_01-07/annotated/` & `raw/` — All 7 cropped/annotated and raw screenshots for the `Export-Csv` deep-dive report.

3. **`03_Scripts/`**
   - All 8 reproducible Python verification scripts (updated with portable relative paths so they run from any machine).

4. **`04_Extracted_Artifacts/`**
   - `dumped_files/` — Recovered `notes_b.txt`, `ConsoleHost_history.txt`, `PS_Operational.evtx`, and `VBoxTray.exe` (`pid.5356.dmp`).
   - `notepad_mem/` — `notepad.exe` (`pid.256.dmp`).
   - `outputs/` — Volatility 3 text outputs (`bam_raw.txt`, `cmdscan.txt`, `memmap_*.txt`, `vadinfo_*.txt`).
   - `deep_verify_data/` — Supporting `powershell.exe` (`pid.1376.dmp`), `conhost.exe` (`pid.3640.dmp`), `Windows PowerShell.evtx`, `WMI-Activity/Operational.evtx`, and text outputs.

5. **`05_Evidence_And_Tools/`**
   - `imageB.elf` (read-only evidence image) & `imageB.zip` (original archive).
   - `volatility3/` (local Volatility 3 repository).
   - `backups/` (earlier backup HTML copy).
