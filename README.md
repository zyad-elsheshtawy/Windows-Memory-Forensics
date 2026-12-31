<div align="center">

<!-- Custom Local Animated Cyber-Forensics Hero Banner (100% GitHub-hosted, zero external outages) -->
<a href="https://zyad-elsheshtawy.github.io/Windows-Memory-Forensics/01_Reports/ImageB_Team_Report_Zyad.html">
  <img src="assets/hero-banner.svg" width="100%" alt="Windows 10 Memory Forensics — Image B Hero Banner"/>
</a>

<br/><br/>

<!-- Custom Local Neon CTA Buttons -->
<p>
  <a href="https://zyad-elsheshtawy.github.io/Windows-Memory-Forensics/01_Reports/ImageB_Team_Report_Zyad.html">
    <img src="assets/btn-live-deck.svg" height="52" alt="Launch Live 72-Slide Presentation"/>
  </a>
  &nbsp;&nbsp;
  <a href="01_Reports/ImageB_Team_Report_Zyad.pdf">
    <img src="assets/btn-team-pdf.svg" height="52" alt="Open 72-Page Team Report PDF"/>
  </a>
  &nbsp;&nbsp;
  <a href="01_Reports/Deep_Investigation_About_commandline%28Not_Excuted%29.pdf">
    <img src="assets/btn-deepdive-pdf.svg" height="52" alt="Open 8-Page Export-Csv Deep-Dive PDF"/>
  </a>
</p>

<!-- Custom Local Glassmorphism KPI Cards -->
<img src="assets/kpi-cards.svg" width="100%" alt="Key Forensic Findings KPI Cards"/>

</div>

---

## 🎯 Executive Investigation Summary

> [!IMPORTANT]
> **Forensic Chain & Rigor:** `imageB.elf` (`3,498,973,628` bytes; SHA-256 `5da145c5ddb9d264d73c20136fcfa0713518fe84f333f8fd6a61c3e45dff57fc`) remained strictly read-only throughout the entire investigation. Every virtual address, MFT record number, USN journal entry, hex dump, and terminal screenshot was captured live using **Volatility 3 Framework `2.28.0`** and **8 standalone evidence-computed Python scripts** with zero simulated outputs.

| Investigation Parameter | Verified Finding (`Seen`) |
| :--- | :--- |
| **Evidence Archive (`imageB.zip`)** | [Download `imageB.zip` (1.44 GB — GitHub Releases `v1.0-evidence`)](https://github.com/zyad-elsheshtawy/Windows-Memory-Forensics/releases/download/v1.0-evidence/imageB.zip) \| Contains `imageB.elf` (SHA-256 verified) |
| **Target OS & Build** | Windows 10 x64 Free/Retail Build `19041` (`10.0.19044.1288`, 21H2) |
| **Host / Account / Timezone** | `DESKTOP-64NDEB7` \| Account: `Farah` \| Timezone: PST (`UTC-8`) |
| **Memory Snapshot Time** | `2026-12-17 03:27:28 UTC` *(following `-10h` boot clock sync by `VBoxService.exe PID 1412` at `03:20:20.188 UTC`)* |
| **PowerShell Line 9 (`Export-Csv`)** | **NOT EXECUTED** (`Inferred — Very High Confidence`, backed by **11 independent `Seen` proofs**) |
| **Unsaved Notepad Memory** | UTF-16LE `"Vault key : Blue_Harbor_9026"` & `"*Untitled - Notepad"` in PID `256` private RW heap (`0` ASCII hits) |
| **Data Exfiltration Verdict** | **`Cannot prove`** — `0` transfer traces in `netscan`/DNS/Edge/USB/BITS, but VBox Shared Clipboard/DnD & Mail app BAM (`03:23:40`) were active |

---

## ⏱️ Correlated Session Timeline (`2026-12-17 UTC`)

<div align="center">
  <img src="assets/timeline-strip.svg" width="100%" alt="Correlated Forensic Session Timeline"/>
</div>

---

## 🗺️ Reconstructed Process Tree & Artifact Flow

```mermaid
flowchart TD
    EXP["🖥️ explorer.exe (PID 3984)<br/>Account: Farah | Interactive Desktop"]

    CMD1["⌨️ cmd.exe (PID 2872)<br/>Medium Integrity | 03:20:53 UTC<br/>9 commands (4 recovered in VBoxTray)"]
    PAINT["🎨 mspaint.exe (PID 4924)<br/>Medium Integrity | 03:23:30 UTC<br/>1152×625 24bpp Canvas = 100% White"]
    OPS["📁 C:\\ops_b (MFT #117622)<br/>Created 03:21:46 | Modified 03:22:22<br/>notes_b.txt (66B, MFT #123079)<br/>❌ payroll_b.xlsx NOT FOUND"]

    PS["⚡ powershell.exe (PID 1376)<br/>High Integrity | 03:25:20 UTC<br/>Paste @ 03:25:29 (System.Windows.Forms)<br/>L1–L8 Executed | L9 Export-Csv NOT Run"]
    CON["🪟 conhost.exe (PID 3640)<br/>Live Cursor = (X=45, Y=15)<br/>Blinking right after -NoTypeInformation"]
    NOTE["📝 notepad.exe (PID 256)<br/>High Integrity | 03:25:30 UTC<br/>CASE_ID = CASE-B-2084<br/>*Untitled - Notepad (Unsaved UTF-16LE)<br/>🔑 'Vault key : Blue_Harbor_9026'"]
    CMD2["⏱️ cmd.exe (PID 2840)<br/>High Integrity | 03:25:30 → 03:25:35 UTC<br/>5-second lifetime (Stop-Process)"]

    VBOX["📋 VBoxTray.exe (PID 5356)<br/>Shared Clipboard & DnD Active<br/>PS Block ends 6e 00 00 00 (NO CR/LF)"]

    EXP --> CMD1
    EXP --> PS
    CMD1 --> PAINT
    CMD1 -.-> OPS
    PS --> NOTE
    PS --> CMD2
    PS --- CON
    VBOX -.->|"Pasted L1–L9 (no Enter on L9)"| PS
    VBOX -.->|"4 of 9 cmd commands"| CMD1

    style EXP fill:#0E1D3F,color:#F5C445,stroke:#F5C445,stroke-width:2px
    style PS fill:#1D4ED8,color:#FFFFFF,stroke:#7DD3FC,stroke-width:2px
    style NOTE fill:#6D28D9,color:#FFFFFF,stroke:#F5C445,stroke-width:2px
    style CMD1 fill:#C2410C,color:#FFFFFF,stroke:#FDBA74,stroke-width:2px
    style PAINT fill:#B91C1C,color:#FFFFFF,stroke:#FCA5A5,stroke-width:2px
    style CON fill:#15803D,color:#FFFFFF,stroke:#86EFAC,stroke-width:2px
    style VBOX fill:#1E293B,color:#F5C445,stroke:#38BDF8,stroke-width:2px
    style OPS fill:#172554,color:#E2E8F0,stroke:#60A5FA,stroke-width:2px
    style CMD2 fill:#334155,color:#F8FAFC,stroke:#94A3B8,stroke-width:2px
```

---

## 🔬 11-Layer Forensic Proof: Why PowerShell Line 9 (`Export-Csv`) Never Executed

> [!CAUTION]
> **Target Command:** `Get-CimInstance Win32_Process | Select-Object Name,ProcessId,ParentProcessId,CommandLine | Export-Csv C:\ops_b\procs_b.csv -NoTypeInformation`
> **Conclusion:** Pasted from the host without a trailing CR/LF and left unsubmitted on the live PowerShell prompt at snapshot time (`03:27:28 UTC`). Full 8-page standalone report: [`Deep_Investigation_About_commandline(Not_Excuted).pdf`](01_Reports/Deep_Investigation_About_commandline%28Not_Excuted%29.pdf).

| # | Windows Subsystem | Direct Observed Artifact (`Seen`) | Figure |
| :-: | :--- | :--- | :---: |
| **1** | **Console ScreenBuffer** | `conhost.exe (3640)` `ScreenBuffer_0` (`0x25c44078950`) displays Line 9 wrapped across Rows 14–15 with no output, no error, and no new prompt. | [Fig 1](02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig01_PowerShell_Console.png) |
| **2** | **VBoxTray Clipboard** | Both UTF-16LE heap copies (`0x164fa8826c0` 756B & `0x164fa891f00` 740B) have `0d 00 0a 00` on L1–L8, but end at `6e 00 ('n') + 00 00` (**NO CR/LF**). | [Fig 2](02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig02_VBoxTray_Clipboard_NoCRLF.png) |
| **3** | **Live Hardware Cursor** | `conhost.exe` `TextBuffer._cursor` (`0x25c440acbf0`): **`X = 45 (0x002d), Y = 15 (0x000f), _fIsVisible = 1, _fIsOn = 1`** — exact match to `len(Row 15) = 45`! | [Fig 3](02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig03_Conhost_Live_Cursor.png) |
| **4** | **PowerShell DLL Timeline** | `System.Windows.Forms.ni.dll` & `Drawing` loaded `03:25:29 UTC` (exact Paste second); final DLLs `03:25:30`; **0 DLLs loaded for remaining 1m 58s**. | [Fig 4](02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig04_PS1376_DLLs_NoCimCmdlets.png) |
| **5** | **Missing `CimCmdlets` & `mi.dll`** | `Microsoft.Management.Infrastructure.CimCmdlets.dll` & native `mi.dll` (auto-loaded by `Get-CimInstance`) have **0 hits** in `dlllist`, `vadinfo`, heap & `filescan`. | [Fig 4](02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig04_PS1376_DLLs_NoCimCmdlets.png) / [5](02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig05_PS1376_Heap_PSReadLine.png) |
| **6** | **PSReadLine ANSI Render Buffer** | 12 progressive syntax-highlight strings (`-NoTypeI` → `-NoTypeInformati`) in PID `1376` private RW heap; **0** errors; **0** CSV header hits. | [Fig 5](02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig05_PS1376_Heap_PSReadLine.png) |
| **7** | **`ConsoleHost_history.txt`** | Dumped `0xc385d437e970` ends at **L8 (`Start-Sleep -Seconds 3`)**; Line 9 `Export-Csv` is absent. | [Fig 6](02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig06_USN_MFT_History_Control.png) |
| **8** | **NTFS USN Journal Replay** | Exactly **8** `DATA_EXTEND\|CLOSE` writes (`03:25:29.400 → 03:25:35.779`, `+5.057s` gap L6→L7); **4,134** USN records cover through **`03:27:28.948 UTC`** with **0 `procs_b`** creates/deletes! | [Fig 6](02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig06_USN_MFT_History_Control.png) |
| **9** | **MFT + Positive Control** | `C:\ops_b` (`MFT #117622`) unmodified after `03:22:22.804`; prior Nov 30 run `C:\dfir\processes.csv` (`MFT #87126`) **DOES** leave both MFT & history records! | [Fig 6](02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig06_USN_MFT_History_Control.png) |
| **10** | **Full 3.5 GB RAM Raw Scan** | `procs_b` ASCII = `0`; UTF-16LE near `FILE0`/`INDX` = `0`; `"Name","ProcessId"` CSV header = `0`; `#TYPE CimInstance` = `0`. | [Fig 6](02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig06_USN_MFT_History_Control.png) |
| **11** | **CLR ThreadPool & EVTX** | `0` threads created in PID `1376` after `03:25:26`; 3 CLR threads retired on 20s idle timeout (`03:25:55` & `03:25:58`); EVTX stopped at `03:25:25.356`. | [Fig 7](02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig07_PS1376_Threads_EVTX.png) |

---

## 📸 Live Evidence Screenshot Showcase (Real `cmd.exe` Captures)

<table>
  <tr>
    <td width="50%" align="center">
      <b>🎯 Live Hardware Cursor <code>(X=45, Y=15)</code></b><br/><br/>
      <img src="02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig03_Conhost_Live_Cursor.png" width="100%" alt="conhost live cursor X=45 Y=15"/>
    </td>
    <td width="50%" align="center">
      <b>⚡ NTFS USN 8-Write Replay & Positive Control</b><br/><br/>
      <img src="02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig06_USN_MFT_History_Control.png" width="100%" alt="NTFS USN Journal 8 writes and MFT positive control"/>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <b>🧩 Missing <code>CimCmdlets</code> & <code>mi.dll</code> + Paste Time</b><br/><br/>
      <img src="02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig04_PS1376_DLLs_NoCimCmdlets.png" width="100%" alt="PowerShell DLLs and VADs missing CimCmdlets"/>
    </td>
    <td width="50%" align="center">
      <b>🔑 Unsaved Notepad Heap — <code>Vault key</code></b><br/><br/>
      <img src="02_Screenshots/Main_Report_Figs_01-23/Fig21_Notepad_Heap_VaultKey.png" width="100%" alt="Notepad unsaved UTF-16LE heap recovery"/>
    </td>
  </tr>
</table>

<details>
<summary>🖼️ <b>View 4 Additional Evidence Captures (VBoxTray Clipboard, PSReadLine ANSI Heap, CLR Threads/EVTX, Paint Canvas)</b></summary>
<br/>
<table>
  <tr>
    <td width="50%" align="center">
      <b>📋 VBoxTray Clipboard — Missing CR/LF (<code>6e 00 00 00</code>)</b><br/><br/>
      <img src="02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig02_VBoxTray_Clipboard_NoCRLF.png" width="100%" alt="VBoxTray clipboard no CRLF"/>
    </td>
    <td width="50%" align="center">
      <b>🎨 PSReadLine Live ANSI Render Progression</b><br/><br/>
      <img src="02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig05_PS1376_Heap_PSReadLine.png" width="100%" alt="PSReadLine live ANSI render heap"/>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <b>🧵 CLR ThreadPool 20s Idle Exits & EVTX Logs</b><br/><br/>
      <img src="02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig07_PS1376_Threads_EVTX.png" width="100%" alt="PowerShell threads and EVTX"/>
    </td>
    <td width="50%" align="center">
      <b>🖌️ Reconstructed <code>mspaint.exe</code> Canvas (100% White)</b><br/><br/>
      <img src="02_Screenshots/Main_Report_Figs_01-23/Fig06_Paint_Canvas.png" width="100%" alt="Reconstructed Paint canvas"/>
    </td>
  </tr>
</table>
</details>

---

## 👥 Team Roster & 72-Slide Presentation Division

<div align="center">
  <img src="assets/team-squad.svg" width="100%" alt="6-Member Digital Forensics Investigation Squad"/>
</div>

<br/>

| Member | Student ID | Role | Owned Sections | Jump Slide |
| :--- | :---: | :--- | :--- | :---: |
| **Zyad Mohamed Elsheshtawy** | `412300041` | Captain / Lead Examiner | `Q8` (`Export-Csv` Non-Execution + Unsaved Notepad Memory) | Slide `33 / 72` |
| **Kareem Mohamed Allam** | `412300068` | Goalkeeper | `Q1` (SHA-256 & OS Build), `Q3` (`CASE_ID` Envar), `Q6` (`C:\ops_b` Handle) | Slides `4, 13, 29` |
| **Ahmed Niazy** | `412300164` | Striker | `Q2` (Processes, Elevation & Paint Canvas), `Q7` (Notepad DLLs) | Slides `6, 31` |
| **Mostafa Shaaban Hassan** | `412300401` | Playmaker | `Q4` (9 `cmd.exe` Commands & Clipboard), `Part 3` (Story & Verdict) | Slides `16, 58` |
| **Abdallah Mohammed Mohammed Elbedawee** | `412300055` | The Wall | `Q5` (`filescan`, `dumpfiles`, `MFTScan` & `ResidentData`) | Slide `22 / 72` |
| **Eslam Ayman Kamal** | `412300170` | Midfield Maestro | `Part 2` (15-Row UTC Timeline, PST Offset & `-10h` Clock Sync) | Slide `43 / 72` |

---

## 🐍 Reproducible Python Verification Suite (`03_Scripts/`)

All **8 scripts** use portable relative paths (`Path(__file__).resolve().parent.parent`) and compute every offset, timestamp, and count dynamically:

| Script | Function | Input Artifact |
| :--- | :--- | :--- |
| [`check_notepad_unsaved.py`](03_Scripts/check_notepad_unsaved.py) | Scans Notepad PID `256` private RW heap (`179` pages) for UTF-16LE & ASCII hits | `pid.256.dmp` |
| [`scan_notepad_unguided.py`](03_Scripts/scan_notepad_unguided.py) | Unguided UTF-16LE scan (`527 → 94` strings) surfacing `Vault key : Blue_Harbor_9026` | `pid.256.dmp` |
| [`inspect_vboxtray_clipboard.py`](03_Scripts/inspect_vboxtray_clipboard.py) | Recovers `VBoxTray.exe` PID `5356` clipboard buffers & verifies trailing `6e 00 00 00` | `pid.5356.dmp` |
| [`decode_bam_session.py`](03_Scripts/decode_bam_session.py) | Decodes Windows FILETIME BAM timestamps (`03:20:40 – 03:25:35 UTC`) | `bam_raw.txt` |
| [`verify_conhost_cursor.py`](03_Scripts/verify_conhost_cursor.py) | Reads live hardware cursor `(X=45, Y=15)` from `conhost.exe` `TextBuffer` | `pid.3640.dmp` |
| [`verify_ps1376_heap.py`](03_Scripts/verify_ps1376_heap.py) | Confirms missing `CimCmdlets`/`mi.dll` & 12 PSReadLine live ANSI render buffers | `pid.1376.dmp` |
| [`verify_usn_mft_history.py`](03_Scripts/verify_usn_mft_history.py) | Replays 8 USN writes, MFT timestamps, Positive Control `processes.csv` & 3.5 GB scan | `imageB.elf` |
| [`verify_evtx_threads.py`](03_Scripts/verify_evtx_threads.py) | Verifies 3 CLR ThreadPool 20s idle exits & parses PowerShell / WMI EVTX logs | `thrdscan.txt` + `.evtx` |

---

## 📂 Repository Map

```text
Windows-Memory-Forensics/
├── README.md                                                 # Visual cyber-forensics documentation
├── assets/                                                   # Local animated SVG hero, KPI cards, timeline & CTA buttons
├── 01_Reports/
│   ├── ImageB_Team_Report_Zyad.html                          # 72-slide interactive HTML deck (audio, avatars, 3D tilt)
│   ├── ImageB_Team_Report_Zyad.pdf                           # 72-page matching landscape PDF deck
│   └── Deep_Investigation_About_commandline(Not_Excuted).pdf # 8-page 11-layer Export-Csv deep-dive report
├── 02_Screenshots/
│   ├── Main_Report_Figs_01-23/                               # 23 cropped & red-boxed live cmd.exe captures
│   └── ExportCsv_DeepDive_Figs_01-07/                        # 7 annotated + 7 raw captures for Export-Csv deep-dive
├── 03_Scripts/                                               # 8 portable, reproducible Python verification scripts
└── 04_Extracted_Artifacts/
    ├── dumped_files/                                         # notes_b.txt, ConsoleHost_history.txt, PS_Operational.evtx
    ├── outputs/                                              # Volatility 3 text outputs (bam_raw, cmdscan, memmap, vadinfo)
    └── deep_verify_data/                                     # consoles, dlllist_1376, thrdscan, PowerShell & WMI EVTX
```

> [!NOTE]
> **Evidence Image Download:** The read-only Windows 10 x64 memory image archive (`imageB.zip`, 1.44 GB containing `imageB.elf`, 3.5 GB) is hosted on **GitHub Releases** (bypassing Git's 100 MB per-file push limit): [**Download `imageB.zip` (`v1.0-evidence`)**](https://github.com/zyad-elsheshtawy/Windows-Memory-Forensics/releases/tag/v1.0-evidence). Process dumps (`pid.*.dmp`) remain excluded via [`.gitignore`](.gitignore).

<div align="center">
  <br/>
  <img src="assets/footer-banner.svg" width="100%" alt="Digital Forensics Image B Footer"/>
</div>
