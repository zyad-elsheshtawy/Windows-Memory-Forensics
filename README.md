<div align="center">

<!-- Animated Wave Header -->
<img src="https://capsule-render.vercel.app/api?type=waving&color=0:090E1D,45:142B4C,100:2A45A8&height=210&section=header&text=Windows%2010%20Memory%20Forensics&fontSize=42&fontColor=F5C445&fontAlignY=38&desc=Image%20B%20(CASE-B-2084)%20%E2%80%A2%20Volatility%203%20Investigation%20%26%2072-Slide%20Interactive%20Deck&descSize=16&descColor=D6E4F5&descAlignY=60&animation=fadeIn" width="100%" alt="Windows 10 Memory Forensics Header"/>

<!-- Dynamic Typing Subtitle -->
<a href="https://zyad-elsheshtawy.github.io/Windows-Memory-Forensics-ImageB/">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=700&size=18&duration=2800&pause=1100&color=2274DD&center=true&vCenter=true&multiline=false&width=820&height=42&lines=SHA-256+Verified+%E2%80%A2+5da145c5...dff57fc+(Read-Only+Evidence);11+Independent+Proofs%3A+PowerShell+Export-Csv+Was+NOT+Executed;conhost.exe+Live+Hardware+Cursor%3A+(X%3D45%2C+Y%3D15)+%E2%80%94+Enter+Never+Pressed;Unsaved+Notepad+Heap+Recovered%3A+Vault+key+%3A+Blue_Harbor_9026;72-Slide+Interactive+HTML+Deck+Live+on+GitHub+Pages" alt="Dynamic Forensic Highlights"/>
</a>

<br/>

<!-- Primary Action Badges -->
<p>
  <a href="https://zyad-elsheshtawy.github.io/Windows-Memory-Forensics-ImageB/">
    <img src="https://img.shields.io/badge/LAUNCH_LIVE_PRESENTATION-72_Interactive_Slides-F5C445?style=for-the-badge&logo=googlechrome&logoColor=142B4C&labelColor=142B4C" alt="Launch Live 72-Slide Presentation"/>
  </a>
  <a href="01_Reports/ImageB_Team_Report_Zyad.pdf">
    <img src="https://img.shields.io/badge/TEAM_REPORT_PDF-72_Pages-2274DD?style=for-the-badge&logo=adobeacrobatreader&logoColor=white&labelColor=142B4C" alt="Team Report PDF"/>
  </a>
  <a href="01_Reports/Deep_Investigation_About_commandline(Not_Excuted).pdf">
    <img src="https://img.shields.io/badge/EXPORT--CSV_DEEP--DIVE-11_Proofs_(8_Pages)-E63946?style=for-the-badge&logo=powershell&logoColor=white&labelColor=142B4C" alt="Export-Csv Deep Dive PDF"/>
  </a>
</p>

<!-- Tech & Case Metadata Badges -->
<p>
  <img src="https://img.shields.io/badge/Volatility_3-v2.28.0-7B45D8?style=flat-square&logo=python&logoColor=white" alt="Volatility 3"/>
  <img src="https://img.shields.io/badge/Target_OS-Windows_10_x64_(19041)-0078D6?style=flat-square&logo=windows&logoColor=white" alt="Windows 10 x64"/>
  <img src="https://img.shields.io/badge/Case_ID-CASE--B--2084-142B4C?style=flat-square" alt="CASE-B-2084"/>
  <img src="https://img.shields.io/badge/Export--Csv_Verdict-NOT_EXECUTED-E63946?style=flat-square" alt="Not Executed"/>
  <img src="https://img.shields.io/badge/Exfiltration_Verdict-CANNOT_PROVE-F57C00?style=flat-square" alt="Cannot Prove"/>
  <img src="https://img.shields.io/badge/Scripts-8_Reproducible_Python_Tools-1B9A55?style=flat-square&logo=python&logoColor=white" alt="8 Python Scripts"/>
  <img src="https://img.shields.io/github/last-commit/zyad-elsheshtawy/Windows-Memory-Forensics-ImageB?style=flat-square&color=2A45A8" alt="Last Commit"/>
</p>

</div>

---

## 🎯 Case Overview & Evidence Integrity

> [!IMPORTANT]
> **Strict Forensic Methodology:** Every value, offset, virtual address, MFT record, USN number, timestamp, and terminal screenshot in this repository was extracted live from read-only `imageB.elf` with zero simulated or hardcoded outputs. Observations (`Seen`) are strictly separated from analytical conclusions (`Inferred`).

| Field | Verified Value (`Seen`) |
| :--- | :--- |
| **Evidence Image** | `imageB.elf` (`3,498,973,628` bytes — strictly read-only, excluded from Git due to GitHub 100 MB limit) |
| **Reference SHA-256** | `5da145c5ddb9d264d73c20136fcfa0713518fe84f333f8fd6a61c3e45dff57fc` (**Verified Match**) |
| **Target System** | Windows 10 x64 Free/Retail Build `19041` (`10.0.19044.1288`, 21H2) |
| **Host / Account** | `DESKTOP-64NDEB7` \| User Account: `Farah` \| Timezone: PST (`UTC-8`) |
| **Snapshot Time (UTC)** | `2026-12-17 03:27:28 UTC` *(post-boot 10h clock sync by `VBoxService.exe PID 1412` at `03:20:20.188 UTC`)* |
| **Primary Tooling** | Volatility 3 Framework `2.28.0` + 8 Standalone Evidence-Computed Python Scripts |

---

## 🗺️ Reconstructed Process Tree & Artifact Map

```mermaid
flowchart TD
    EXP["🖥️ explorer.exe (PID 3984)<br/>User: Farah | Desktop Session"]

    CMD1["⌨️ cmd.exe (PID 2872)<br/>Medium Integrity | 03:20:53 UTC<br/>9 commands (4 via VBoxTray clipboard)"]
    PAINT["🎨 mspaint.exe (PID 4924)<br/>Medium Integrity | 03:23:30 UTC<br/>1152×625 24bpp Canvas = 100% #FFFFFF"]
    OPS["📁 C:\\ops_b (MFT #117622)<br/>Created 03:21:46 | Modified 03:22:22<br/>notes_b.txt (66B, MFT #123079)<br/>❌ payroll_b.xlsx NOT FOUND"]

    PS["⚡ powershell.exe (PID 1376)<br/>High Integrity | 03:25:20 UTC<br/>Paste @ 03:25:29 (System.Windows.Forms)<br/>L1–L8 Executed | L9 Export-Csv NOT Executed"]
    CON["🪟 conhost.exe (PID 3640)<br/>Live Cursor = (X=45, Y=15)<br/>Blinking right after -NoTypeInformation"]
    NOTE["📝 notepad.exe (PID 256)<br/>High Integrity | 03:25:30 UTC<br/>CASE_ID = CASE-B-2084<br/>*Untitled - Notepad (Unsaved UTF-16LE)<br/>🔑 'Vault key : Blue_Harbor_9026'"]
    CMD2["⏱️ cmd.exe (PID 2840)<br/>High Integrity | 03:25:30 → 03:25:35 UTC<br/>5-second lifetime (killed by Stop-Process)"]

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

    style EXP fill:#142B4C,color:#F5C445,stroke:#F5C445,stroke-width:2px
    style PS fill:#2274DD,color:#ffffff,stroke:#142B4C,stroke-width:2px
    style NOTE fill:#7B45D8,color:#ffffff,stroke:#F5C445,stroke-width:2px
    style CMD1 fill:#F57C00,color:#ffffff,stroke:#142B4C,stroke-width:2px
    style PAINT fill:#E63946,color:#ffffff,stroke:#142B4C,stroke-width:2px
    style CON fill:#1B9A55,color:#ffffff,stroke:#142B4C,stroke-width:2px
    style VBOX fill:#1F2A44,color:#F5C445,stroke:#2274DD,stroke-width:2px
    style OPS fill:#EEF3FF,color:#142B4C,stroke:#2A45A8,stroke-width:2px
    style CMD2 fill:#475569,color:#ffffff,stroke:#142B4C,stroke-width:2px
```

---

## 🔬 Deep-Dive Highlight: 11 Independent Proofs That `Export-Csv` Was NOT Executed

> [!CAUTION]
> **Target Command (PowerShell Line 9):**
> ```powershell
> Get-CimInstance Win32_Process | Select-Object Name,ProcessId,ParentProcessId,CommandLine | Export-Csv C:\ops_b\procs_b.csv -NoTypeInformation
> ```
> **Verdict:** **NOT EXECUTED** (`Inferred — Very High Confidence`, proven across **7 Windows subsystems** and **11 independent `Seen` artifacts**). Full 8-page report: [`Deep_Investigation_About_commandline(Not_Excuted).pdf`](01_Reports/Deep_Investigation_About_commandline(Not_Excuted).pdf).

| # | Forensic Layer | Key Observed Evidence (`Seen`) | Verification |
| :-: | :--- | :--- | :---: |
| **1** | **Console ScreenBuffer** | `conhost.exe (3640)` `ScreenBuffer_0` (`0x25c44078950`) shows Line 9 wrapped across Rows 14–15 with zero output, zero error, and no new prompt. | `Fig 1` |
| **2** | **VBoxTray Clipboard** | Both UTF-16LE heap copies (`0x164fa8826c0` 756B & `0x164fa891f00` 740B) have `0d 00 0a 00` on L1–L8, but end at `6e 00 ('n') + 00 00` (**NO CR/LF**). | `Fig 2` |
| **3** | **Live Hardware Cursor** | `conhost.exe` `TextBuffer._cursor` (`0x25c440acbf0`): **`X = 45 (0x002d), Y = 15 (0x000f), _fIsVisible = 1, _fIsOn = 1`** — exact match to `len(Row 15) = 45`! | `Fig 3` |
| **4** | **PowerShell DLL Timeline** | `System.Windows.Forms.ni.dll` & `Drawing` loaded `03:25:29 UTC` (exact Paste second!); last DLLs `03:25:30`; **0 DLLs loaded for final 1m 58s**. | `Fig 4` |
| **5** | **Missing `CimCmdlets` & `mi.dll`** | `Microsoft.Management.Infrastructure.CimCmdlets.dll` & native `mi.dll` (auto-loaded by `Get-CimInstance`) have **0 hits** in `dlllist`, `vadinfo`, heap & `filescan`. | `Fig 4–5` |
| **6** | **PSReadLine ANSI Render Buffer** | 12 progressive syntax-highlight strings (`-NoTypeI` → `-NoTypeInformati`) in PID 1376 private RW heap; **0** errors; **0** CSV header hits. | `Fig 5` |
| **7** | **`ConsoleHost_history.txt`** | Dumped `0xc385d437e970` ends at **L8 (`Start-Sleep -Seconds 3`)**; Line 9 `Export-Csv` is completely absent. | `Fig 6` |
| **8** | **NTFS USN Journal Replay** | Exactly **8** `DATA_EXTEND\|CLOSE` writes (`03:25:29.400 → 03:25:35.779 UTC`, `+5.057s` gap L6→L7); **4,134** USN records cover through **`03:27:28.948 UTC`** with **0 `procs_b`** creates/deletes! | `Fig 6` |
| **9** | **MFT Timestamps + Positive Control** | `C:\ops_b` (`MFT #117622`) never modified after `03:22:22.804 UTC`; prior Nov 30 run `C:\dfir\processes.csv` (`MFT #87126`) **DOES** leave both MFT & history records! | `Fig 6` |
| **10** | **Full 3.5 GB RAM Raw Scan** | `procs_b` ASCII = `0`; UTF-16LE near `FILE0`/`INDX` = `0`; `"Name","ProcessId"` CSV header = `0`; `#TYPE CimInstance` = `0`. | `Fig 6` |
| **11** | **CLR ThreadPool & EVTX** | `0` threads created in PID 1376 after `03:25:26`; 3 CLR ThreadPool threads retired on 20s idle timeout (`03:25:55` & `03:25:58`); EVTX stopped at `03:25:25.356`. | `Fig 7` |

<details>
<summary>📸 <b>Click to Expand Live Annotated Forensic Screenshots Preview (Real <code>cmd.exe</code> Captures)</b></summary>
<br/>

| Live Hardware Cursor `(X=45, Y=15)` (`Fig 3`) | NTFS USN 8-Write Replay & Positive Control (`Fig 6`) |
| :---: | :---: |
| <img src="02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig03_Conhost_Live_Cursor.png" width="100%"/> | <img src="02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig06_USN_MFT_History_Control.png" width="100%"/> |

| Missing `CimCmdlets` & `mi.dll` (`Fig 4`) | Unsaved Notepad Heap `Vault key` (`Main Fig 21`) |
| :---: | :---: |
| <img src="02_Screenshots/ExportCsv_DeepDive_Figs_01-07/annotated/Fig04_PS1376_DLLs_NoCimCmdlets.png" width="100%"/> | <img src="02_Screenshots/Main_Report_Figs_01-23/Fig21_Notepad_Heap_VaultKey.png" width="100%"/> |

</details>

---

## 👥 Investigation Squad & Presentation Ownership (72 Slides)

| Team Member | Role | Assigned Sections | Live Deck Jump |
| :--- | :--- | :--- | :---: |
| **Zyad El-Sheshtawy** | Captain / Lead Examiner | `Q8` (`Export-Csv` Non-Execution + Unsaved Notepad Memory) | Slide `33 / 72` |
| **Kareem Allam** | Goalkeeper | `Q1` (Hash & OS Build), `Q3` (`CASE_ID` Envar), `Q6` (`C:\ops_b` Handle) | Slides `4, 13, 29` |
| **Ahmed Niazy** | Striker | `Q2` (Processes, Elevation & Paint Canvas), `Q7` (Notepad DLLs) | Slides `6, 31` |
| **Mostafa Shaaban** | Playmaker | `Q4` (9 `cmd.exe` Commands & Clipboard), `Part 3` (Story & Exfiltration Verdict) | Slides `16, 58` |
| **Abdallah Elbedawee** | The Wall | `Q5` (Filescan, Dumpfiles & NTFS MFTScan Recovery) | Slide `22 / 72` |
| **Eslam Ayman** | Midfield Maestro | `Part 2` (15-Row UTC Timeline, PST Offset & 10h Clock Sync Anomaly) | Slide `43 / 72` |

---

## 🐍 Reproducible Python Verification Scripts (`03_Scripts/`)

All 8 scripts use portable relative paths (`Path(__file__).resolve().parent.parent`) and dynamically compute every offset, timestamp, and verdict directly from the extracted artifacts:

| Script | Purpose | Target Artifact |
| :--- | :--- | :--- |
| [`check_notepad_unsaved.py`](03_Scripts/check_notepad_unsaved.py) | Scans Notepad PID 256 private RW heap (179 pages) for UTF-16LE & ASCII matches | `pid.256.dmp` |
| [`scan_notepad_unguided.py`](03_Scripts/scan_notepad_unguided.py) | Unguided UTF-16LE scan (527 → 94 non-system strings) surfacing `Vault key : Blue_Harbor_9026` | `pid.256.dmp` |
| [`inspect_vboxtray_clipboard.py`](03_Scripts/inspect_vboxtray_clipboard.py) | Recovers VBoxTray PID 5356 shared clipboard buffers & computes exact trailing bytes | `pid.5356.dmp` |
| [`decode_bam_session.py`](03_Scripts/decode_bam_session.py) | Decodes Windows FILETIME BAM execution timestamps (`03:20:40 – 03:25:35 UTC`) | `bam_raw.txt` |
| [`verify_conhost_cursor.py`](03_Scripts/verify_conhost_cursor.py) | Extracts live hardware cursor `(X=45, Y=15)` from `conhost.exe` `TextBuffer` | `pid.3640.dmp` |
| [`verify_ps1376_heap.py`](03_Scripts/verify_ps1376_heap.py) | Verifies missing `CimCmdlets`/`mi.dll` & 12 PSReadLine ANSI live-render buffers | `pid.1376.dmp` |
| [`verify_usn_mft_history.py`](03_Scripts/verify_usn_mft_history.py) | Replays 8 USN writes, MFT timestamps, Positive Control `processes.csv` & 3.5 GB raw scan | `imageB.elf` |
| [`verify_evtx_threads.py`](03_Scripts/verify_evtx_threads.py) | Verifies 3 CLR ThreadPool idle exits & parses PowerShell / WMI EVTX logs | `thrdscan.txt` + `.evtx` |

---

## 📂 Repository Structure

```text
Windows-Memory-Forensics-ImageB/
├── index.html                                    # Instant GitHub Pages redirect → 72-slide deck
├── README.md                                     # Interactive project documentation
├── 01_Reports/
│   ├── ImageB_Team_Report_Zyad.html              # 72-slide interactive presentation (audio, avatars, 3D tilt)
│   ├── ImageB_Team_Report_Zyad.pdf               # 72-page matching landscape PDF deck
│   ├── Deep_Investigation_About_commandline(Not_Excuted).pdf  # 8-page 11-layer Export-Csv deep-dive
│   └── study_notes.docx                          # Arabic discussion & study notes
├── 02_Screenshots/
│   ├── Main_Report_Figs_01-23/                   # 23 cropped & red-boxed live cmd.exe captures
│   └── ExportCsv_DeepDive_Figs_01-07/            # 7 annotated + 7 raw captures for Export-Csv deep-dive
├── 03_Scripts/                                   # 8 portable, reproducible Python verification scripts
└── 04_Extracted_Artifacts/
    ├── dumped_files/                             # notes_b.txt, ConsoleHost_history.txt, PS_Operational.evtx
    ├── outputs/                                  # Volatility 3 text outputs (bam_raw, cmdscan, memmap, vadinfo)
    └── deep_verify_data/                         # consoles, dlllist_1376, thrdscan, PowerShell & WMI EVTX
```

> [!NOTE]
> Raw binary dumps exceeding GitHub's 100 MB limit (`imageB.elf` 3.5 GB, `imageB.zip` 1.5 GB, and `pid.*.dmp` ~2.4 GB) are excluded via [`.gitignore`](.gitignore) and remain preserved locally.

---

<div align="center">

<!-- Animated Wave Footer -->
<img src="https://capsule-render.vercel.app/api?type=waving&color=0:2A45A8,55:142B4C,100:090E1D&height=110&section=footer&text=Digital%20Forensics%20%E2%80%A2%20CASE-B-2084%20%E2%80%A2%20Zyad%20El-Sheshtawy&fontSize=16&fontColor=F5C445&fontAlignY=68" width="100%" alt="Footer"/>

</div>
