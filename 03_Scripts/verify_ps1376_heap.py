import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "04_Extracted_Artifacts" / "deep_verify_data"
DLL_PATH = DATA / "dlllist_1376.txt"
VAD_PATH = DATA / "vadinfo_1376.txt"
MM_PATH  = DATA / "memmap_1376.txt"
DMP_PATH = DATA / "pid.1376.dmp"

# 1. Check loaded DLLs and mapped .NET assemblies in powershell.exe (PID 1376)
dll_lines = [l for l in DLL_PATH.read_text(encoding="utf-8", errors="ignore").splitlines() if l.startswith("1376\t")]
vad_lines = [l for l in VAD_PATH.read_text(encoding="utf-8", errors="ignore").splitlines() if l.startswith("1376\t")]

print(f"powershell.exe (PID 1376): {len(dll_lines)} loaded DLL entries; checking CIM/WMI & last load times:")
print("\n[1] Last DLLs Loaded in powershell.exe (LoadTime >= 03:25:25 UTC):")
for ln in dll_lines:
    p = ln.split("\t")
    if len(p) >= 8 and ("03:25:25" in p[7] or "03:25:29" in p[7] or "03:25:3" in p[7] or "03:26:" in p[7] or "03:27:" in p[7]):
        print(f"  {p[7]} | Base={p[2]:14s} | {p[4]}")

cim_dlls = [l for l in dll_lines if any(k in l.lower() for k in ("cimcmdlets", "\\mi.dll", "miutils", "wmidcom"))]
cim_vads = [l for l in vad_lines if any(k in l.lower() for k in ("cimcmdlets", "\\mi.dll", "miutils", "wmidcom"))]
ps_vads  = [l.split("\t")[10] for l in vad_lines if len(l.split("\t")) >= 11 and any(k in l.lower() for k in ("powershell.commands", "management.infrastructure", "psreadline"))]
print("\n[2] PowerShell & Management Assemblies Mapped in PID 1376 (windows.vadinfo):")
for v in sorted(set(ps_vads)):
    print(f"  MAPPED: {v}")
print(f"  CimCmdlets.dll / mi.dll / miutils.dll / wmidcom.dll in dlllist: {len(cim_dlls)} | in vadinfo: {len(cim_vads)}")

# 2. Inspect PID 1376 private RW heap
priv_vads = []
for ln in vad_lines:
    p = ln.split("\t")
    if len(p) >= 9 and p[6] == "PAGE_READWRITE" and p[8] == "1":
        priv_vads.append((int(p[3], 16), int(p[4], 16)))

pages = []
for ln in MM_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
    p = ln.strip().split("\t")
    if len(p) >= 4 and p[0].startswith("0x"):
        va, sz, fo = int(p[0], 16), int(p[2], 16), int(p[3], 16)
        if any(vs <= va <= ve for vs, ve in priv_vads):
            pages.append((va, sz, fo))
pages.sort()

regions = []
with DMP_PATH.open("rb") as f:
    for va, sz, fo in pages:
        f.seek(fo)
        ch = f.read(sz)
        if regions and regions[-1][0] + len(regions[-1][1]) == va:
            regions[-1][1].extend(ch)
        else:
            regions.append([va, bytearray(ch)])
regions = [(va, bytes(b)) for va, b in regions]

print(f"\n[3] powershell.exe (PID 1376) Private RW Heap ({len(pages)} pages, {sum(len(b) for _,b in regions):,} bytes):")
ansi_nd = "[33mC:\\ops_b\\procs_b.csv".encode("utf-16le")
ansi_hits = []
for va, buf in regions:
    pos = 0
    while True:
        idx = buf.find(ansi_nd, pos)
        if idx == -1: break
        ctx = buf[max(0, idx-28):min(len(buf), idx+len(ansi_nd)+74)].decode("utf-16le", errors="ignore")
        ctx = "".join(c if 32 <= ord(c) <= 126 else "." for c in ctx)
        ansi_hits.append((va + idx, ctx))
        pos = idx + 2

print(f"  PSReadLine ANSI live-render buffers for procs_b.csv: {len(ansi_hits)} hit(s) (showing progression):")
for addr, txt in ansi_hits[:10]:
    print(f"    VA={hex(addr)} | {txt}")

counts = {}
for label, nd in [
    ("mi.dll", "mi.dll".encode("utf-16le")),
    ("Get-CimInstance : (error)", "Get-CimInstance :".encode("utf-16le")),
    ("Export-Csv : (error)", "Export-Csv :".encode("utf-16le")),
    ('"Name","ProcessId" (CSV hdr)', '"Name","ProcessId"'.encode("utf-16le")),
]:
    c = sum(buf.count(nd) for _, buf in regions)
    counts[label] = c
print("  Execution/Error/CSV indicators in PID 1376 private RW heap:")
for k, v in counts.items():
    print(f"    {k:32s} = {v}")
