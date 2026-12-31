import pathlib, struct, datetime, re

ROOT      = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR  = ROOT / "04_Extracted_Artifacts" / "deep_verify_data"
THRD_PATH = DATA_DIR / "thrdscan.txt"
PS_OP     = ROOT / "04_Extracted_Artifacts" / "dumped_files" / "PS_Operational.evtx"

EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)

# 1. PowerShell (PID 1376) threads from windows.thrdscan
tlines = [l.split("\t") for l in THRD_PATH.read_text(encoding="utf-8", errors="ignore").splitlines() if "\t1376\t" in l]
tlines.sort(key=lambda x: (x[7], int(x[2])))
print(f"[1] powershell.exe (PID 1376) Threads from windows.thrdscan (Total={len(tlines)}):")
exited = []
after_26 = 0
for p in tlines:
    tid, start_mod, ctime, etime = p[2], p[6], p[7], p[8]
    if ctime > "2026-12-17 03:25:26.999999":
        after_26 += 1
    if etime != "-":
        exited.append((tid, ctime, etime, start_mod))
    print(f"  TID={tid:5s} | Created={ctime} | Exited={etime:29s} | Win32Start={start_mod}")
print(f"  Threads created after 03:25:26 UTC = {after_26} | CLR ThreadPool idle exits = {len(exited)}")

# 2. Parse EVTX logs for 2026-12-17 03:25-03:27 UTC
def parse_evtx(fp, sec_num, label, id_pool):
    data = fp.read_bytes()
    pos = 0
    out = []
    while True:
        idx = data.find(b"\x2a\x2a\x00\x00", pos)
        if idx == -1 or idx + 24 > len(data): break
        sz, rid, ft = struct.unpack_from("<IQQ", data, idx + 4)
        if 24 < sz < 65536 and idx + sz <= len(data):
            dt = (EPOCH + datetime.timedelta(microseconds=ft // 10)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
            if "2026-12-17 03:25" in dt or "2026-12-17 03:26" in dt or "2026-12-17 03:27" in dt:
                rb = data[idx:idx+sz]
                eids = [e for e in id_pool if struct.pack("<H", e) in rb]
                u16s = [m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", rb)]
                pids = [pid for pid in (1376, 1768, 2404) if struct.pack("<I", pid) in rb]
                out.append((rid, dt, eids, pids, u16s))
            pos = idx + sz
        else:
            pos = idx + 4
    print(f"\n[{sec_num}] {label} (2026-12-17 03:25-03:27 UTC: {len(out)} record(s)):")
    for rid, dt, eids, pids, u16s in out:
        short = [s for s in u16s if not s.startswith("Microsoft-Windows-")][:4]
        if not short:
            short = u16s[:2]
        print(f"  Rec#{rid:3d} | {dt} UTC | EventID={str(eids):7s} | PIDs={str(pids):6s} | {short}")

parse_evtx(PS_OP, 2, "PowerShell/Operational EVTX (0xc385d41676c0)", (40961, 40962, 53504, 4100, 4103, 4104))
ps_classic = next(DATA_DIR.glob("*Windows PowerShell.evtx.dat"))
parse_evtx(ps_classic, 3, "Windows PowerShell Classic EVTX (0xc385d1eec480)", (400, 403, 600, 800))
wmi_evtx = next(DATA_DIR.glob("*WMI-Activity*.evtx.dat"))
parse_evtx(wmi_evtx, 4, "WMI-Activity/Operational EVTX (0xc385d2e5c130)", (5857, 5858, 5859, 5860, 5861))
