import pathlib, struct, datetime

ROOT      = pathlib.Path(__file__).resolve().parent.parent
IMG_PATH  = ROOT / "05_Evidence_And_Tools" / "imageB.elf"
HIST_PATH = ROOT / "04_Extracted_Artifacts" / "dumped_files" / "file.0xc385d437e970.0xc385d08df760.DataSectionObject.ConsoleHost_history.txt.dat"

EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
T_SESS_START = int((datetime.datetime(2026, 12, 17, 3, 25, 0, tzinfo=datetime.timezone.utc) - EPOCH).total_seconds() * 10_000_000)
T_SESS_END   = int((datetime.datetime(2026, 12, 17, 3, 27, 35, tzinfo=datetime.timezone.utc) - EPOCH).total_seconds() * 10_000_000)
T_MIN = int((datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc) - EPOCH).total_seconds() * 10_000_000)
T_MAX = int((datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc) - EPOCH).total_seconds() * 10_000_000)

def ft_str(ft):
    dt = EPOCH + datetime.timedelta(microseconds=ft // 10)
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"

REASON_MAP = {
    0x1: "DATA_OVERWRITE", 0x2: "DATA_EXTEND", 0x4: "DATA_TRUNC",
    0x100: "FILE_CREATE", 0x200: "FILE_DELETE", 0x80000000: "CLOSE",
}
def dec_reason(r):
    out = [v for k, v in REASON_MAP.items() if r & k]
    return "|".join(out) if out else hex(r)

# 1. Print CASE-B-2084 block from dumped ConsoleHost_history.txt
hist_lines = HIST_PATH.read_bytes().rstrip(b"\x00").decode("utf-8", errors="replace").splitlines()
start_idx = next((i for i, l in enumerate(hist_lines) if "CASE-B-2084" in l), 0)
case_b_lines = hist_lines[start_idx:]
print(f"[1] ConsoleHost_history.txt (0xc385d437e970) - CASE-B-2084 Recorded Commands ({len(case_b_lines)} lines):")
for i, ln in enumerate(case_b_lines, 1):
    print(f"  L{i}: {ln}")
print(f"  Contains 'procs_b' or 'Export-Csv C:\\ops_b': {any('procs_b' in l.lower() for l in case_b_lines)}")

# 2. Single-pass scan of imageB.elf for USN_RECORD_V2, MFT FILE0 records, and raw procs_b / CSV counts
ver_sig = b"\x02\x00\x00\x00"
procs_asc = b"procs_b"
procs_u16 = "procs_b".encode("utf-16le")
csv_asc   = b'"Name","ProcessId"'
csv_u16   = '"Name","ProcessId"'.encode("utf-16le")
type_u16  = "#TYPE Microsoft.Management.Infrastructure.CimInstance".encode("utf-16le")

mft_targets = [
    ("ConsoleHost_history.txt", "ConsoleHost_history.txt".encode("utf-16le")),
    ("ops_b", "ops_b".encode("utf-16le")),
    ("processes.csv", "processes.csv".encode("utf-16le")),
]

usn_hist_writes = set()
usn_procs_hits  = set()
usn_sess_all    = set()
mft_found       = {}
counts = {"procs_b_ascii": 0, "procs_b_u16": 0, "procs_b_near_MFT_INDX": 0, "csv_hdr_ascii": 0, "csv_hdr_u16": 0, "type_hdr_u16": 0}

chunk_sz = 32 * 1024 * 1024
overlap  = 1024
with IMG_PATH.open("rb") as f:
    off = 0
    prev = b""
    while True:
        data = f.read(chunk_sz)
        if not data: break
        buf = prev + data
        blen = len(buf)
        # Count raw hits strictly inside new window (avoid double counting overlap)
        start_cnt = max(0, len(prev) - 64)
        counts["procs_b_ascii"] += buf.count(procs_asc, start_cnt)
        counts["csv_hdr_ascii"] += buf.count(csv_asc, start_cnt)
        counts["csv_hdr_u16"]   += buf.count(csv_u16, start_cnt)
        counts["type_hdr_u16"]  += buf.count(type_u16, start_cnt)
        pos = start_cnt
        while True:
            idx = buf.find(procs_u16, pos)
            if idx == -1: break
            if idx >= len(prev):
                counts["procs_b_u16"] += 1
                win = buf[max(0, idx-1024):min(blen, idx+128)]
                if b"FILE0" in win or b"INDX" in win:
                    counts["procs_b_near_MFT_INDX"] += 1
            pos = idx + 2

        # Carve USN_RECORD_V2
        pos = 4
        while True:
            idx = buf.find(ver_sig, pos, blen - 64)
            if idx == -1: break
            rs = idx - 4
            if struct.unpack_from("<H", buf, rs + 58)[0] == 60:
                rlen = struct.unpack_from("<I", buf, rs)[0]
                flen = struct.unpack_from("<H", buf, rs + 56)[0]
                if 64 <= rlen <= 600 and 2 <= flen <= 510 and flen % 2 == 0 and 60 + flen <= rlen and rs + rlen <= blen:
                    ts = struct.unpack_from("<Q", buf, rs + 32)[0]
                    if T_SESS_START <= ts <= T_SESS_END:
                        usn = struct.unpack_from("<Q", buf, rs + 24)[0]
                        fref = struct.unpack_from("<Q", buf, rs + 8)[0] & 0xFFFFFFFFFFFF
                        reason = struct.unpack_from("<I", buf, rs + 40)[0]
                        fn = buf[rs + 60 : rs + 60 + flen].decode("utf-16le", errors="ignore")
                        if fn and all(32 <= ord(c) < 127 for c in fn):
                            usn_sess_all.add((ts, usn, fref, fn))
                            if fn.lower() == "consolehost_history.txt" and (reason & 0x80000000) and (reason & 0x2):
                                usn_hist_writes.add((ts, usn, fref, reason))
                            if "procs_b" in fn.lower():
                                usn_procs_hits.add((ts, usn, fref, reason, fn))
            pos = idx + 4

        # MFT FILE0 timestamps
        for label, nd in mft_targets:
            pos = 0
            while True:
                idx = buf.find(nd, pos)
                if idx == -1: break
                f0 = buf.rfind(b"FILE0", max(0, idx - 900), idx)
                if f0 != -1 and idx - f0 < 1024 and f0 + 1024 <= blen:
                    rec = buf[f0:f0+1024]
                    rnum = struct.unpack_from("<I", rec, 44)[0]
                    a = struct.unpack_from("<H", rec, 20)[0]
                    si = None
                    fns = []
                    while 0 < a < 1000:
                        at = struct.unpack_from("<I", rec, a)[0]
                        if at == 0xFFFFFFFF: break
                        al = struct.unpack_from("<I", rec, a + 4)[0]
                        if al == 0 or a + al > 1024: break
                        if rec[a + 8] == 0:
                            cs = a + struct.unpack_from("<H", rec, a + 20)[0]
                            if at == 0x10 and cs + 24 <= a + al:
                                c, m = struct.unpack_from("<QQ", rec, cs)
                                if T_MIN <= c <= T_MAX and T_MIN <= m <= T_MAX:
                                    si = (c, m)
                            elif at == 0x30 and cs + 66 <= a + al:
                                nl = rec[cs + 64]
                                fns.append(rec[cs+66:cs+66+nl*2].decode("utf-16le", errors="ignore"))
                        a += al
                    if si and any(label.lower() == x.lower() for x in fns):
                        prev_m = mft_found.get((label, rnum))
                        if prev_m is None or si[1] > prev_m[1]:
                            mft_found[(label, rnum)] = si
                pos = idx + 2

        prev = data[-overlap:]
        off += len(data)

writes = sorted(usn_hist_writes)
print(f"\n[2] NTFS USN Journal ($UsnJrnl) - ConsoleHost_history.txt Writes ({len(writes)} DATA_EXTEND|CLOSE events):")
prev_ts = None
for i, (ts, usn, fref, reason) in enumerate(writes, 1):
    delta = f" (+{(ts - prev_ts)/10_000_000:.3f}s)" if prev_ts else ""
    cmd_txt = case_b_lines[i-1] if i <= len(case_b_lines) else "?"
    print(f"  Write #{i} | {ft_str(ts)}{delta:11s} | USN={usn} | {dec_reason(reason)} | {cmd_txt}")
    prev_ts = ts
max_usn_ts = max(x[0] for x in usn_sess_all) if usn_sess_all else 0
print(f"  Session USN coverage: {len(usn_sess_all)} unique records through {ft_str(max_usn_ts)}; procs_b USN hits = {len(usn_procs_hits)}")

print("\n[3] NTFS MFT FILE0 Timestamps & Positive Control (processes.csv):")
for (label, rnum), (c, m) in sorted(mft_found.items()):
    print(f"  {label:24s} | MFT#{rnum:<6d} | Created={ft_str(c)} | Modified={ft_str(m)}")

print("\n[4] Full 3.5 GB imageB.elf Raw Byte Verification:")
for k, v in counts.items():
    print(f"  {k:26s} = {v}")
