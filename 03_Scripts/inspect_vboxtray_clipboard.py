import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
DMP_PATH = ROOT / "04_Extracted_Artifacts" / "dumped_files" / "pid.5356.dmp"
MEMMAP_PATH = ROOT / "04_Extracted_Artifacts" / "outputs" / "memmap_5356.txt"
VAD_PATH = ROOT / "04_Extracted_Artifacts" / "outputs" / "vadinfo_5356.txt"
CMDSCAN_PATH = ROOT / "04_Extracted_Artifacts" / "outputs" / "cmdscan.txt"

# 1. Load VBoxTray.exe (PID 5356) private PAGE_READWRITE VADs
priv_vads = []
for line in VAD_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
    parts = line.strip().split("\t")
    if len(parts) >= 9 and parts[0] == "5356" and parts[6] == "PAGE_READWRITE" and parts[8] == "1":
        priv_vads.append((int(parts[3], 16), int(parts[4], 16)))

# Map private RW pages to file offsets in pid.5356.dmp
pages = []
for line in MEMMAP_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
    parts = line.strip().split("\t")
    if len(parts) >= 4 and parts[0].startswith("0x"):
        va, sz, fo = int(parts[0], 16), int(parts[2], 16), int(parts[3], 16)
        if any(vs <= va <= ve for vs, ve in priv_vads):
            pages.append((va, sz, fo))
pages.sort()

# Merge contiguous virtual-address pages so cross-page buffers stay intact
regions = []
with DMP_PATH.open("rb") as f:
    for va, sz, fo in pages:
        f.seek(fo)
        chunk = f.read(sz)
        if regions and regions[-1][0] + len(regions[-1][1]) == va:
            regions[-1][1].extend(chunk)
        else:
            regions.append([va, bytearray(chunk)])
regions = [(va, bytes(buf)) for va, buf in regions]

# 2. Load cmd.exe command history dynamically from windows.cmdscan output
cmd_entries = []
for line in CMDSCAN_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
    m = re.search(r"CommandBucket_Command_(\d+)\t0x[0-9a-fA-F]+\t(.+)$", line)
    if m:
        cmd_entries.append((int(m.group(1)) + 1, m.group(2).strip()))

print(f"VBoxTray.exe (PID 5356) private RW pages: {len(pages)} ({len(regions)} contiguous regions)")

# 3. Extract timestamped main / shclwnd ASCII log entries
log_hits = []
for va, buf in regions:
    for m in re.finditer(rb"[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6} (?:main|shclwnd)[^\x00\r\n]{5,160}", buf):
        log_hits.append((va + m.start(), m.group(0).decode("ascii", errors="replace")))

print("\n[1] Timestamped main/shclwnd Log Entries:")
for addr, text in sorted(set(log_hits), key=lambda x: (x[1], x[0])):
    print(f"  VA {hex(addr)} | {text}")

# 4. Dynamically match cmdscan commands against UTF-16LE strings in private RW memory
print("\n[2] cmd.exe Commands (from outputs\\cmdscan.txt) Found as Exact UTF-16LE Strings:")
found_cmds = []
for num, cmd_text in cmd_entries:
    needle = cmd_text.encode("utf-16le") + b"\x00\x00"
    for va, buf in regions:
        pos = 0
        while True:
            idx = buf.find(needle, pos)
            if idx == -1:
                break
            prev_u16 = buf[idx - 2:idx] if idx >= 2 else b"\x00\x00"
            is_boundary = (idx < 2) or (prev_u16[1] != 0) or (prev_u16[0] < 0x20) or (prev_u16[0] > 0x7E)
            if is_boundary:
                found_cmds.append((num, va + idx, cmd_text))
                break
            pos = idx + 2
        if any(fc[0] == num for fc in found_cmds):
            break

for num, addr, text in found_cmds:
    print(f"  VA {hex(addr)} | cmdscan #{num}: {text}")
missed = [f"#{n}" for n, _ in cmd_entries if n not in {fc[0] for fc in found_cmds}]
print(f"  Matched {len(found_cmds)} of {len(cmd_entries)} cmdscan commands (not found: {', '.join(missed)})")

# 5. Dynamically locate multi-line UTF-16LE PowerShell buffers & compute exact trailing bytes
print("\n[3] Multi-Line UTF-16LE PowerShell Buffer(s) & Computed Trailing Bytes:")
ps_pat = re.compile(rb"(?:[\x20-\x7e\r\n]\x00){40,}")
ps_matches = []
for va, buf in regions:
    for m in ps_pat.finditer(buf):
        raw_str = m.group(0)
        text = raw_str.decode("utf-16le", errors="replace")
        if "\r\n" in text and "Export-Csv" in text:
            ps_matches.append((va + m.start(), raw_str, buf, m.start(), m.end()))

for idx_m, (buf_va, raw_str, buf, start_off, end_off) in enumerate(ps_matches, 1):
    byte_len = len(raw_str)
    text = raw_str.decode("utf-16le", errors="replace")
    term_bytes = buf[end_off:end_off + 2]
    last_unit = raw_str[-2:]
    last_char = last_unit.decode("utf-16le", errors="replace")
    ends_crlf = raw_str.endswith(b"\r\x00\n\x00")
    ends_cr_or_lf = last_unit in (b"\r\x00", b"\n\x00")
    print(f"  Buffer #{idx_m}: VA {hex(buf_va)} ({byte_len} bytes / {byte_len // 2} UTF-16LE units):")
    if idx_m == 1:
        for li, ln in enumerate(text.split("\r\n"), 1):
            print(f"    L{li}: {ln}")
    else:
        print(f"    (identical text to Buffer #1: {text == ps_matches[0][1].decode('utf-16le', errors='replace')}; {len(text.split(chr(13)+chr(10)))} lines)")
    start_rel = max(0, (byte_len - 32) & ~0xF)
    end_rel = min(len(buf) - start_off, ((byte_len + 2) + 15) & ~0xF)
    for rel in range(start_rel, end_rel, 16):
        chunk = buf[start_off + rel:start_off + rel + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        print(f"    {hex(buf_va + rel)} (+0x{rel:03x}): {hx:<47}  |{asc}|")
    print(
        f"    Computed: last VA {hex(buf_va + byte_len - 2)}={last_unit[0]:02x} {last_unit[1]:02x} ({last_char!r}), "
        f"next VA {hex(buf_va + byte_len)}={term_bytes[0]:02x} {term_bytes[1]:02x}, "
        f"ends_with_CRLF={ends_crlf}, ends_with_CR_or_LF={ends_cr_or_lf}"
    )
