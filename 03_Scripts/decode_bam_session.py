import datetime
import pathlib
import re
import struct

ROOT = pathlib.Path(__file__).resolve().parent.parent
BAM_PATH = ROOT / "04_Extracted_Artifacts" / "outputs" / "bam_raw.txt"
EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
WINDOW_START = "2026-12-17 03:20:00"
WINDOW_END = "2026-12-17 03:28:00"

lines = BAM_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
by_sid = {}

for i, line in enumerate(lines):
    if "\tREG_BINARY\t" not in line or "\\bam\\" not in line.lower():
        continue
    parts = line.split("\t")
    if len(parts) < 5 or i + 1 >= len(lines):
        continue
    sid = parts[3].rsplit("\\", 1)[-1]
    name = parts[4]
    hex_bytes = re.findall(r"\b[0-9a-fA-F]{2}\b", lines[i + 1][:48])
    if len(hex_bytes) < 8:
        continue
    filetime = struct.unpack("<Q", bytes.fromhex("".join(hex_bytes[:8])))[0]
    if filetime == 0:
        continue
    dt = EPOCH + datetime.timedelta(microseconds=filetime // 10)
    dt_str = dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    if WINDOW_START <= dt_str <= WINDOW_END:
        by_sid.setdefault(sid, []).append((dt_str, name))

print(f"BAM entries ({WINDOW_START} to {WINDOW_END} UTC) decoded from {BAM_PATH}:")
for sid in sorted(by_sid):
    print(f"\nSID: {sid}")
    for dt_str, name in sorted(by_sid[sid]):
        print(f"  {dt_str} UTC | {name}")
