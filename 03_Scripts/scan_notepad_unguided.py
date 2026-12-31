import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
dmp_path = ROOT / '04_Extracted_Artifacts' / 'notepad_mem' / 'pid.256.dmp'
memmap_path = ROOT / '04_Extracted_Artifacts' / 'outputs' / 'memmap_256.txt'
vad_path = ROOT / '04_Extracted_Artifacts' / 'outputs' / 'vadinfo_256.txt'

# Load Notepad (PID 256) private PAGE_READWRITE VADs
vads = []
with open(vad_path, encoding='utf-8', errors='ignore') as f:
    for line in f:
        p = line.strip().split('\t')
        if len(p) >= 9 and p[0] == '256' and p[6] == 'PAGE_READWRITE' and p[8] == '1':
            vads.append((int(p[3], 16), int(p[4], 16)))

# Map private RW pages to file offsets in pid.256.dmp
pages = []
with open(memmap_path, encoding='utf-8', errors='ignore') as f:
    for line in f:
        p = line.strip().split('\t')
        if len(p) >= 4 and p[0].startswith('0x'):
            va, sz, fo = int(p[0], 16), int(p[2], 16), int(p[3], 16)
            if any(a <= va <= b for a, b in vads):
                pages.append((va, fo, sz))

# Extract all UTF-16LE strings (len >= 8) with no target search terms
hits = []
with open(dmp_path, 'rb') as df:
    for va, fo, sz in pages:
        df.seek(fo)
        buf = df.read(sz)
        for m in re.finditer(rb'(?:[\x20-\x7e\r\n]\x00){8,}', buf):
            s = m.group().decode('utf-16le', errors='ignore').strip()
            hits.append((va + m.start(), fo + m.start(), s))

# Exclude standard Windows/system boilerplate strings (no target search terms used)
exclude_boilerplate = [
    'c:\\', '\\windows', 'microsoft', 'http', 'system32', 'program files',
    'font', 'segoe', 'consolas', 'windows\\', 'appdata', 'desktop-',
    'intel64', 'amd64', 'allusers', 'english', 'united states',
    'pacific', 'standard', 'daylight',
]
u = [
    h for h in hits
    if ' ' in h[2]
    and not any(x in h[2].lower() for x in exclude_boilerplate)
    and len(h[2]) <= 80
]

print(f"Total UTF-16LE strings (len>=8) in private RW heap: {len(hits)}; all non-system phrases with spaces: {len(u)}")
for va, fo, s in u:
    print(f"  VA={hex(va)}  DumpOff={hex(fo)}  Text={s!r}")
