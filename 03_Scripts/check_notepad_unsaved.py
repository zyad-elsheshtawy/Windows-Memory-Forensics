import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
dmp_path = ROOT / '04_Extracted_Artifacts' / 'notepad_mem' / 'pid.256.dmp'
memmap_path = ROOT / '04_Extracted_Artifacts' / 'outputs' / 'memmap_256.txt'
vad_path = ROOT / '04_Extracted_Artifacts' / 'outputs' / 'vadinfo_256.txt'

# Load Notepad private PAGE_READWRITE VADs
priv_vads = []
with open(vad_path, encoding='utf-8', errors='ignore') as f:
    for line in f:
        p = line.strip().split('\t')
        if len(p) >= 9 and p[0] == '256' and p[6] == 'PAGE_READWRITE' and p[8] == '1':
            priv_vads.append((int(p[3], 16), int(p[4], 16)))

# Map private RW pages to file offsets in pid.256.dmp
pages = []
with open(memmap_path, encoding='utf-8', errors='ignore') as f:
    for line in f:
        p = line.strip().split('\t')
        if len(p) >= 4 and p[0].startswith('0x'):
            va, sz, fo = int(p[0], 16), int(p[2], 16), int(p[3], 16)
            if any(vs <= va <= ve for vs, ve in priv_vads):
                pages.append((va, fo, sz))

print(f"Scanning Notepad (PID 256) private RW heap: {len(pages)} pages ({sum(x[2] for x in pages)} bytes)")

u16_hits = []
asc_hits = []
targets = ['*Untitled - Notepad', 'Vault key', 'Blue_Harb', 'Ln 2, Col 1']

with open(dmp_path, 'rb') as df:
    for va, fo, sz in pages:
        df.seek(fo)
        buf = df.read(sz)
        for m in re.finditer(rb'(?:[\x20-\x7e\r\n]\x00){6,}', buf):
            s = m.group().decode('utf-16le', errors='ignore').strip()
            if any(t in s for t in targets):
                u16_hits.append((va + m.start(), fo + m.start(), s))
        for m in re.finditer(rb'[\x20-\x7e]{6,}', buf):
            s = m.group().decode('ascii', errors='ignore').strip()
            if any(t in s for t in targets):
                asc_hits.append((va + m.start(), fo + m.start(), s))

print("\n[UTF-16LE Matches in Notepad Private Heap]")
for va, fo, s in u16_hits:
    print(f"  VA={hex(va)}  DumpOff={hex(fo)}  Text={s!r}")

print(f"\n[ASCII Matches in Notepad Private Heap] Count = {len(asc_hits)}")
for va, fo, s in asc_hits:
    print(f"  VA={hex(va)}  DumpOff={hex(fo)}  Text={s!r}")
