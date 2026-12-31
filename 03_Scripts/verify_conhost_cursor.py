import pathlib, re, struct

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "04_Extracted_Artifacts" / "deep_verify_data"
CONSOLES_PATH = DATA / "consoles.txt"
MEMMAP_PATH   = DATA / "memmap_3640.txt"
DMP_PATH      = DATA / "pid.3640.dmp"

# 1. Dynamically locate conhost.exe (PID 3640) ScreenBuffer_0 VA and screen text from consoles.txt
lines = CONSOLES_PATH.read_text(encoding="utf-8", errors="ignore").splitlines()
sb_va = None
screen_x = None
screen_y = None
dump_rows = []
in_3640 = False
in_dump = False
for ln in lines:
    if "\t3640\tconhost.exe\t" in ln or ln.startswith("3640\tconhost.exe\t"):
        in_3640 = True
    if in_3640:
        if "ScreenBuffer_0\t" in ln and sb_va is None:
            m = re.search(r"0x[0-9a-fA-F]+$", ln.split("\t")[4])
            if m:
                sb_va = int(m.group(0), 16)
        elif "ScreenBuffer_0.ScreenX\t" in ln:
            screen_x = int(ln.split("\t")[-1])
        elif "ScreenBuffer_0.ScreenY\t" in ln:
            screen_y = int(ln.split("\t")[-1])
        elif "ScreenBuffer_0.Dump\t" in ln:
            in_dump = True
            dump_rows.append(ln.split("\t")[-1])
        elif in_dump:
            if "\tconhost.exe\t" in ln:
                in_dump = False
            else:
                dump_rows.append(ln)

# Trim trailing empty rows
while dump_rows and dump_rows[-1] == "":
    dump_rows.pop()

# 2. Load conhost.exe (PID 3640) virtual-to-file page map
page_map = {}
for ln in MEMMAP_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
    p = ln.strip().split("\t")
    if len(p) >= 4 and p[0].startswith("0x"):
        page_map[int(p[0], 16)] = (int(p[3], 16), int(p[2], 16))

def read_va(f, va, length):
    out = bytearray()
    cur = va
    while len(out) < length:
        base = cur & ~0xFFF
        off = cur & 0xFFF
        if base not in page_map:
            return None
        fo, _ = page_map[base]
        take = min(length - len(out), 0x1000 - off)
        f.seek(fo + off)
        out.extend(f.read(take))
        cur += take
    return bytes(out)

print(f"conhost.exe (PID 3640) ScreenBuffer_0 VA = {hex(sb_va)} ({screen_x}x{screen_y})")
print("\n[1] PowerShell ScreenBuffer_0 Rows (0-indexed from windows.consoles):")
for idx, r in enumerate(dump_rows):
    if idx >= 11:
        print(f"  Row {idx:2d} (len={len(r):3d}): {r}")

with DMP_PATH.open("rb") as f:
    sb = read_va(f, sb_va, 0x80)
    tb_va = struct.unpack_from("<Q", sb, 0x38)[0]
    tb = read_va(f, tb_va, 0x60)

cur_va = tb_va + 0x30
rows_y  = struct.unpack_from("<H", tb, 0x20)[0]
parent_tb = struct.unpack_from("<Q", tb, 0x28)[0]
cur_x, cur_y = struct.unpack_from("<hh", tb, 0x30)
has_moved, is_vis, is_on = tb[0x34], tb[0x35], tb[0x36]
ul_size = struct.unpack_from("<I", tb, 0x44)[0]

print(f"\n[2] Live Cursor Object inside TextBuffer (VA {hex(tb_va)} -> Cursor @ {hex(cur_va)}):")
for rel in (0x20, 0x30, 0x40):
    chunk = tb[rel:rel+16]
    hx = " ".join(f"{b:02x}" for b in chunk)
    print(f"  {hex(tb_va + rel)} (+0x{rel:02x}): {hx}")

last_row_idx = len(dump_rows) - 1
last_row_len = len(dump_rows[last_row_idx])
print(f"\n[3] Decoded Live Hardware Cursor Fields (from conhost.exe PID 3640):")
print(f"  TextBuffer.Rows (Y)    = {rows_y} (matches ScreenY={screen_y}: {rows_y == screen_y})")
print(f"  Cursor._parentBuffer   = {hex(parent_tb)} (matches TextBuffer: {parent_tb == tb_va})")
print(f"  Cursor._cPosition.X    = {cur_x} (0x{cur_x:04x}) | len(Row {last_row_idx}) = {last_row_len} (exact match: {cur_x == last_row_len})")
print(f"  Cursor._cPosition.Y    = {cur_y} (0x{cur_y:04x}) | last non-empty Row = {last_row_idx} (exact match: {cur_y == last_row_idx})")
print(f"  Cursor flags           = _fHasMoved={has_moved}, _fIsVisible={is_vis}, _fIsOn={is_on}, _ulSize={ul_size}%")
