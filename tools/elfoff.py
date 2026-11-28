"""Translate ELF core file offsets to guest physical addresses.
usage: elfoff.py DUMP.elf < "fileoffset:rest" lines  ->  "physaddr:rest" lines"""
import struct, sys, bisect
f = open(sys.argv[1], 'rb')
eh = f.read(64)
phoff, = struct.unpack_from('<Q', eh, 0x20)
phentsize, phnum = struct.unpack_from('<HH', eh, 0x36)
segs = []
f.seek(phoff)
for _ in range(phnum):
    p_type, _flags, off, _v, paddr, filesz, _m, _a = struct.unpack('<IIQQQQQQ', f.read(phentsize))
    if p_type == 1 and filesz:
        segs.append((off, filesz, paddr))
segs.sort()
starts = [s[0] for s in segs]
for line in sys.stdin:
    off, rest = line.rstrip('\n').split(':', 1)
    off = int(off)
    i = bisect.bisect_right(starts, off) - 1
    if i < 0 or off >= segs[i][0] + segs[i][1]:
        print(f"UNMAPPED:{rest}"); continue
    print(f"{off - segs[i][0] + segs[i][2]}:{rest}")
