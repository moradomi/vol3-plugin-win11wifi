"""Keep only memmap rows covering given physical addresses.
usage: vol -r csv ... windows.memmap --pid PID | pagefilter.py PID 0xPHYS [...]  ->  pid,phys,virt"""
import sys, csv
targets = [int(x, 0) for x in sys.argv[2:]]
pid = sys.argv[1]
for r in csv.DictReader(sys.stdin):
    try: pa, sz, va = int(r['Physical'], 16), int(r['Size'], 16), int(r['Virtual'], 16)
    except (KeyError, ValueError): continue
    for t in targets:
        if pa <= t < pa + sz:
            print(f"{pid},{t:#x},{va + t - pa:#x}")
