#!/usr/bin/env python3
"""list.py KERNEL LOG...: the allocations under spinlocks that the HELD lines of the logs name, by the place of each."""
import re,subprocess,sys
from collections import defaultdict
kernel,logs=sys.argv[1],sys.argv[2:]
rows=[]
for log in logs:
    for line in open(log,errors="replace"):
        m=re.search(r"HELD (\d+) (\d+) (.*?) \|((?: [0-9a-f]+)+)",line)
        if m: rows.append((int(m[1]),int(m[2]),m[3].split(),[int(c,16) for c in m[4].split() if c!="0"]))
want=sorted({c-1 for r in rows for c in r[3]})
out=subprocess.run(["llvm-symbolizer","--obj",kernel,"--inlines"],input="".join(f"{a:#x}\n" for a in want),capture_output=True,text=True).stdout
names={}
for a,part in zip(want,out.split("\n\n")):
    l=part.strip().splitlines(); names[a]=[(re.sub(r"<[^<>]*>","",re.sub(r"<[^<>]*>","",f)),re.sub(r"^.*?/(?=crates/)","",p).rsplit(":",1)[0]) for f,p in zip(l[::2],l[1::2])]
SKIP=("mm/heap.rs","mm/frame.rs","sync/held.rs","kernel/src/calls.rs","crates/backtrace")
groups=defaultdict(lambda:[0,0,set(),None])
for count,size,places,calls in rows:
    frames=[f for c in calls for f in names.get(c-1,[])]
    own=[f for f in frames if f[1].startswith("crates/") and not any(s in f[1] for s in SKIP)]
    if not own: own=[("?","?")]
    g=groups[(own[0][1],own[0][0],places[0] if places else "?")]
    g[0]+=count; g[1]+=1; g[2].add(size)
    if g[3] is None: g[3]=own[1:7]
print(len(rows),"stacks",len(groups),"places")
for (at,f,lock),(count,stacks,sizes,rest) in sorted(groups.items()):
    print(f"{at} {f} | lock {lock} | n={count} sizes={sorted(sizes)[:4]} | "+" < ".join(f"{p.split('/src/')[-1]}" for _,p in rest))
