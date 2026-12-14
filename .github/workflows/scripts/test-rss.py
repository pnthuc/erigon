#!/usr/bin/env python3
# usage: test-rss.py <test binary> [args...]; run it, report RSS per top-level test
import re, subprocess, sys, threading, time

p = subprocess.Popen(sys.argv[1:], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
running, start, peak, order = set(), {}, {}, []
lock = threading.Lock()
overall = 0
timeline = []

def rss():
    try:
        with open(f"/proc/{p.pid}/status") as f:
            for l in f:
                if l.startswith("VmRSS:"):
                    return int(l.split()[1]) // 1024
    except OSError:
        pass
    return 0

def sample():
    global overall
    t0 = time.time()
    while p.poll() is None:
        r = rss()
        with lock:
            overall = max(overall, r)
            for t in running:
                peak[t] = max(peak.get(t, 0), r)
            timeline.append((int(time.time() - t0), r, sorted(running)[:3]))
        time.sleep(0.5)

threading.Thread(target=sample, daemon=True).start()
ev = re.compile(r"^\s*(=== RUN|=== CONT|=== PAUSE|--- PASS:|--- FAIL:|--- SKIP:)\s+(\S+)")
for line in p.stdout:
    sys.stdout.write(line)
    m = ev.match(line)
    if not m:
        continue
    kind, name = m.group(1), m.group(2).split("/")[0]
    with lock:
        if kind in ("=== RUN", "=== CONT"):
            if name not in start:
                start[name] = rss()
                order.append(name)
            running.add(name)
        elif kind == "=== PAUSE" or not line.startswith(" "):
            running.discard(name)
p.wait()
print(f"RSSREPORT exit={p.returncode} peak={overall} MiB")
for t in sorted(order, key=lambda t: -(peak.get(t, 0) - start[t]))[:15]:
    print(f"RSSREPORT grow={peak.get(t, 0) - start[t]:6d} peak={peak.get(t, 0):6d} start={start[t]:6d} {t}")
for i in range(0, len(timeline), max(1, len(timeline) // 40)):
    s, r, ts = timeline[i]
    print(f"RSSTIMELINE {s:5d}s {r:6d} MiB {' '.join(ts)}")
sys.exit(p.returncode)
