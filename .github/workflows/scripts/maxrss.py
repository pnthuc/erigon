#!/usr/bin/env python3
# go test -exec wrapper: append "<maxrss MiB> <seconds> <pkg dir> <start> <end>" to $MAXRSS_LOG
import os, resource, subprocess, sys, time

t0 = time.time()
rc = subprocess.call(sys.argv[1:])
t1 = time.time()
mib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024
pkg = os.path.relpath(os.getcwd(), os.environ.get("GITHUB_WORKSPACE", "/"))
with open(os.environ["MAXRSS_LOG"], "a") as f:
    f.write(f"{mib} {t1 - t0:.0f} {pkg} {t0:.0f} {t1:.0f}\n")
sys.exit(rc if rc >= 0 else 128 - rc)
