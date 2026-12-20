import os, sys
from common import build
conc = int(sys.argv[1]); pre = int(sys.argv[2]) or None; idle = float(sys.argv[3])
build(conc, pre, idle).run_sync()
