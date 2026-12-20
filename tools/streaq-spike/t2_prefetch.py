import asyncio, os, subprocess, sys, time
from common import build

def spawn(wid):  # idle_timeout=5 also checks a live worker's running/buffered tasks are not stolen (tasks last 10s)
    return subprocess.Popen([sys.executable, "run_worker.py", "1", "1", "5"], env={**os.environ, "WID": wid, "SPIKE_LOG": "t2.log"})

async def main():
    api = build()
    async with api:
        ws = [spawn("A"), spawn("B")]; await asyncio.sleep(4)
        t0 = time.time()
        ts = [await api.long.enqueue(10, f"task{i}").start() for i in range(4)]
        for _ in range(8):
            await asyncio.sleep(4)
            print(f"[{time.time()-t0:5.1f}s]", [await api.status_by_id(t.id) for t in ts], flush=True)
        for t in ts:
            r = await api.result_by_id(t.id, timeout=5); print(t.id[:6], r.success, r.worker_id, r.tries, f"start+{r.start_time/1000-t0:.1f} fin+{r.finish_time/1000-t0:.1f}" if r.start_time < 1e14 else r.start_time)
        for w in ws: w.terminate(); w.wait()
asyncio.run(main())
