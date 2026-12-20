import asyncio, os, subprocess, sys, time
from common import build

def spawn(wid):
    return subprocess.Popen([sys.executable, "run_worker.py", "1", "1", "5"], env={**os.environ, "WID": wid, "SPIKE_LOG": "t2b.log"})

async def main():
    api = build()
    async with api:
        a = spawn("A"); await asyncio.sleep(4); t0 = time.time()
        ts = [await api.long.enqueue(10, f"task{i}").start() for i in range(3)]
        await asyncio.sleep(3); b = spawn("B"); print(f"[{time.time()-t0:4.1f}s] B started (idle) while A runs task0 and buffers one", flush=True)
        await asyncio.sleep(30)
        for t in ts:
            r = await api.result_by_id(t.id, timeout=5); print(r.worker_id, f"start+{r.start_time/1000-t0:.1f} fin+{r.finish_time/1000-t0:.1f}")
        for w in (a, b): w.terminate(); w.wait()
asyncio.run(main())
