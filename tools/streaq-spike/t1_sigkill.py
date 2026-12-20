import asyncio, os, signal, subprocess, sys, time
from common import build

def spawn(wid, idle=10):
    return subprocess.Popen([sys.executable, "run_worker.py", "1", "0", str(idle)], env={**os.environ, "WID": wid, "SPIKE_LOG": "t1.log"})

async def probe(api, tid, t0, label):
    st = await api.status_by_id(tid)
    try:
        r = await api.result_by_id(tid, timeout=2); res = f"success={r.success} " + (f"result={r.result!r}" if r.success else f"exception={r.exception!r}") + f" tries={r.tries} worker={r.worker_id}"
    except TimeoutError:
        res = "result_by_id TIMEOUT(2s)"
    print(f"[{time.time()-t0:6.1f}s] {label}: status={st} {res}", flush=True)

async def main():
    api = build()
    async with api:
        wa = spawn("A"); await asyncio.sleep(4)
        t = await api.long.enqueue(300, "t1").start(); tid = t.id; t0 = time.time()
        await asyncio.sleep(3); await probe(api, tid, t0, "running on A")
        wa.kill(); wa.wait(); print(f"[{time.time()-t0:6.1f}s] SIGKILLed worker A pid {wa.pid}", flush=True)
        await probe(api, tid, t0, "just after kill")
        await asyncio.sleep(10); await probe(api, tid, t0, "10s after kill, no live worker")
        wb = spawn("B"); print(f"[{time.time()-t0:6.1f}s] started worker B (idle_timeout=10)", flush=True)
        try:
            for i in range(14):
                await asyncio.sleep(5); await probe(api, tid, t0, f"poll{i}")
        finally:
            wb.terminate(); wb.wait()
asyncio.run(main())
