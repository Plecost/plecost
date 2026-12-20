import asyncio, os, subprocess, sys, time
from common import build

async def main():
    api = build()
    async with api:
        w = subprocess.Popen([sys.executable, "run_worker.py", "1", "0", "60"], env={**os.environ, "WID": "A", "SPIKE_LOG": "t3.log"})
        await asyncio.sleep(4)
        t = await api.long.enqueue(120, "abortme").start(); q = await api.long.enqueue(5, "queued-behind").start()
        await asyncio.sleep(3); print("before:", await api.status_by_id(t.id), await api.status_by_id(q.id))
        t0 = time.time(); ok = await api.abort_by_id(t.id, timeout=5); print(f"abort_by_id(timeout=5) -> {ok} in {time.time()-t0:.2f}s")
        print("status:", await api.status_by_id(t.id))
        r = await api.result_by_id(t.id, timeout=5)
        print("result: success=%s exception=%r type=%s" % (r.success, r.exception, type(r.exception).__name__))
        # abort a queued task with timeout=0 (not running yet: put 2 behind a long one)
        t2 = await api.long.enqueue(60, "second-long").start(); q2 = await api.long.enqueue(5, "queued2").start()
        await asyncio.sleep(2)
        print("queued2 before abort:", await api.status_by_id(q2.id))
        print("abort_by_id(queued2, timeout=0) ->", await api.abort_by_id(q2.id, timeout=0))
        await asyncio.sleep(1); print("queued2 status:", await api.status_by_id(q2.id))
        await api.abort_by_id(t2.id, timeout=5)
        await asyncio.sleep(8)
        print("queued2 final:", await api.status_by_id(q2.id))
        try:
            r = await api.result_by_id(q2.id, timeout=3); print("queued2 result", r.success, repr(r.exception))
        except TimeoutError: print("queued2 result TIMEOUT")
        w.terminate(); w.wait()
asyncio.run(main())
