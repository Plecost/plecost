from streaq import Worker


def build_worker(redis_url: str, concurrency: int, signing_secret: str) -> Worker:
    worker = Worker(redis_url=redis_url, concurrency=concurrency, signing_secret=signing_secret)

    @worker.task(max_tries=1)
    async def scan(url: str) -> str:
        return url.upper()

    return worker
