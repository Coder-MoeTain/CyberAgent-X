"""Bounded, read-only HTTP load probe for an authorized CyberAgent-X deployment."""
import argparse
import json
import statistics
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.error import URLError
from urllib.request import Request, urlopen
from urllib.parse import urlparse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8000/health/ready")
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--allow-remote", action="store_true")
    args = parser.parse_args()
    parsed = urlparse(args.url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        parser.error("--url must be an absolute HTTP(S) URL")
    if parsed.hostname not in {"127.0.0.1", "localhost", "::1"} and not args.allow_remote:
        parser.error("Remote load tests require --allow-remote and explicit authorization.")
    if not 1 <= args.requests <= 10000 or not 1 <= args.concurrency <= 100:
        parser.error("requests must be 1..10000 and concurrency 1..100")
    if not 0.5 <= args.timeout <= 30:
        parser.error("timeout must be 0.5..30 seconds")

    def request_once(_):
        started = time.perf_counter()
        try:
            request = Request(args.url, headers={"User-Agent": "CyberAgent-X-LoadProbe/1.0"})
            with urlopen(request, timeout=args.timeout) as response:
                response.read(4096)
                return response.status, (time.perf_counter() - started) * 1000, None
        except (URLError, TimeoutError, OSError) as exc:
            return 0, (time.perf_counter() - started) * 1000, type(exc).__name__

    results = []
    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        futures = [pool.submit(request_once, i) for i in range(args.requests)]
        for future in as_completed(futures):
            results.append(future.result())
    latencies = sorted(item[1] for item in results)
    successes = sum(200 <= item[0] < 400 for item in results)
    def percentile(p):
        return latencies[min(len(latencies) - 1, int((len(latencies) - 1) * p))]
    elapsed = sum(latencies) / 1000
    print(json.dumps({
        "url": args.url,
        "requests": args.requests,
        "concurrency": args.concurrency,
        "successful": successes,
        "errors": args.requests - successes,
        "p50_ms": round(statistics.median(latencies), 2),
        "p95_ms": round(percentile(0.95), 2),
        "p99_ms": round(percentile(0.99), 2),
        "max_ms": round(max(latencies), 2),
        "status_codes": {str(code): sum(1 for item in results if item[0] == code)
                         for code in sorted({item[0] for item in results})},
    }, indent=2))
    return 0 if successes == args.requests else 1


if __name__ == "__main__":
    raise SystemExit(main())
