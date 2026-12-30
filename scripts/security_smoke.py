"""Read-only security smoke checks for a CyberAgent-X deployment."""
import argparse
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


def fetch(url: str, token: str | None, timeout: float):
    headers = {"User-Agent": "CyberAgent-X-SecuritySmoke/1.0"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = Request(url, headers=headers)
    try:
        with urlopen(request, timeout=timeout) as response:
            return response.status
    except HTTPError as exc:
        return exc.code
    except (URLError, TimeoutError, OSError):
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--token", default=None, help="Optional viewer token; avoid shell history in production.")
    parser.add_argument("--expect-auth", action="store_true")
    parser.add_argument("--allow-remote", action="store_true")
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()
    parsed = urlparse(args.url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        parser.error("--url must be an absolute HTTP(S) URL")
    if parsed.hostname not in {"127.0.0.1", "localhost", "::1"} and not args.allow_remote:
        parser.error("Remote checks require --allow-remote and explicit authorization.")

    checks = {
        "liveness": fetch(args.url.rstrip("/") + "/health/live", None, args.timeout),
        "readiness": fetch(args.url.rstrip("/") + "/health/ready", None, args.timeout),
        "protected_assessments_without_token": fetch(args.url.rstrip("/") + "/api/v1/assessments", None, args.timeout),
    }
    if args.token:
        checks["protected_assessments_with_token"] = fetch(
            args.url.rstrip("/") + "/api/v1/assessments", args.token, args.timeout
        )
    failures = []
    if checks["liveness"] != 200:
        failures.append("liveness")
    if checks["readiness"] != 200:
        failures.append("readiness")
    expected_unauthorized = checks["protected_assessments_without_token"] == 401
    if args.expect_auth and not expected_unauthorized:
        failures.append("authentication_not_enforced")
    if args.token and checks["protected_assessments_with_token"] not in {200, 204}:
        failures.append("viewer_token_access")
    print(json.dumps({"checks": checks, "failures": failures}, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
