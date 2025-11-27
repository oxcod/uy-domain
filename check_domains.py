#!/usr/bin/env python3
"""
Brute force check of 2-letter and 2-digit .uy domains against
https://www.hostingenlaweb.com/clientes/index.php?rp=/domain/check
using the same headers/cookies as the provided curl example.
"""

import itertools
import json
import os
import string
import sys
import time
from typing import Dict, Iterable, List, Optional, TextIO, Tuple

import requests

# Endpoint and request settings derived from the supplied curl command.
BASE_URL = "https://www.hostingenlaweb.com/clientes/index.php?rp=/domain/check"
REQUEST_INTERVAL_SECONDS = 1.0  # obey rate limit: 1 request / second
TIMEOUT_SECONDS = 30
OUTPUT_FILE = "available_domains.txt"
STATE_FILE = "progress_state.json"
RESULT_LOG_FILE = "all_results.txt"
DEBUG_UNKNOWN_FILE = "debug_unknown.txt"
PROGRESS_LOG_FILE = "progress.log"

HEADERS = {
    "accept": "*/*",
    "accept-language": "zh-CN,zh;q=0.9,en;q=0.8,zh-TW;q=0.7,es;q=0.6",
    "cache-control": "no-cache",
    "content-type": "application/x-www-form-urlencoded; charset=UTF-8",
    "dnt": "1",
    "origin": "https://www.hostingenlaweb.com",
    "pragma": "no-cache",
    "priority": "u=1, i",
    "referer": "https://www.hostingenlaweb.com/clientes/cart.php?a=add&domain=register&query=yu.uy",
    "sec-ch-ua": '"Chromium";v="142", "Google Chrome";v="142", "Not_A Brand";v="99"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "sec-fetch-dest": "empty",
    "sec-fetch-mode": "cors",
    "sec-fetch-site": "same-origin",
    "user-agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
    ),
    "x-requested-with": "XMLHttpRequest",
}

# Cookies copied from the provided curl command. Replace with fresh values if they expire.
COOKIES = {
    "_ga": "GA1.2.645935091.1763976560",
    "_gid": "GA1.2.830221690.1763976561",
    "WHMCSea5C5T8pxFhu": "80ba6044fe0bd0ae584dcad8460eb292",
    "_ga_R73CP76XF6": "GS2.1.s1763976560$o1$g1$t1763976596$j24$l0$h0",
}

# Token pulled from the provided form data. Replace if the session/token changes.
TOKEN = " <your token>"


def build_session() -> requests.Session:
    """Reuse a single session to keep cookies/headers consistent."""
    session = requests.Session()
    session.trust_env = False  # ignore system proxy env vars
    session.headers.update(HEADERS)
    session.cookies.update(COOKIES)
    return session


def generate_letter_domains() -> List[str]:
    """Return all 2-letter lowercase combinations (aa.uy ... zz.uy)."""
    combos = (
        "".join(pair) for pair in itertools.product(string.ascii_lowercase, repeat=2)
    )
    return [f"{name}.uy" for name in combos]


def generate_digit_domains() -> List[str]:
    """Return all 2-digit combinations (00.uy ... 99.uy)."""
    return [f"{i:02d}.uy" for i in range(100)]


def generate_mixed_domains() -> List[str]:
    """
    Return all 2-character alphanumeric combinations that contain
    at least one letter and one digit (e.g., a1.uy, 7b.uy).
    """
    chars = string.ascii_lowercase + string.digits
    combos = ("".join(pair) for pair in itertools.product(chars, repeat=2))
    mixed = [
        c
        for c in combos
        if any(ch.isalpha() for ch in c) and any(ch.isdigit() for ch in c)
    ]
    return [f"{name}.uy" for name in mixed]


def load_state() -> Dict[str, int]:
    """Load progress state from disk, or return empty dict if none."""
    if not os.path.exists(STATE_FILE):
        return {}
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return {k: int(v) for k, v in data.items()}
    except (OSError, ValueError, json.JSONDecodeError):
        return {}


def save_state(state: Dict[str, int]) -> None:
    """Persist progress state to disk."""
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
    except OSError:
        pass


def parse_status(response_text: str) -> str:
    """
    Heuristic to map the response to a status string.
    Tries to detect 'available' vs 'unavailable' keywords when structured JSON is unknown.
    """
    text = response_text.lower()
    if "available" in text and "unavailable" not in text:
        return "available"
    if "unavailable" in text or "taken" in text:
        return "unavailable"
    return "unknown"


def check_domain(session: requests.Session, domain: str) -> Tuple[str, str]:
    """Send the POST request to check a single domain, returning (status, raw_response_text)."""
    data = {
        "token": TOKEN,
        "a": "checkDomain",
        "domain": domain,
        "type": "domain",
    }

    resp = session.post(BASE_URL, data=data, timeout=TIMEOUT_SECONDS)
    resp.raise_for_status()

    # Some WHMCS installs return JSON; fall back to heuristic on text.
    try:
        payload: Dict = resp.json()
        status: Optional[str] = None

        # Common WHMCS format: payload["result"] is a list with domain info.
        result = payload.get("result")
        if isinstance(result, list) and result:
            entry = result[0] if isinstance(result[0], dict) else None
            if isinstance(entry, dict):
                is_available = entry.get("isavailable") or entry.get("isAvailable")
                entry_status = entry.get("status")
                if is_available is True:
                    status = "available"
                elif is_available is False:
                    status = "unavailable"
                elif entry_status:
                    status = str(entry_status).lower()
        elif isinstance(result, dict):
            is_available = result.get("isavailable") or result.get("isAvailable")
            entry_status = result.get("status")
            if is_available is True:
                status = "available"
            elif is_available is False:
                status = "unavailable"
            elif entry_status:
                status = str(entry_status).lower()

        # Fallbacks if status still unknown.
        if status is None:
            status = (
                payload.get("status")
                or ("available" if payload.get("available") else None)
                or payload.get("result")
            )
            status = str(status).lower() if status is not None else None

        if status is None:
            status = "unknown"
    except ValueError:
        status = parse_status(resp.text)

    return status, resp.text


def run_batch(domains: Iterable[str], label: str) -> List[str]:
    """
    Check each domain with a 1s pause between requests.
    Prints progress in-place and returns a list of available domains.
    """
    domain_list = list(domains)
    total = len(domain_list)
    available: List[str] = []
    session = build_session()

    state = load_state()
    start_at = int(state.get(label, 0))

    log_file: Optional[TextIO] = None
    result_log: Optional[TextIO] = None
    debug_log: Optional[TextIO] = None
    progress_log: Optional[TextIO] = None
    try:
        log_file = open(OUTPUT_FILE, "a", encoding="utf-8")
        log_file.write(f"# {label} start (resume from {start_at})\n")
    except OSError:
        log_file = None  # continue even if logging fails
    try:
        result_log = open(RESULT_LOG_FILE, "a", encoding="utf-8")
        result_log.write(f"# {label} start (resume from {start_at})\n")
    except OSError:
        result_log = None
    try:
        debug_log = open(DEBUG_UNKNOWN_FILE, "a", encoding="utf-8")
        debug_log.write(f"# {label} start (resume from {start_at})\n")
    except OSError:
        debug_log = None
    try:
        progress_log = open(PROGRESS_LOG_FILE, "a", encoding="utf-8")
        progress_log.write(f"# {label} start (resume from {start_at})\n")
    except OSError:
        progress_log = None

    for idx, domain in enumerate(domain_list[start_at:], start_at + 1):
        raw_response = ""
        try:
            status, raw_response = check_domain(session, domain)
        except Exception as exc:  # keep going if one request fails
            status = f"error: {exc}"

        if status == "available":
            available.append(domain)
            if log_file:
                log_file.write(f"{domain}\n")
                log_file.flush()

        if result_log:
            result_log.write(f"{domain},{status}\n")
            result_log.flush()

        if debug_log and (status == "unknown" or status.startswith("error")):
            debug_log.write(f"# {label} {domain} -> {status}\n{raw_response}\n---\n")
            debug_log.flush()

        percent = idx / total * 100
        progress = f"[{label:10}] {idx:4}/{total:<4} ({percent:6.2f}%) {domain:<10} -> {status}"
        print(progress, flush=True)
        if progress_log:
            progress_log.write(progress + "\n")
            progress_log.flush()

        state[label] = idx  # save last processed index for this label
        save_state(state)

        time.sleep(REQUEST_INTERVAL_SECONDS)

    print()  # move to a new line after progress output
    if log_file:
        log_file.write(f"# {label} end; found {len(available)}\n\n")
        log_file.flush()
        log_file.close()
    if result_log:
        result_log.write(f"# {label} end\n\n")
        result_log.flush()
        result_log.close()
    if debug_log:
        debug_log.write(f"# {label} end\n\n")
        debug_log.flush()
        debug_log.close()
    if progress_log:
        progress_log.write(f"# {label} end\n\n")
        progress_log.flush()
        progress_log.close()
    return available


def main() -> None:
    # Quick single test before batch scanning.
    print("Quick test: ddd.uy")
    test_available = run_batch(["ddd.uy"], label="single-ddd")
    print(f"ddd.uy test complete. Available: {len(test_available)}")

    print("Starting 2-letter domain sweep...")
    letter_available = run_batch(generate_letter_domains(), label="letters")
    print(f"2-letter sweep complete. Available: {len(letter_available)}")
    if letter_available:
        print("Available 2-letter domains:")
        for domain in letter_available:
            print(f"  {domain}")

    print("\nStarting 2-digit domain sweep...")
    digit_available = run_batch(generate_digit_domains(), label="digits")
    print(f"2-digit sweep complete. Available: {len(digit_available)}")
    if digit_available:
        print("Available 2-digit domains:")
        for domain in digit_available:
            print(f"  {domain}")

    print("\nStarting 2-char mixed (letter+digit) domain sweep...")
    mixed_available = run_batch(generate_mixed_domains(), label="mixed")
    print(f"2-char mixed sweep complete. Available: {len(mixed_available)}")
    if mixed_available:
        print("Available mixed domains:")
        for domain in mixed_available:
            print(f"  {domain}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped by user.", file=sys.stderr)
