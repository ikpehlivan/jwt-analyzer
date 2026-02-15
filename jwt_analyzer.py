#!/usr/bin/env python3
import argparse
import base64
import json
import time
import hmac
import hashlib
from pathlib import Path
from typing import Dict, Any

import jwt


def base64url_decode(input_str):
    padding = '=' * (4 - len(input_str) % 4)
    return base64.urlsafe_b64decode(input_str + padding)


def decode_without_verification(token: str) -> Dict[str, Any]:
    header_b64, payload_b64, _ = token.split('.')
    header = json.loads(base64url_decode(header_b64))
    payload = json.loads(base64url_decode(payload_b64))
    return header, payload


def check_alg_none(header: Dict[str, Any]) -> Dict[str, Any]:
    if header.get("alg", "").lower() == "none":
        return {"vulnerable": True, "issue": "alg=none detected"}
    return {"vulnerable": False}


def check_expiration(payload: Dict[str, Any]) -> Dict[str, Any]:
    exp = payload.get("exp")
    if not exp:
        return {"valid": "no exp claim"}

    current = int(time.time())
    if current > exp:
        return {"valid": False, "issue": "Token expired"}
    return {"valid": True}


def brute_force_secret(token: str, wordlist_path: str) -> Dict[str, Any]:
    header = jwt.get_unverified_header(token)
    if header.get("alg") != "HS256":
        return {"brute_force": "Not HS256 - skipped"}

    secrets = Path(wordlist_path).read_text().splitlines()

    for secret in secrets:
        try:
            jwt.decode(token, secret, algorithms=["HS256"])
            return {"brute_force": "Weak secret found", "secret": secret}
        except jwt.InvalidTokenError:
            continue

    return {"brute_force": "No weak secret found"}


def analyze_token(token: str, wordlist: str) -> Dict[str, Any]:
    results = {}

    header, payload = decode_without_verification(token)
    results["header"] = header
    results["payload"] = payload

    results["alg_none_check"] = check_alg_none(header)
    results["expiration_check"] = check_expiration(payload)
    results["weak_secret_check"] = brute_force_secret(token, wordlist)

    return results


def main():
    parser = argparse.ArgumentParser(description="JWT Analyzer Tool")
    parser.add_argument("-t", "--token", required=True, help="JWT token")
    parser.add_argument("-w", "--wordlist", default="wordlists/common_secrets.txt",
                        help="Path to wordlist")

    args = parser.parse_args()

    results = analyze_token(args.token, args.wordlist)

    print(json.dumps(results, indent=4))


if __name__ == "__main__":
    main()
