#!/usr/bin/env python3
"""Hand Credential Offers to the conformance suite for issuer_initiated plans.

Polls the suite for running test modules that wait at their credential_offer endpoint,
makes an offer with `komainu credential-offer create`, and sends it to that endpoint.
Each time a module waits at its credential_offer endpoint it gets one offer (happy-flow-multiple-clients waits twice). Runs until it is stopped (run.sh kills it) or --timeout passes.

usage: deliver_offers.py --suite URL --configuration ID --offer-cmd "CMD ..." [--by-reference]
Standard library only.
"""
import argparse
import json
import shlex
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE  # the suite's dev certificate is self-signed


def get_json(url):
    with urllib.request.urlopen(url, context=CTX, timeout=10) as resp:
        return json.load(resp)


def make_offer(cmd, configuration, by_reference):
    args = shlex.split(cmd) + ["credential-offer", "create", "--configuration", configuration, "--output", "json"]
    if by_reference:
        args.append("--by-reference")
    out = subprocess.run(args, check=True, capture_output=True, text=True).stdout
    return json.loads(out)["uri"]


def deliver(endpoint, offer_uri):
    # openid-credential-offer://?credential_offer=... : pass the query on to the suite endpoint.
    query = urllib.parse.urlsplit(offer_uri).query
    url = endpoint + ("&" if "?" in endpoint else "?") + query
    try:
        with urllib.request.urlopen(url, context=CTX, timeout=30) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--suite", required=True)
    p.add_argument("--configuration", required=True)
    p.add_argument("--offer-cmd", required=True, help="command that runs komainu, e.g. 'docker compose exec -T komainu komainu --config ...'")
    p.add_argument("--by-reference", action="store_true")
    p.add_argument("--timeout", type=int, default=0, help="seconds; 0: until killed")
    a = p.parse_args()
    suite = a.suite.rstrip("/") + "/"
    done = {}  # test id -> number of offers handed over
    deadline = time.time() + a.timeout if a.timeout else None
    while deadline is None or time.time() < deadline:
        try:
            for test_id in get_json(suite + "api/runner/running"):
                state = get_json(suite + "api/runner/" + test_id)
                endpoint = (state.get("exposed") or {}).get("credential_offer_endpoint")
                if not endpoint or get_json(suite + "api/info/" + test_id).get("status") != "WAITING":
                    continue
                waits = sum(1 for e in get_json(suite + "api/log/" + test_id) if e.get("src") == "VCIWaitForCredentialOffer")
                if done.get(test_id, 0) >= waits:
                    continue
                uri = make_offer(a.offer_cmd, a.configuration, a.by_reference)
                code = deliver(endpoint, uri)
                done[test_id] = waits
                print(f"offer for {state.get('name')} ({test_id}): HTTP {code}", flush=True)
        except (urllib.error.URLError, OSError, subprocess.CalledProcessError, ValueError) as e:
            print(f"deliver_offers: {e}", file=sys.stderr, flush=True)
        time.sleep(1)


main()
