#!/usr/bin/env python3
"""CLI for the soulshale-native plugin API, authenticated via Keycloak.

Human login uses the OAuth 2.0 device authorization flow against the
`soulshale-plugin-api-cli` client in the dedicated Keycloak `soulshale` realm: run
`login`, open the printed URL, enter the code, sign in as yourself.
Tokens are cached at ~/.config/soulshale-plugin-api/tokens.json
(mode 600) and refreshed automatically. No shared bearer token exists.

Automation can instead use the `soulshale-plugin-api-service` client
(client credentials) — see README. This CLI never prints token values.

Env:
  SOULSHALE_PLUGIN_API   default https://soulshale-native-production.up.railway.app
  SOULSHALE_OIDC_ISSUER  default https://keycloak-production-295b.up.railway.app/realms/soulshale
  SOULSHALE_OIDC_CLIENT  default soulshale-plugin-api-cli

Usage:
  plugin_api_cli.py login [--read-only]
  plugin_api_cli.py whoami
  plugin_api_cli.py list
  plugin_api_cli.py upload <id> <file.wasm>     # new plugin
  plugin_api_cli.py update <id> <file.wasm>     # create-or-replace
  plugin_api_cli.py delete <id>
  plugin_api_cli.py enable|disable|reload <id>
  plugin_api_cli.py grant <id> <capability>
"""
import base64
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = os.environ.get(
    "SOULSHALE_PLUGIN_API",
    "https://soulshale-native-production.up.railway.app").rstrip("/")
ISSUER = os.environ.get(
    "SOULSHALE_OIDC_ISSUER",
    "https://keycloak-production-295b.up.railway.app/realms/soulshale"
).rstrip("/")
CLIENT = os.environ.get("SOULSHALE_OIDC_CLIENT",
                        "soulshale-plugin-api-cli")
CACHE = os.path.expanduser("~/.config/soulshale-plugin-api/tokens.json")
ALL_SCOPES = "openid plugin:read plugin:write plugin:grant"


def http(method, url, token=None, data=None, form=False, raw=False):
    headers = {"User-Agent": "soulshale-plugin-api-cli"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = None
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif raw:
            body = data
            headers["Content-Type"] = "application/wasm"
        else:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers,
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {"error": e.reason}


def save_tokens(doc):
    os.makedirs(os.path.dirname(CACHE), exist_ok=True)
    fd = os.open(CACHE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(doc, f)
    os.chmod(CACHE, 0o600)


def load_tokens():
    try:
        with open(CACHE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def claims_of(token):
    p = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def login(read_only=False):
    scopes = "openid plugin:read" if read_only else ALL_SCOPES
    # Client requires PKCE (S256), including for the device grant.
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    code, d = http("POST", ISSUER + "/protocol/openid-connect/auth/device",
                   data={"client_id": CLIENT, "scope": scopes,
                         "code_challenge": challenge,
                         "code_challenge_method": "S256"}, form=True)
    if code != 200:
        sys.exit(f"device flow start failed: {code} {d}")
    print(f"Open: {d['verification_uri']}")
    print(f"Enter code: {d['user_code']}")
    if d.get("verification_uri_complete"):
        print(f"Or open directly: {d['verification_uri_complete']}")
    interval = d.get("interval", 5)
    deadline = time.time() + d.get("expires_in", 600)
    while time.time() < deadline:
        time.sleep(interval)
        code, d2 = http("POST",
                        ISSUER + "/protocol/openid-connect/token",
                        data={"grant_type":
                              "urn:ietf:params:oauth:grant-type:device_code",
                              "device_code": d["device_code"],
                              "client_id": CLIENT,
                              "code_verifier": verifier}, form=True)
        if code == 200:
            save_tokens(d2)
            c = claims_of(d2["access_token"])
            print(f"Signed in as {c.get('preferred_username')} "
                  f"scopes: {c.get('scope')}")
            print(f"Tokens cached at {CACHE} (mode 600)")
            return
        err = d2.get("error")
        if err == "authorization_pending":
            continue
        if err == "slow_down":
            interval += 5
            continue
        sys.exit(f"login failed: {err} {d2.get('error_description', '')}")
    sys.exit("login timed out; run login again")


def access_token():
    doc = load_tokens()
    if not doc:
        sys.exit("not signed in; run: plugin_api_cli.py login")
    try:
        claims = claims_of(doc["access_token"])
        if claims.get("iss") != ISSUER:
            sys.exit("cached token is from a different realm; "
                     "run: plugin_api_cli.py login")
        if claims["exp"] > time.time() + 30:
            return doc["access_token"]
    except SystemExit:
        raise
    except Exception:
        pass
    if doc.get("refresh_token"):
        code, d = http("POST", ISSUER + "/protocol/openid-connect/token",
                       data={"grant_type": "refresh_token",
                             "client_id": CLIENT,
                             "refresh_token": doc["refresh_token"]},
                       form=True)
        if code == 200:
            d.setdefault("refresh_token", doc["refresh_token"])
            save_tokens(d)
            return d["access_token"]
    sys.exit("session expired; run: plugin_api_cli.py login")


def call(method, path, **kw):
    code, d = http(method, API + path, token=access_token(), **kw)
    print(json.dumps(d, indent=1))
    if code >= 400:
        sys.exit(f"HTTP {code}")
    return d


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    cmd, args = argv[0], argv[1:]
    if cmd == "login":
        login(read_only="--read-only" in args)
    elif cmd == "whoami":
        c = claims_of(access_token())
        print(json.dumps({k: c.get(k) for k in
                          ("preferred_username", "iss", "aud", "scope",
                           "exp")}, indent=1))
    elif cmd == "list":
        call("GET", "/plugins")
    elif cmd in ("upload", "update") and len(args) == 2:
        name, path = args
        with open(path, "rb") as f:
            data = f.read()
        if cmd == "upload":
            call("POST", f"/plugins?name={urllib.parse.quote(name)}",
                 data=data, raw=True)
        else:
            call("PUT", f"/plugins/{urllib.parse.quote(name)}",
                 data=data, raw=True)
    elif cmd == "delete" and len(args) == 1:
        call("DELETE", f"/plugins/{urllib.parse.quote(args[0])}")
    elif cmd in ("enable", "disable", "reload") and len(args) == 1:
        call("POST", f"/plugins/{urllib.parse.quote(args[0])}/{cmd}")
    elif cmd == "grant" and len(args) == 2:
        call("POST", f"/plugins/{urllib.parse.quote(args[0])}/grant",
             data={"capability": args[1]})
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
