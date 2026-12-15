"""Scheduled local outbox delivery and the machine-only gateway handler."""
import base64
import json
import logging
import os
from datetime import timedelta

import jwt
import requests

from . import fleet
from .fleet_master import Conflict, FleetStore, accept

log = logging.getLogger(__name__)


def publish_remote(ctx, report):
    import oci
    client = ctx.client(oci.secrets.SecretsClient)
    bundle = client.get_secret_bundle(os.environ["FLEET_SECRET"]).data.secret_bundle_content.content
    credentials = json.loads(base64.b64decode(bundle))
    auth = (credentials["client_id"], credentials["client_secret"])
    token = requests.post(os.environ["FLEET_DOMAIN"]+"/oauth2/v1/token", auth=auth,
                          data={"grant_type":"client_credentials","scope":os.environ["FLEET_SCOPE"]},
                          timeout=(5,20), allow_redirects=False)
    token.raise_for_status()
    response = requests.post(os.environ["FLEET_ENDPOINT"], data=fleet.encode(report).encode(),
                             headers={"Content-Type":"application/json","Authorization":"Bearer "+token.json()["access_token"]},
                             timeout=(5,30), allow_redirects=False)
    response.raise_for_status()
    return response.json()


def drain(svc):
    store, ctx = svc.store, svc.ctx
    current = fleet.now()
    delivered = failed = 0
    for days in range(7, -1, -1):
        prefix = "fleet-outbox/"+(current.date()-timedelta(days=days)).isoformat()+"/"
        for path in store.list(prefix):
            if not path.endswith("/pending"):
                continue
            root = path.rsplit("/",1)[0]
            try:
                if store.get_json(root+"/ack"):
                    continue
                run = root.rsplit("/",1)[1]
                report = store.get_json(root+"/sealed")
                if report is None:
                    report = fleet.assemble(store, run, ctx.tenancy_id, current)
                    if report is None:
                        continue
                    fleet.validate(report)
                    if not store.put_new(root+"/sealed", fleet.encode(report)):
                        report = store.get_json(root+"/sealed")
                if os.getenv("FLEET_PREFIX"):
                    db = FleetStore(ctx)
                    receipt = accept(db, "local", report)
                else:
                    receipt = publish_remote(ctx, report)
                if receipt.get("status") != "published" or receipt.get("digest") != fleet.digest(report):
                    raise ValueError("Unconfirmed publication")
                store.put_json(root+"/ack", receipt)
                delivered += 1
            except Exception as exc:
                failed += 1
                log.error("Fleet delivery failed run=%s error_type=%s", root.rsplit("/",1)[1],type(exc).__name__)
    if failed:
        raise RuntimeError(f"{failed} fleet report(s) await retry")
    return {"published":delivered}


def ingest(ctx, method, headers, body):
    if method != "POST":
        return 405, {"error":"POST required"}
    if len(body) > fleet.MAX_BYTES:
        return 413, {"error":"Report too large"}
    headers = {str(k).lower():v for k,v in headers.items()}
    auth = (headers.get("x-compass-publisher-token") or headers.get("fn-http-h-x-compass-publisher-token")
            or headers.get("authorization") or "")
    if not isinstance(auth,str) or not auth.startswith("Bearer ") or len(auth)>32768:
        return 401, {"error":"Publisher access token required"}
    from .http_identity import _provider
    try:
        issuer, keys = _provider(os.environ["FLEET_DOMAIN"])
        token = auth[7:]
        claims = jwt.decode(token, keys.get_signing_key_from_jwt(token).key, algorithms=["RS256"], issuer=issuer,
                            audience=os.environ["FLEET_AUDIENCE"],options={"require":["iss","aud","exp","iat","client_id"]})
    except (jwt.PyJWKClientConnectionError, requests.RequestException):
        return 503, {"error":"Identity provider unavailable"}
    except jwt.PyJWTError:
        return 401, {"error":"Invalid publisher token"}
    scope = claims.get("scope","")
    publisher = claims["client_id"]
    if not isinstance(scope,str) or os.environ["FLEET_SCOPE"] not in scope.split() or not isinstance(publisher,str) or publisher == "local":
        return 403, {"error":"Publisher scope required"}
    try:
        report = json.loads(body)
        if not isinstance(report,dict):
            raise ValueError("Invalid report")
        return 200, accept(FleetStore(ctx), publisher, report)
    except PermissionError:
        return 403, {"error":"Tenancy publisher mismatch or disabled"}
    except Conflict:
        return 409, {"error":"Conflicting report for this run"}
    except (ValueError,TypeError,OverflowError):
        return 422, {"error":"Invalid fleet report"}
