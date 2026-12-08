"""Write one immutable inventory observation per repository and UTC day."""
from datetime import timedelta
from .plugin_api import Violation

import hashlib
import json


def record(store, violation, stamp, region, tenancy):
    key = hashlib.sha256(violation.resource_id.encode()).hexdigest()
    row = {"rule": "AD-033", "severity": "LOW", "title": violation.message,
           "event_time": stamp, "region": region, "tenancy_id": tenancy,
           "resource_ocid": violation.resource_id, "resource_name": violation.resource_name,
           "compartment_id": violation.compartment_id, **violation.details}
    store.put_new(f"registry-activity/{stamp[:10]}/{key}.json", json.dumps(row))


def stale_push(repo, now):
    pushed = repo.time_last_pushed
    reference = pushed or (repo.time_created if repo.image_count == 0 else None)
    if reference is None or now - reference < timedelta(days=90):
        return None
    days = (now - reference).days
    message = (f"No image push for {days} days" if pushed else
               f"No push recorded for this empty repository, created {days} days ago")
    return Violation(message, resource_id=repo.id, resource_name=repo.display_name,
                     compartment_id=repo.compartment_id,
                     details={"last_push": pushed.isoformat() if pushed else None,
                              "created": repo.time_created.isoformat(), "days": days,
                              "image_count": repo.image_count})
