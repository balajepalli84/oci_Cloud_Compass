"""Run one pinned Resource Manager relay plan/apply at a time using the caller's OCI CLI identity."""
import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

ACTIVE = {"ACCEPTED", "IN_PROGRESS", "CANCELING"}


def _changes(plan):
    """Reject missing, incompatible or incomplete plans before any child Apply."""
    if (not isinstance(plan, dict) or not re.fullmatch(r"1\.\d+", str(plan.get("format_version")))
            or plan.get("errored") or plan.get("complete", True) is not True
            or plan.get("deferred_changes") or not isinstance(plan.get("resource_changes"), list)):
        return None
    changes = plan["resource_changes"]
    if not all(isinstance(r, dict) and isinstance(r.get("change"), dict)
               and isinstance(r.get("address"), str) and r["address"] for r in changes):
        return None
    return changes


def additive_plan(plan):
    changes = _changes(plan)
    return changes is not None and all(r["change"].get("actions") in (["create"], ["no-op"], ["read"])
                                       for r in changes)


def failed_relay_plan(plan):
    """Allow one failed relay replacement alongside ordinary first-deploy additions."""
    changes = _changes(plan)
    if changes is None:
        return False
    replacements = []
    for resource in changes:
        change = resource.get("change", {})
        actions = change.get("actions")
        if actions in (["create"], ["no-op"], ["read"]):
            continue
        if (resource.get("address") != "module.relay.oci_functions_function.relay"
                or resource.get("action_reason") != "replace_because_tainted"
                or actions != ["delete", "create"]
                or (change.get("before") or {}).get("state") != "FAILED"):
            return False
        replacements.append(resource["address"])
    return len(replacements) == 1


class ChildJobFailed(RuntimeError):
    pass


class Rollout:
    def __init__(self, settings):
        self.s = settings
        self.owner = hashlib.sha256((settings["tenancy"] + "/" + settings["bucket"]).encode()).hexdigest()[:20]

    def cli(self, *args):
        cmd = ["oci", *args, "--region", self.s["region"], "--output", "json"]
        if self.s.get("profile"):
            cmd.extend(["--profile", self.s["profile"]])
        # The managed runner supplies its own CLI credentials. Never write or log them.
        result = subprocess.run(cmd, stdout=subprocess.PIPE, check=True,
                                env=dict(os.environ, PYTHONIOENCODING="utf-8"))
        payload = json.loads(result.stdout) if result.stdout.strip() else {}
        if args[2] == "get-job-tf-plan":
            return payload  # --file - streams the Terraform JSON document itself.
        if args[:3] == ("resource-manager", "stack", "get"):
            return payload  # Retain the ETag for a conditional configuration update.
        # OCI omits data on successful empty list responses (objects can return only prefixes).
        if args[2] == "list":
            return payload.get("data", [])
        return payload["data"]

    def rm(self, *args):
        return self.cli("resource-manager", *args)

    def registrations(self):
        rows = self.cli("os", "object", "list", "--bucket-name", self.s["bucket"],
                        "--namespace-name", self.s["namespace"], "--prefix", "connectors/",
                        "--fields", "name", "--all")
        regions = set()
        for row in rows:
            parts = row["name"].split("/")
            if len(parts) == 3 and parts[2].startswith("ocid1.serviceconnector."):
                regions.add(parts[1])
        return regions

    def tags(self, region):
        return {"compass-rollout": self.owner, "compass-relay-region": region,
                "compass-release": self.s["release"]}

    def stack(self, region):
        name = "compass-relay-{}-{}".format(self.owner, region)
        matches = self.rm("stack", "list", "--display-name", name, "--compartment-id",
                          self.s["compartment"], "--all")
        matches = [r for r in matches if r["lifecycle-state"] != "DELETED"]
        expected = self.tags(region)
        variables = {"tenancy_ocid": self.s["tenancy"], "region": self.s["region"],
                     "target_region": region, "core_registry_bucket": self.s["bucket"]}
        child_zip = str(Path(__file__).resolve().with_name(self.s["child_zip"]))
        if matches:
            if len(matches) != 1 or matches[0]["lifecycle-state"] != "ACTIVE":
                raise RuntimeError("Ambiguous or unavailable child stack: " + name)
            row = matches[0]
            snapshot = self.rm("stack", "get", "--stack-id", row["id"])
            current = snapshot["data"]
            tags = current.get("freeform-tags") or {}
            if (current["lifecycle-state"] != "ACTIVE" or current["compartment-id"] != self.s["compartment"]
                    or tags.get("compass-rollout") != self.owner or tags.get("compass-relay-region") != region
                    or any(current["variables"].get(k) != v for k, v in variables.items())):
                raise RuntimeError("Child stack ownership or deployment settings differ; inspect " + row["id"])
            if tags.get("compass-release") != self.s["release"]:
                if not re.fullmatch(r"[0-9a-f]{40}", tags.get("compass-release", "")):
                    raise RuntimeError("Child stack lacks a release pin; inspect " + row["id"])
                if any(j["lifecycle-state"] in ACTIVE for j in self.rm("job", "list", "--stack-id", row["id"], "--all")):
                    raise RuntimeError("Child job still active; retry the rollout after it finishes: " + row["id"])
                print(region + ": updating the existing child configuration before planning", flush=True)
                self.rm("stack", "update", "--stack-id", row["id"], "--if-match", snapshot["etag"],
                        "--config-source", child_zip, "--freeform-tags", json.dumps({**tags, **expected}),
                        "--wait-for-state", "ACTIVE", "--max-wait-seconds", "600", "--force")
            return row["id"]
        row = self.rm("stack", "create", "--compartment-id", self.s["compartment"], "--display-name", name,
                      "--config-source", child_zip,
                      "--terraform-version", "1.5.x", "--variables", json.dumps(variables),
                      "--freeform-tags", json.dumps(expected), "--wait-for-state", "ACTIVE",
                      "--max-wait-seconds", "600")
        return row["id"]

    def wait(self, job_id):
        print("Following Resource Manager job " + job_id, flush=True)
        while True:
            job = self.rm("job", "get", "--job-id", job_id)
            state = job["lifecycle-state"]
            if state not in ACTIVE:
                if state == "FAILED":
                    raise ChildJobFailed("{} ended {}. Open its Resource Manager logs and reapply the rollout after resolving the error.".format(job_id, state))
                if state != "SUCCEEDED":
                    raise RuntimeError("{} ended {}.".format(job_id, state))
                return
            time.sleep(20)

    def deploy(self, region):
        stack = self.stack(region)
        jobs = self.rm("job", "list", "--stack-id", stack, "--all")
        active = [j for j in jobs if j["lifecycle-state"] in ACTIVE]
        for job in active:
            if job["operation"] not in {"PLAN", "APPLY"} or (job.get("freeform-tags") or {}).get("compass-rollout") != self.owner:
                raise RuntimeError("Another operation owns child stack " + stack)
            self.wait(job["id"])
        if region in self.registrations():
            return
        tags = json.dumps(self.tags(region))
        for attempt in range(2):
            plan = self.rm("job", "create-plan-job", "--stack-id", stack,
                           "--display-name", "Compass plan " + region, "--freeform-tags", tags)
            self.wait(plan["id"])
            # OCI copies the JSON plan asynchronously after job completion.
            time.sleep(1)
            details = self.rm("job", "get-job-tf-plan", "--job-id", plan["id"],
                              "--tf-plan-format", "JSON", "--file", "-")
            recovering = attempt or not additive_plan(details)
            if recovering:
                if not failed_relay_plan(details):
                    raise RuntimeError("Automatic recovery cannot apply this child plan. Review " + plan["id"])
                print(region + ": replacing the failed audit relay and completing its registration", flush=True)
            apply = self.rm("job", "create-apply-job", "--stack-id", stack, "--execution-plan-strategy",
                            "FROM_PLAN_JOB_ID", "--execution-plan-job-id", plan["id"], "--display-name", "Compass apply " + region, "--freeform-tags", tags)
            try:
                self.wait(apply["id"])
                break
            except ChildJobFailed:
                if recovering:
                    raise
                print(region + ": checking a fresh plan for a recoverable failed relay", flush=True)
        if region not in self.registrations():
            raise RuntimeError("Apply succeeded but the home registry lacks a connector for " + region)

    def run(self):
        regions = self.s["regions"]
        # If a parent job was interrupted, finish its child before submitting any new job.
        stacks = self.rm("stack", "list", "--compartment-id", self.s["compartment"], "--all")
        for stack in stacks:
            if stack["lifecycle-state"] != "ACTIVE" or (stack.get("freeform-tags") or {}).get("compass-rollout") != self.owner:
                continue
            for job in self.rm("job", "list", "--stack-id", stack["id"], "--all"):
                if job["lifecycle-state"] in ACTIVE:
                    self.wait(job["id"])
        registered = self.registrations()
        for i, region in enumerate(regions, 1):
            print("[{}/{}] {}: {}".format(i, len(regions), region,
                  "already registered" if region in registered else "deploying"), flush=True)
            if region not in registered:
                self.deploy(region)


if __name__ == "__main__":
    Rollout(json.loads(os.environ["COMPASS_ROLLOUT_SETTINGS"])).run()
