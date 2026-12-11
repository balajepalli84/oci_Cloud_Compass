"""Run one pinned Resource Manager relay plan/apply at a time using the caller's OCI CLI identity."""
import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

ACTIVE = {"ACCEPTED", "IN_PROGRESS", "CANCELING"}


def additive_plan(log):
    # Strip Terraform terminal coloring before reading its final summary.
    log = re.sub(r"\x1b\[[0-9;]*m", "", log)
    counts = re.findall(r"\bPlan:\s*(\d+) to add,\s*(\d+) to change,\s*(\d+) to destroy\.", log)
    if counts:
        return counts[-1][1:] == ("0", "0")
    return "No changes. Your infrastructure matches the configuration." in log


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
        if matches:
            if len(matches) != 1 or matches[0]["lifecycle-state"] != "ACTIVE":
                raise RuntimeError("Ambiguous or unavailable child stack: " + name)
            row = matches[0]
            if any((row.get("freeform-tags") or {}).get(k) != v for k, v in expected.items()):
                raise RuntimeError("Child stack ownership or release differs; inspect " + row["id"])
            return row["id"]
        variables = {"tenancy_ocid": self.s["tenancy"], "region": self.s["region"],
                     "target_region": region, "core_registry_bucket": self.s["bucket"]}
        row = self.rm("stack", "create", "--compartment-id", self.s["compartment"], "--display-name", name,
                      "--config-source", str(Path(__file__).resolve().with_name(self.s["child_zip"])),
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
                if state != "SUCCEEDED":
                    raise RuntimeError("{} ended {}. Open its Resource Manager logs and reapply the rollout after resolving the error.".format(job_id, state))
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
        plan = self.rm("job", "create-plan-job", "--stack-id", stack,
                       "--display-name", "Compass plan " + region, "--freeform-tags", tags)
        self.wait(plan["id"])
        log = self.rm("job", "get-job-logs-content", "--job-id", plan["id"])
        if not additive_plan(log):
            raise RuntimeError("Child plan has changes, deletions, or no recognizable summary. Review " + plan["id"])
        apply = self.rm("job", "create-apply-job", "--stack-id", stack, "--execution-plan-strategy",
                        "FROM_PLAN_JOB_ID", "--execution-plan-job-id", plan["id"], "--display-name", "Compass apply " + region, "--freeform-tags", tags)
        self.wait(apply["id"])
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
