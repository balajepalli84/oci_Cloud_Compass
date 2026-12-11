import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "regional-rollout"))
from rollout import Rollout, additive_plan


class SimulatedResourceManager(Rollout):
    """Exercise the parent with independent child states and the CLI's JSON shapes."""

    def __init__(self, regions):
        super().__init__({"regions": regions, "region": "home", "tenancy": "t", "compartment": "c",
                          "namespace": "ns", "bucket": "core", "release": "r", "child_zip": "relay.zip"})
        self.stacks = {}
        self.jobs = {}
        self.registered = set()
        self.applied = []
        self.fail_next = None
        self.log = "Plan: 15 to add, 0 to change, 0 to destroy."

    def registrations(self):
        return self.registered.copy()

    def rm(self, kind, action, *args):
        arg = dict(zip(args[::2], args[1::2]))
        if (kind, action) == ("stack", "list"):
            return [s for s in self.stacks.values()
                    if "--display-name" not in arg or s["display-name"] == arg["--display-name"]]
        if (kind, action) == ("stack", "create"):
            import json
            region = json.loads(arg["--variables"])["target_region"]
            assert region not in self.stacks
            self.stacks[region] = {"id": region, "display-name": arg["--display-name"],
                                   "freeform-tags": self.tags(region), "lifecycle-state": "ACTIVE"}
            return self.stacks[region]
        if action == "list":
            return [j for j in self.jobs.values() if j["stack"] == arg["--stack-id"]]
        if action == "get-job-logs-content":
            return self.log
        if action == "get":
            job = self.jobs[arg["--job-id"]]
            if job["lifecycle-state"] == "IN_PROGRESS":
                job["lifecycle-state"] = "SUCCEEDED"
                if job["operation"] == "APPLY":
                    if self.fail_next == job["stack"]:
                        self.fail_next = None
                        job["lifecycle-state"] = "FAILED"
                    else:
                        self.registered.add(job["stack"])
                        self.applied.append(job["stack"])
            return job
        assert action in ("create-plan-job", "create-apply-job")
        assert not any(j["lifecycle-state"] == "IN_PROGRESS" for j in self.jobs.values())
        if action == "create-apply-job":
            assert arg["--execution-plan-strategy"] == "FROM_PLAN_JOB_ID"
            source = self.jobs[arg["--execution-plan-job-id"]]
            assert source["operation"] == "PLAN" and source["stack"] == arg["--stack-id"]
            assert source["lifecycle-state"] == "SUCCEEDED"
        jid = str(len(self.jobs))
        region = arg["--stack-id"]
        self.jobs[jid] = {"id": jid, "stack": region, "freeform-tags": self.tags(region),
                          "operation": "APPLY" if action == "create-apply-job" else "PLAN",
                          "lifecycle-state": "IN_PROGRESS"}
        return self.jobs[jid]


class RegionalRolloutTests(unittest.TestCase):
    def test_35_regions_are_sequential_and_idempotent(self):
        regions = ["region-{:02d}".format(i) for i in range(35)]
        rollout = SimulatedResourceManager(regions)
        rollout.registered.add(regions[0])  # Existing manually managed relay.
        rollout.run()
        self.assertEqual(rollout.applied, regions[1:])
        rollout.run()
        self.assertEqual(len(rollout.jobs), 68)

    def test_partial_failure_resumes_same_stack(self):
        rollout = SimulatedResourceManager(["a", "b", "c"])
        rollout.fail_next = "b"
        with self.assertRaisesRegex(RuntimeError, "FAILED"):
            rollout.run()
        self.assertEqual(rollout.applied, ["a"])
        rollout.run()
        self.assertEqual(rollout.applied, ["a", "b", "c"])
        self.assertEqual(len(rollout.stacks), 3)

    def test_interrupted_apply_is_rejoined_before_another_region(self):
        rollout = SimulatedResourceManager(["b"])
        rollout.stack("a")
        rollout.jobs["old"] = {"id": "old", "stack": "a", "operation": "APPLY",
                               "freeform-tags": rollout.tags("a"), "lifecycle-state": "IN_PROGRESS"}
        rollout.run()
        self.assertEqual(rollout.applied, ["a", "b"])

    def test_refuses_unexpected_plan(self):
        for text in ("", "Plan: 3 to add, 1 to change, 0 to destroy.", "Plan: 1 to add, 0 to change, 1 to destroy."):
            rollout = SimulatedResourceManager(["a"])
            rollout.log = text
            with self.assertRaisesRegex(RuntimeError, "Review"):
                rollout.run()
            self.assertEqual(len(rollout.jobs), 1)
        self.assertTrue(additive_plan("No changes. Your infrastructure matches the configuration."))

    def test_empty_cli_lists_in_a_fresh_tenancy(self):
        from unittest.mock import patch
        rollout = Rollout({"region": "home", "bucket": "core", "namespace": "ns", "tenancy": "t"})
        with patch("rollout.subprocess.run") as run:
            run.return_value.stdout = b'{"prefixes": []}'
            self.assertEqual(rollout.registrations(), set())
            run.return_value.stdout = b""
            self.assertEqual(rollout.rm("stack", "list", "--all"), [])

    def test_checks_registration_after_apply(self):
        rollout = SimulatedResourceManager(["a"])
        rollout.registrations = Mock(return_value=set())
        with self.assertRaisesRegex(RuntimeError, "lacks a connector"):
            rollout.run()
