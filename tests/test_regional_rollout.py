import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "regional-rollout"))
from rollout import Rollout, additive_plan, failed_relay_plan


def relay_replacement(state="FAILED"):
    return {"address": "module.relay.oci_functions_function.relay",
            "action_reason": "replace_because_tainted",
            "change": {"actions": ["delete", "create"], "before": {"state": state}}}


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
        self.details = {"format_version": "1.2", "resource_changes": [
            {"address": "module.relay.oci_functions_function.relay", "change": {"actions": ["create"]}}]}
        self.retry_plan = None

    def registrations(self):
        return self.registered.copy()

    def rm(self, kind, action, *args):
        arg = dict(zip(args[::2], args[1::2]))
        if (kind, action) == ("stack", "list"):
            return [s for s in self.stacks.values()
                    if "--display-name" not in arg or s["display-name"] == arg["--display-name"]]
        if (kind, action) == ("stack", "create"):
            import json
            variables = json.loads(arg["--variables"])
            region = variables["target_region"]
            assert region not in self.stacks
            self.stacks[region] = {"id": region, "display-name": arg["--display-name"],
                                   "variables": variables, "compartment-id": arg["--compartment-id"],
                                   "freeform-tags": self.tags(region), "lifecycle-state": "ACTIVE"}
            return self.stacks[region]
        if (kind, action) == ("stack", "get"):
            return {"data": self.stacks[arg["--stack-id"]], "etag": "current"}
        if (kind, action) == ("stack", "update"):
            import json
            assert arg["--if-match"] == "current" and "--variables" not in args
            self.stacks[arg["--stack-id"]]["freeform-tags"] = json.loads(arg["--freeform-tags"])
            return self.stacks[arg["--stack-id"]]
        if action == "list":
            return [j for j in self.jobs.values() if j["stack"] == arg["--stack-id"]]
        if action == "get-job-tf-plan":
            return self.details
        if action == "get":
            job = self.jobs[arg["--job-id"]]
            if job["lifecycle-state"] == "IN_PROGRESS":
                job["lifecycle-state"] = "SUCCEEDED"
                if job["operation"] == "APPLY":
                    if self.fail_next == job["stack"]:
                        self.fail_next = None
                        if self.retry_plan:
                            self.details = self.retry_plan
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
    def setUp(self):
        self.enterContext(patch("rollout.time.sleep"))

    def test_old_release_resumes_on_existing_stack(self):
        rollout = SimulatedResourceManager(["a"])
        rollout.stack("a")
        tags = rollout.stacks["a"]["freeform-tags"]
        tags.update({"compass-release": "a" * 40, "team": "billing"})
        rollout.run()
        self.assertEqual(rollout.applied, ["a"])
        self.assertEqual(rollout.stacks["a"]["freeform-tags"], {**rollout.tags("a"), "team": "billing"})

    def test_old_release_cannot_adopt_another_owner_or_target(self):
        for field in ("compass-rollout", "compass-relay-region", "target_region"):
            rollout = SimulatedResourceManager(["a"])
            rollout.stack("a")
            st = rollout.stacks["a"]
            st["freeform-tags"]["compass-release"] = "b" * 40
            (st["variables"] if field == "target_region" else st["freeform-tags"])[field] = "other"
            with self.assertRaisesRegex(RuntimeError, "ownership or deployment settings"):
                rollout.run()
            self.assertFalse(rollout.jobs)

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
        with self.assertRaisesRegex(RuntimeError, "Review"):
            rollout.run()
        self.assertEqual(rollout.applied, ["a"])
        rollout.run()
        self.assertEqual(rollout.applied, ["a", "b", "c"])
        self.assertEqual(len(rollout.stacks), 3)

    def test_failed_relay_recovers_then_moves_to_next_region(self):
        rollout = SimulatedResourceManager(["a", "b"])
        rollout.fail_next = "a"
        rollout.retry_plan = {"format_version": "1.2", "resource_changes": [relay_replacement()]}
        rollout.run()
        self.assertEqual(rollout.applied, ["a", "b"])
        self.assertEqual(len(rollout.jobs), 6)

    def test_existing_failed_relay_plan_can_resume(self):
        rollout = SimulatedResourceManager(["a"])
        rollout.details = {"format_version": "1.2", "resource_changes": [relay_replacement()]}
        rollout.run()
        self.assertEqual(rollout.applied, ["a"])

    def test_recovery_refuses_other_changes(self):
        def allowed(*changes):
            return failed_relay_plan({"format_version": "1.2", "resource_changes": changes})
        self.assertFalse(allowed(relay_replacement("ACTIVE")))
        self.assertFalse(allowed(dict(relay_replacement(), address="module.other")))
        self.assertFalse(allowed(dict(relay_replacement(), action_reason="replace_by_request")))
        self.assertFalse(allowed(relay_replacement(), {"change": {"actions": ["update"]}}))
        self.assertFalse(allowed(relay_replacement(), {"change": {"actions": ["delete"]}}))

    def test_interrupted_apply_is_rejoined_before_another_region(self):
        rollout = SimulatedResourceManager(["b"])
        rollout.stack("a")
        rollout.jobs["old"] = {"id": "old", "stack": "a", "operation": "APPLY",
                               "freeform-tags": rollout.tags("a"), "lifecycle-state": "IN_PROGRESS"}
        rollout.run()
        self.assertEqual(rollout.applied, ["a", "b"])

    def test_refuses_unexpected_plan(self):
        def plan(actions):
            return {"format_version": "1.2", "resource_changes": [
                {"address": "module.foundation.other", "change": {"actions": actions}}]}
        for details in (None, {}, "Plan: 3 to add, 0 to change, 0 to destroy.",
                        {"format_version": "1.2"}, plan(["update"]), plan(["delete"]),
                        plan(["delete", "create"]), plan(["unknown"]),
                        dict(plan(["create"]), format_version="2.0"),
                        dict(plan(["create"]), complete=False), dict(plan(["create"]), errored=True)):
            rollout = SimulatedResourceManager(["a"])
            rollout.details = details
            with self.assertRaisesRegex(RuntimeError, "Review"):
                rollout.run()
            self.assertEqual(len(rollout.jobs), 1)
        self.assertTrue(additive_plan(plan(["no-op"])))
        self.assertTrue(additive_plan(plan(["read"])))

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
