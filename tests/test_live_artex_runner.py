"""Offline ARTEX runner name preflight and operation-scoped recovery."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import live_host


class RunnerPreflight(unittest.TestCase):
    def setUp(self):
        with patch.object(live_host, "read_env", return_value={}):
            self.host = live_host.Host(Path("/fixture"))
        self.enterContext(patch.object(live_host.live_cleanup, "pending", return_value={"id": "a" * 32}))
        self.command = self.enterContext(patch.object(live_host, "command"))
        self.foreign = "b" * 64

    def managed(self, proxy=False):
        root, destination = ("egress-audit", "/audit") if proxy else ("tasks", "/workspace")
        return {"Id": ("d" if proxy else "c") * 64,
                "Config": {"Labels": {"artex.managed_by": "artex-runner", "artex.task": "1",
                                      "artex.component": "egress-proxy" if proxy else "worker"}},
                "NetworkSettings": {"Networks": {self.host.worker_prefix() + "1": {}}},
                "Mounts": [{"Source": f"/fixture/artex/data/{root}/1", "Destination": destination}]}

    def test_untagged_reserved_name_prevents_launch_even_if_stopped(self):
        for name in ("artex-worker-1", "artex-egress-8", "artex-worker-A.3_test-7", "/artex-egress-2"):
            with self.subTest(name=name), patch.object(self.host, "verify_network", return_value={}), \
                    patch.object(self.host, "compose") as compose, patch.object(self.host, "firewall") as firewall:
                self.command.reset_mock()
                self.command.side_effect = [Mock(stdout=""), Mock(stdout=f"{self.foreign} {name}\n")]
                with self.assertRaisesRegex(RuntimeError, "foreign container"):
                    self.host.start("artex")
                query = self.command.call_args.args[0]
                self.assertEqual(query[:4], ["docker", "ps", "-a", "--no-trunc"])
                self.assertFalse(any("label=" in arg for arg in query))
                compose.assert_not_called()
                firewall.assert_not_called()

    def test_conflict_after_initial_check_prevents_compose(self):
        self.command.side_effect = [Mock(stdout=""), Mock(stdout=""), Mock(stdout=""),
                                    Mock(stdout=f"{self.foreign} artex-egress-1")]
        with patch.object(self.host, "verify_network", return_value={}), patch.object(self.host, "firewall"), \
                patch.object(live_host, "prepare_artex", return_value={"Id": "sha256:fixture"}), \
                patch.object(self.host, "is_running", return_value=False), patch.object(self.host, "configure_files"), \
                patch.object(self.host, "compose") as compose:
            with self.assertRaisesRegex(RuntimeError, "foreign container"):
                self.host.start("artex")
            compose.assert_not_called()

    def test_unrelated_engines_keep_only_the_existing_managed_inventory_check(self):
        self.command.return_value.stdout = ""
        self.host.assert_no_foreign_workers(check_names=False)
        self.assertEqual(self.command.call_count, 1)
        self.assertIn("label=artex.managed_by=artex-runner", self.command.call_args.args[0])

    def test_similar_names_outside_runner_grammar_do_not_block(self):
        names = ["old-artex-worker-1", "artex-worker-", "artex-egress-..", "artex-worker-1..2",
                 "artex-worker-_1", "artex-worker-" + "a" * 65, "artex-runner-1"]
        rows = "\n".join(f"{self.foreign} {name}" for name in names)
        self.command.side_effect = [Mock(stdout=""), Mock(stdout=rows)]
        self.host.assert_no_foreign_workers()

    def test_name_query_failure_is_not_an_empty_inventory(self):
        self.command.side_effect = [Mock(stdout=""), RuntimeError("inspection unavailable")]
        with self.assertRaisesRegex(RuntimeError, "unavailable"):
            self.host.assert_no_foreign_workers()

    def test_matching_labels_network_and_mount_allow_recovery_by_full_id(self):
        rows = [self.managed(), self.managed(proxy=True)]
        ids = [row["Id"] for row in rows]
        inventory = [Mock(stdout="\n".join(ids)), Mock(stdout=json.dumps(rows))]
        self.command.side_effect = [*inventory, Mock(stdout=f"{ids[0]} artex-worker-1\n{ids[1]} artex-egress-1"),
                                    *inventory, Mock(), Mock(stdout="")]
        self.host.assert_no_foreign_workers()
        self.host.remove_workers()
        deletes = [c.args[0] for c in self.command.call_args_list if "rm" in c.args[0]]
        self.assertEqual(deletes, [["docker", "rm", "-f", *ids]])

    def test_same_network_prefix_or_misleading_label_does_not_authorize_removal(self):
        for drift in ("task", "component", "mount", "network"):
            with self.subTest(drift=drift):
                row = self.managed()
                if drift == "task":
                    row["Config"]["Labels"]["artex.task"] = "2"
                elif drift == "component":
                    row["Config"]["Labels"]["artex.component"] = "egress-proxy"
                elif drift == "network":
                    row["NetworkSettings"]["Networks"] = {self.host.worker_prefix() + "11": {}}
                else:
                    row["Mounts"][0]["Source"] = "/another/host/tasks/1"
                self.command.reset_mock()
                inventory = [Mock(stdout=row["Id"]), Mock(stdout=json.dumps([row]))]
                self.command.side_effect = [*inventory, *inventory, Mock(stdout="")]
                with self.assertRaisesRegex(RuntimeError, "another ARTEX runner"):
                    self.host.assert_no_foreign_workers()
                self.host.remove_workers()
                self.assertFalse(any("rm" in c.args[0] for c in self.command.call_args_list))

    def test_recovery_ownership_does_not_authorize_worker_egress(self):
        self.host.network_id = "e" * 64
        worker, proxy = self.managed(), self.managed(proxy=True)
        ids = worker["Id"], proxy["Id"]
        for row in (worker, proxy):
            row["NetworkSettings"]["Networks"][live_host.NETWORK] = {"NetworkID": self.host.network_id}
        inventory = [Mock(stdout=" ".join(ids)), Mock(stdout=json.dumps([worker, proxy]))]
        self.command.side_effect = inventory * 2
        self.assertEqual(self.host.worker_inventory(), (list(ids), []))
        self.assertEqual(self.host.worker_inventory(bridge_only=True), ([proxy["Id"]], [worker["Id"]]))
        self.host.network_id = "a" * 64
        self.command.side_effect = inventory
        self.assertEqual(self.host.worker_inventory(bridge_only=True), ([], list(ids)))

    def test_inspection_must_match_the_listed_container_ids(self):
        self.command.side_effect = [Mock(stdout=self.foreign), Mock(stdout=json.dumps([self.managed()]))]
        with self.assertRaisesRegex(RuntimeError, "inventory changed"):
            self.host.remove_workers()
        self.assertEqual(self.command.call_count, 2)
