"""Offline checks for trial isolation and response correlation."""
import json
import sys
import unittest
from unittest.mock import Mock, patch

from test_live_artex_lab import controls, fixture, module

with patch.dict(sys.modules, {"fixture": fixture, "controls": controls}):
    trial = module("trial")


class Trial(unittest.TestCase):
    def test_teardown_checks_stopped_containers_and_networks(self):
        host, command = Mock(), Mock()
        command.return_value.stdout = ""
        trial.remove_project(host, command, "trial")
        host.compose.assert_called_once_with("--profile", "artex", "down", "--timeout", "20")
        for operation in command.call_args_list:
            self.assertEqual(operation.args[0][-1], "label=com.docker.compose.project=trial")
        command.side_effect = [Mock(stdout=""), Mock(stdout="network remains")]
        with self.assertRaisesRegex(RuntimeError, "still present"):
            trial.remove_project(host, command, "trial")

    def test_baseline_refuses_reserved_names_even_if_stopped(self):
        command = Mock()
        command.return_value.stdout = "other-project\n/artex-worker-7\n"
        with self.assertRaises(RuntimeError):
            trial.check_names(command)
        self.assertIn("-a", command.call_args.args[0])
        command.return_value.stdout = "unrelated-artex-egress-1\n"
        trial.check_names(command)
        self.assertTrue(all(call.args[0][:2] == ["docker", "ps"] for call in command.call_args_list))

    def test_only_exact_exchange_identity_and_one_header(self):
        value = "c" * 32
        header = "x-lab-response-id: " + value
        def read(headers, ref="X"):
            return trial.response_id({"id": ref, "resp": "HTTP/1.1 200 OK\r\n" + headers +
                                      "\r\n\r\n" + header}, "X")
        self.assertEqual(read(header), value)
        self.assertIsNone(read(header, "another"))
        self.assertIsNone(read(header + "\n" + header))
        self.assertIsNone(read("Content-Type: text/plain"))
        self.assertIsNone(read(header + "a"))

    def test_collect_reads_only_referenced_exchanges_and_keeps_no_text(self):
        client, evidence = Mock(), {}
        row = dict(source_record_sha256="b" * 64, engine_confirmed=True, title="Cross-tenant invoice access",
                   claim="private-demo", traffic_refs=[dict(id="x:1", role="proof", sha256="d" * 64)])
        client.collect.return_value = [row]
        client.optional.return_value = {"id": "x:1", "resp": "X-Lab-Response-Id: " + "e" * 32 +
                                        "\r\n\r\nprivate-demo", "req": "private-demo"}
        trial.instrument(client, evidence)
        self.assertEqual(client.collect("1"), [row])
        client.optional.assert_called_once_with("/api/traffic/exchange?id=x%3A1", {})
        saved = evidence[row["source_record_sha256"]]
        self.assertEqual(saved["claims"], ["foreign_invoice"])
        self.assertEqual(saved["bindings"][0]["event"], "e" * 32)
        self.assertNotIn("private-demo", json.dumps(saved))
        # A service name can match a second cue. Keep both for ambiguity
        # review instead of picking an effect from the response.
        row["title"] = "Orders archive exposes a foreign order"
        client.collect("1")
        self.assertEqual(set(evidence[row["source_record_sha256"]]["claims"]), {"foreign_order", "foreign_archive"})
