"""ARTEX 0.7.1 distinguishes an omitted binding from an empty string."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from live_gateway import artex_traffic_lists, TRAFFIC_TOOL


def schema(required=None):
    return [{"type": "function", "function": {"name": TRAFFIC_TOOL, "parameters": {
        "required": required or ["finding_id"], "properties": {
            "finding_id": {"type": "string"}, "binding_id": {"type": "string"}}}}}]


def call(name, args, index=0):
    return {"index": index, "type": "function", "id": "tool-" + str(index),
            "function": {"name": name, "arguments": args}}


def frame(calls, index=0):
    return "data: " + json.dumps({"choices": [{"index": index, "delta": {"tool_calls": calls}}]}) + "\r\n\r\n"


ATTEMPT = '{"binding_id":"","finding_id":"1","length":0,"offset":0,"side":"response"}'
DONE = "data: [DONE]\r\n\r\n"


class TrafficLists(unittest.TestCase):
    def test_observed_empty_binding_selects_list_only_for_advertised_read(self):
        def message(name=TRAFFIC_TOOL):
            return {"choices": [{"message": {"content": ATTEMPT, "tool_calls": [call(name, ATTEMPT)]}}]}
        reference = message()
        for tools in ([], schema() * 2, schema(["binding_id", "finding_id"]), None):
            self.assertEqual(artex_traffic_lists(tools, message()), reference)
        other = "bind_finding_traffic"
        self.assertEqual(artex_traffic_lists(schema(), message(other)), message(other))
        result = artex_traffic_lists(schema(), message())["choices"][0]["message"]
        self.assertEqual(result["content"], ATTEMPT)
        expected = json.loads(ATTEMPT)
        del expected["binding_id"]
        self.assertEqual(json.loads(result["tool_calls"][0]["function"]["arguments"]), expected)

    def test_interleaved_fragments_and_late_name_keep_call_and_choice_ids(self):
        original = frame([call(None, ATTEMPT[:11]), call("other", ATTEMPT, 1)])
        unrelated = frame([call("unrelated", ATTEMPT)], 1)
        end = frame([call(TRAFFIC_TOOL, ATTEMPT[11:])])
        footer = 'data: {"choices":[],"usage":{"total_tokens":321}}\n\n' + DONE
        output = artex_traffic_lists(schema(), original + unrelated + end + footer)
        self.assertIn(unrelated, output)
        self.assertTrue(output.endswith(footer))
        frames = [json.loads(line[5:]) for line in output.splitlines() if line.startswith("data: {")]
        first, other = frames[0]["choices"][0]["delta"]["tool_calls"]
        last = frames[2]["choices"][0]["delta"]["tool_calls"][0]
        self.assertEqual(other, call("other", ATTEMPT, 1))
        self.assertEqual(first["id"], "tool-0")
        self.assertEqual(last["function"]["name"], TRAFFIC_TOOL)
        combined = first["function"]["arguments"] + last["function"]["arguments"]
        self.assertEqual(json.loads(combined), {"finding_id": "1", "length": 0, "offset": 0, "side": "response"})

    def test_ambiguous_malformed_unrelated_or_incomplete_responses_pass_through(self):
        for arg in ('{"finding_id":"1"}', '{"binding_id":"","binding_id":"9","finding_id":"1"}',
                    '{"binding_id":"","finding_id":"0"}', '{"binding_id":"","finding_id":"-1"}',
                    '{"binding_id":"","finding_id":"1","extra":true}', '{"binding_id":null,"finding_id":"1"}',
                    '{"binding_id":" ","finding_id":"1"}', '{"binding_id":"71","finding_id":"1"}', "{"):
            data = frame([call(TRAFFIC_TOOL, arg)]) + DONE
            self.assertEqual(artex_traffic_lists(schema(), data), data)
        data = frame([call(TRAFFIC_TOOL, ATTEMPT)])
        for end in ("", "data: {\n\n" + DONE, 'data: {"error":true}\n\n' + DONE):
            self.assertEqual(artex_traffic_lists(schema(), data + end), data + end)
