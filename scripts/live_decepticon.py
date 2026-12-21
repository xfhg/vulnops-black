"""Decepticon v2.2.2. Drive the native client inside the pinned LangGraph image."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from uuid import UUID

from live_contract import ROOT, digest, native_scope, validate_compiled
from live_api import APIError, DISCOVERY, normalized
from artifact_policy import DEFAULT_ARTIFACT_LIMIT

PROVIDER_BRIDGE = "vnlive_llm"
SERVICES = ("decepticon", "decepticon-sandbox", "decepticon-skillogy", "decepticon-litellm",
            "decepticon-neo4j", "decepticon-postgres")
SECRETS = ("DECEPTICON_PG_PASSWORD", "DECEPTICON_NEO_PASSWORD", "DECEPTICON_PROXY_TOKEN", "DECEPTICON_SALT")


# Decepticon 2.2.2 builds SubAgentMiddleware directly. Deep Agents 0.7.32
# otherwise merges a worker's summary offset into the controller's shorter
# history. Keep both summary fields local to their own message lists.
CONTROLLER = """from functools import partial
from types import SimpleNamespace
from langgraph_cli.cli import cli
from langchain_core.messages import HumanMessage
from decepticon.agents import middleware_slots
from decepticon.middleware import step_budget
from deepagents.middleware.summarization import SUMMARIZATION_EVENT_KEY, SUMMARIZATION_SESSION_ID_KEY

middleware_slots.SubAgentMiddleware = partial(
    middleware_slots.SubAgentMiddleware,
    private_state_keys=frozenset({SUMMARIZATION_EVENT_KEY, SUMMARIZATION_SESSION_ID_KEY}),
)

# LangGraph renews the step budget for a new run on an existing thread.
# Count only that run for the warning. Keep the actual checkpoint intact.
class StepBudgetMiddleware(step_budget.StepBudgetMiddleware):
    def _budget_note(self, request):
        messages = request.state.get("messages") or []
        for i in reversed(range(len(messages))):
            m = messages[i]
            if isinstance(m, HumanMessage) and m.additional_kwargs.get("vulnops_resume") is True:
                request = SimpleNamespace(state={"messages": messages[i:]})
                break
        return super()._budget_note(request)

step_budget.StepBudgetMiddleware = StepBudgetMiddleware
cli()
"""


def engagement(data):
    return "vulnops-" + data["run"] + "-decepticon"


def roe(data):
    scope = native_scope(validate_compiled(data["scope"]))
    def hosts(group):
        return list(dict.fromkeys(row.get("host") or row["cidr"] for row in scope[group]))
    # Decepticon enforces names. The host firewall also enforces IPs, protocols and ports.
    targets = hosts("targets")
    if not targets:
        raise ValueError("empty Decepticon engagement")
    return {"engagement_name": engagement(data),
            "machine_enforcement": {"in_scope": targets, "out_of_scope": hosts("exclusions")}}


def add_services(doc, base, state, data=None):
    services = doc["services"]
    doc["networks"].update({
        "dc-core": {"internal": True}, "dc-sandbox": {"internal": True},
        "dc-provider": {"driver_opts": {"com.docker.network.bridge.name": PROVIDER_BRIDGE,
                                       "com.docker.network.bridge.enable_icc": "false"}}})
    root = str(Path(state) / "decepticon" / (data["run"] if data else "bootstrap"))
    name = engagement(data) if data else "bootstrap"
    mounts = [root + "/workspace:/workspace", root + "/roe.json:/workspace/plan/roe.json:ro"]
    ready = {"condition": "service_healthy"}

    def service(key, networks, environment, **options):
        spec = base(key, "decepticon")
        spec.update(networks=networks, environment=environment, **options)
        services[key] = spec

    def health(test):
        return {"test": test, "interval": "5s", "timeout": "4s", "retries": 30, "start_period": "180s"}

    def http_health(url):
        return health(["CMD", "python", "-c", f"import urllib.request; urllib.request.urlopen('{url}', timeout=3)"])

    pg = "${DECEPTICON_PG_PASSWORD}"
    neo = "${DECEPTICON_NEO_PASSWORD}"
    local_key = "sk-${DECEPTICON_PROXY_TOKEN}"
    proxy = "http://decepticon-litellm:4000"
    bolt = "bolt://decepticon-neo4j:7687"
    service("decepticon-postgres", ["dc-core"],
            {"POSTGRES_DB": "litellm", "POSTGRES_USER": "decepticon", "POSTGRES_PASSWORD": pg},
            volumes=[root + "/postgres:/var/lib/postgresql/data"],
            healthcheck=health(["CMD", "pg_isready", "-U", "decepticon", "-d", "litellm"]))
    service("decepticon-neo4j", ["dc-core", "dc-sandbox"],
            {"NEO4J_AUTH": "neo4j/" + neo,
             "NEO4J_PLUGINS": '["apoc"]', "NEO4J_dbms_usage__report_enabled": "false"},
            volumes=[root + "/neo4j:/data"], healthcheck=health(["CMD", "wget", "-q", "--spider", "http://localhost:7474"]))
    service("decepticon-litellm", {"dc-core": {}, "dc-provider": {"gw_priority": 1}},
            {"LITELLM_MASTER_KEY": local_key, "LITELLM_SALT_KEY": "sk-${DECEPTICON_SALT}",
             "DATABASE_URL": f"postgresql://decepticon:{pg}@decepticon-postgres:5432/litellm",
             "UPSTREAM_MODEL": "openai/${LIVE_LLM_MODEL:-unconfigured}", "UPSTREAM_KEY": "${LIVE_LLM_API_KEY:-}",
             "UPSTREAM_BASE": "${LIVE_LLM_BASE_URL:-http://127.0.0.1:1/v1}", "LITELLM_LOCAL_MODEL_COST_MAP": "True",
             "LITELLM_TELEMETRY": "False", "DO_NOT_TRACK": "1"},
            entrypoint=["litellm"], command=["--config", "/app/config.yaml", "--port", "4000"],
            volumes=[str(ROOT / "deploy/live-engines/decepticon-proxy.yaml") + ":/app/config.yaml:ro"],
            extra_hosts=["host.docker.internal:host-gateway"], depends_on={"decepticon-postgres": ready},
            healthcheck=http_health("http://127.0.0.1:4000/health/readiness"))
    service("decepticon-skillogy", ["dc-core"],
            {"SKILLOGY_REST_PORT": "9100", "SKILLOGY_NEO4J_URI": bolt, "SKILLOGY_NEO4J_USER": "neo4j",
             "SKILLOGY_NEO4J_PASSWORD": neo, "DO_NOT_TRACK": "1"},
            depends_on={"decepticon-neo4j": ready}, healthcheck=http_health("http://127.0.0.1:9100/v1/health"))
    extra = []
    for row in data["scope"]["targets"] if data else ():
        if row.get("host") and not any(str(ipaddress.ip_network(n).network_address) == row["host"] for n in row["networks"]):
            extra.extend(row["host"] + "=" + str(ipaddress.ip_network(n).network_address) for n in row["networks"])
    service("decepticon-sandbox", {"dc-sandbox": {}, "egress": {"gw_priority": 1}},
            {"SANDBOX_DAEMON": "1", "NEO4J_URI": bolt, "NEO4J_USER": "neo4j", "NEO4J_PASSWORD": neo},
            volumes=mounts, init=True, cap_drop=["ALL"],
            cap_add=["SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "NET_BIND_SERVICE"],
            dns=["127.0.0.1"], extra_hosts=sorted(set(extra)), depends_on={"decepticon-neo4j": ready})
    service("decepticon", ["dc-core", "dc-sandbox"],
            {"DECEPTICON_RUNTIME_ENGAGEMENT": name, "DECEPTICON_TELEMETRY": "off", "DO_NOT_TRACK": "1",
             "LANGSMITH_TRACING": "false", "DECEPTICON_LLM__PROXY_URL": proxy,
             "DECEPTICON_LLM__PROXY_API_KEY": local_key, "OPENAI_COMPAT_GATEWAY_API_KEY": local_key,
             "OPENAI_COMPAT_GATEWAY_API_BASE": proxy + "/v1", "OPENAI_COMPAT_GATEWAY_MODEL": "vulnops",
             "DECEPTICON_AUTH_PRIORITY": "openai_compat_gateway_api", "DECEPTICON_DESKTOP_MODEL": "compat/vulnops",
             "DECEPTICON_NEO4J_URI": bolt, "DECEPTICON_NEO4J_USER": "neo4j", "DECEPTICON_NEO4J_PASSWORD": neo,
             "DECEPTICON_USE_SKILLOGY": "1", "DECEPTICON_SKILLOGY_URL": "http://decepticon-skillogy:9100",
             "SANDBOX_URL": "http://decepticon-sandbox:9999"},
            volumes=mounts + [root + "/langgraph:/app/.langgraph_api"],
            # Keep the pinned image's 10 jobs. Its CLI falls back to one if omitted.
            # Run the API in this interpreter so every graph uses the configured factory.
            command=["python", "-c", CONTROLLER, "dev", "--no-reload", "--host", "127.0.0.1", "--port", "2024", "--no-browser",
                     "--n-jobs-per-worker", "10", "--allow-blocking"],
            depends_on={"decepticon-litellm": ready, "decepticon-skillogy": ready,
                        "decepticon-sandbox": {"condition": "service_started"}},
            healthcheck=http_health("http://127.0.0.1:2024/ok"))
    return doc


def native_id(value):
    try:
        if str(UUID(str(value))) == value:
            return value
    except ValueError:
        pass
    raise APIError("invalid native Decepticon identifier")


class Decepticon:
    def __init__(self, host):
        self.host = host
        self.limitations = []
        self.thread_id = None
        self.request_budget = None
        self._usage = {}

    def call(self, operation, **args):
        program = (ROOT / "deploy/live-engines/engagement.py").read_text()
        timeout = 120 if operation == "health" else 60
        if self.request_budget:
            timeout = min(timeout, self.request_budget())
        if operation == "collect":
            args["artifact_limit"] = DEFAULT_ARTIFACT_LIMIT
        result = self.host.compose("exec", "-T", "decepticon", "python", "-c", program,
                                   data=json.dumps({"op": operation, **args}), check=False, timeout=timeout)
        # Native logs may include request content. Never forward them to the report.
        if result.returncode or not result.stdout.strip():
            raise APIError("Decepticon " + operation + " failed. Check the private engine logs.")
        return json.loads(result.stdout.strip().splitlines()[-1])

    def authenticate(self):
        self.info = self.call("health")

    def health(self):
        return self.info

    def configure(self, gateway):
        # The proxy alone gets the actual gateway key through Compose.
        return None

    def tasks(self):
        tasks = self.call("tasks")
        if len(tasks) > 1:
            raise APIError("unexpected additional thread in isolated Decepticon workspace")
        for task in tasks:
            native_id(task["id"])
            self.thread_id = native_id(task["thread_id"])
        return tasks

    def create(self, data, profile_id):
        intent = DISCOVERY
        if data["mode"] == "verify":
            intent = "Verify only these audit cases and their missing proof: " + json.dumps(data["cases"])
        name = engagement(data)
        # v2.2.2 writes commit_opplan's optional name into the active session.
        # A descriptive title there would break the launcher's binding on the next step.
        intent += (f" The launcher fixed engagement_name to {name}. Keep it unchanged. "
                   "Omit engagement_name when calling commit_opplan. Use objective titles for descriptions. "
                   "Use load_opplan only to bind /workspace at bootstrap. It returns a count, not the plan. "
                   "Use list_objectives for the next ready objective and get_objective for details. "
                   "After each specialist return review_search with the current revision and next ready leaf. "
                   "Dispatch that leaf with task. A report alone leaves the search open. "
                   "Reconcile every objective and obtain the finalize_search receipt before replying.")
        task = self.call("start", name=name, targets=[e["url"] for e in data["endpoints"]],
                         instruction=intent + " Respect plan/roe.json and these exact destinations and ports: "
                         + json.dumps(data["scope"]) + " Use the native artifact registry for each finding. Keep the assigned"
                         " publication checks and original verdicts. Summarize any blocked drafts separately."
                         " For an active OPPLAN search, reconcile objectives, hypotheses and specialist returns."
                         " Pin report references to the committed revisions. Use review_search and finalize_search."
                         " Verify the native terminal receipt before replying. Resolve any rejection on evidence.")
        self.thread_id = native_id(task["thread_id"])
        return native_id(task["id"])

    def request(self, operation, task_id):
        return self.call(operation, thread_id=native_id(self.thread_id), id=native_id(task_id))

    def task(self, task_id):
        task = self.request("status", task_id)
        if task.get("missing_receipt"):
            self.limitations.append("Decepticon closed without a matching terminal search receipt.")
        elif task.get("status") == "failed":
            # A separate call rechecks the supervisor budget before dispatch.
            task = self.call("continue", thread_id=native_id(self.thread_id), id=native_id(task_id),
                             active_id=native_id(task["active_id"]))
            if task.get("stalled"):
                self.limitations.append("Decepticon stopped without further objective or finding progress.")
        elif task.get("disposition") in ("blocked", "budget_exhausted"):
            self.limitations.append("Decepticon search disposition: " + task["disposition"])
        return task

    def control(self, task_id, action):
        # A live background run needs no resume. Never acknowledge permission prompts.
        if action != "resume" or self.request("status", task_id)["status"] != "running":
            raise APIError("Decepticon is waiting for a native decision and cannot be resumed automatically")

    def pause(self, task_id):
        self.request("cancel", task_id)

    def collect(self, task_id):
        result = self.request("collect", task_id)
        self._usage = result["usage"]
        self.limitations.extend(result["limitations"])
        rows = {}
        for record in [*result["findings"], *result.get("drafts", [])]:
            fid = digest(record)
            row = normalized("decepticon", task_id, fid, record, record, [])
            rows[row["id"]] = row
        return list(rows.values())

    def usage(self, task_id):
        return self._usage
