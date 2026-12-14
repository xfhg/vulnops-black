# BlackArch live engines

## After an audit

On a prepared host, configure the shared gateway once and list the authorized
remote services for this application. These are the only two live-testing inputs.

**1.** Edit the three gateway values in `/etc/vulnops-live/engines.env` (root, mode
0600). Keep the generated service credentials. The model must support Chat
Completions with function tools. Never commit credentials or paste them in OMP.

```dotenv
LIVE_LLM_BASE_URL=https://gateway.example.com/v1
LIVE_LLM_MODEL=your-model
LIVE_LLM_API_KEY=your-key
```

**2.** Set `context/target.json` in the application checkout.

```json
{
  "endpoints": [
    {"service": "frontend", "url": "https://app.lab.example"},
    {"service": "api", "url": "https://api.lab.example"}
  ]
}
```

**3.** In OMP, select one engine.

```text
/verify-live --engine decepticon
```

Use `artex` or `antifox` instead to select another engine. The session finds
the completed audit and linked Advantage report. It checks the gateway,
starts the selected stack, collects results, stops the stack, independently
replays decisive observations and publishes the linked report. With zero
eligible cases it publishes immediately and starts nothing.

Engine permissions cover the listed hosts and TCP/UDP ports. Paths are starting
routes. HTTPS and WSS default to 443, HTTP and WS to 80. Supply a port for
other schemes. List callback destinations explicitly. DNS results are pinned
at intake. Optional `exclusions` use the existing `live-scope.schema.json`
rules. An explicit `--scope` takes precedence over a configured legacy path
or existing `context/live-scope.json`. Legacy permissions replace the derived
allowlist. Exclusions from the target file still apply. A missing explicit
scope fails closed.

Use `/scan-live --engine decepticon` for discovery. Without source, specify
`application` in the same file or give the first service a valid application ID.
`both` still runs ARTEX and then AntiFox. Each job has a 1,800-second deadline.

## Host preparation

The [image lock](images.lock.json) pins twelve Linux AMD64 images and Compose.
The [Decepticon release](https://github.com/BitterSecurity/Decepticon/releases/tag/v2.2.2)
supplies four images. Its PostgreSQL and Neo4j dependencies have separate pins.
The supervisor checks the pinned digest and platform, then checks the installed
LangGraph package version. It uses the native client inside the container.
No Decepticon service publishes a host port. No Decepticon container mounts the
Docker socket. A separate proxy network keeps gateway credentials out of the
target sandbox. The read-only engagement rules and host firewall enforce scope.

On EC2, restrict systemd-networkd's physical network match to `Driver=ena`
to avoid claiming Docker bridges. On a new connected host, run the following
once. On a preloaded image, use `install --offline` during provisioning.

```sh
sudo python3 /opt/vulnops/scripts/live-engines.py install
sudo python3 /opt/vulnops/scripts/live-engines.py bootstrap --engine both
sudo python3 /opt/vulnops/scripts/live-engines.py bootstrap --engine decepticon
sudo python3 /opt/vulnops/scripts/live-engines.py doctor
```

`/verify-live` keeps `direct` as its default. `/scan-live` defaults to ARTEX and
can start without a completed source audit. Native storage lives below
`/var/lib/vulnops-live`. ARTEX listens only on `127.0.0.1:8787`; AntiFox listens
only on `127.0.0.1:8797`. The databases, recording proxies and ARTEX runner have
no published ports. The supervisor closes target egress before starting a stack,
pauses stored tasks, removes stale workers, configures the selected scope, and
then creates or resumes its recorded task. Each new job requires at least 8 GiB
free disk. A cleanup failure stops the sequence.

The installed firewall unit runs before Docker. The recovery timer checks for
an expired or dead supervisor every 30 seconds. Recovery touches only this
integration's Compose services, ARTEX task containers, replay containers and
firewall table. Existing host firewall tables stay in place. To cancel a known
run or recover after an interrupted host session:

```sh
sudo python3 /opt/vulnops/scripts/live-engines.py cancel --run RUN_ID
sudo python3 /opt/vulnops/scripts/live-engines.py recover
```

Discovery publications live in
`scans/<application>/live-assessments/<run>/`. They contain normalized findings,
Markdown, execution receipts, replay evidence, native report attachments,
metrics, and source-review leads. A subsequent source audit snapshots these
leads before ThreatModel. It must review current source and bind a lead to a
source-backed hunt question before giving it source-finding authority.

The real gateway and four authorized lab cases are a separate qualification.
Record authenticated access control, a service-to-service path, a deployment
configuration issue, and a correctly enforced control. Compare accepted results
and actual operator minutes with direct testing. Before publishing a run, write
the measured inputs to `operator-metrics.json` in its returned replay workspace:

```json
{
  "operator_minutes": null,
  "baseline_operator_minutes": null,
  "material_findings_missed_by_direct": []
}
```

Replace the null values with actual minutes. The optional finding IDs must refer
to independently reproduced results in that run. The publisher combines these
inputs with engine time, model usage, duplicates and failed reproductions in
`metrics.json`. A 25% reduction in operator time, or one material confirmed
finding missed by direct testing, meets the pilot criterion. Missing
measurements remain `pending`.
