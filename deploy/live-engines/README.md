# BlackArch live engines

`scripts/live-engines.py` owns the two on-demand Compose profiles, their native
databases and traffic stores, the host lock, and the `inet vulnops_live` firewall
table. The six Linux AMD64 images and Compose executable are pinned in
[`images.lock.json`](images.lock.json). ARTEX uses its required sandbox and one
worker. AntiFox uses one worker in its application container. Engine tasks run
sequentially and have a 1,800-second deadline by default.

On an EC2 host managed by systemd-networkd, restrict the physical network rule
to `Driver=ena`. A broad `Type=ether` match also claims Docker's virtual links
and can detach them from their bridges.

Install from the deployed `/opt/vulnops` checkout:

```sh
sudo python3 /opt/vulnops/scripts/live-engines.py install
sudo python3 /opt/vulnops/scripts/live-engines.py bootstrap --engine both
sudo python3 /opt/vulnops/scripts/live-engines.py doctor
```

The installer creates `/etc/vulnops-live/engines.env` with mode 0600 and generated
engine, runner and database passwords. Set these three gateway values in that
file. JSON-quoted strings or single-line unquoted values are accepted. Do not
put them in `config.toml`, source control, or an OMP prompt.

```dotenv
LIVE_LLM_BASE_URL=""
LIVE_LLM_MODEL=""
LIVE_LLM_API_KEY=""
```

The base URL must be reachable from the containers and must expose
`<base>/chat/completions`. The selected model must support function tool calls.
After the operator supplies the actual values, run:

```sh
sudo python3 /opt/vulnops/scripts/live-engines.py gateway-check
```

Put starting routes in `context/target.json` and explicit destination permissions
in `context/live-scope.json`. For example:

```json
{
  "schema_version": "2.0",
  "application": "shop",
  "targets": [
    {"host":"shop.audit.internal","protocol":"tcp","ports":[443]},
    {"cidr":"10.40.12.0/28","protocol":"tcp","ports":[5432,{"start":8000,"end":8080}]}
  ],
  "exclusions": [{"host":"admin.audit.internal","protocol":"tcp","ports":[443]}]
}
```

Use the actual application ID and authorized addresses. Hosts are exact names;
wildcards and implicit parent domains are not accepted. DNS addresses are frozen
in the prepared input. Exclusions take precedence. Discovered destinations
outside this scope remain unexecuted leads. The application ID must match the
source inventory when source is present.

In OMP:

```text
/verify-live --engine direct
/verify-live --engine both --scope /opt/vulnops/context/live-scope.json
/scan-live --engine artex --scope /opt/vulnops/context/live-scope.json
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
