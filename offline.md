# VulnOps installation and verification

VulnOps supports Linux AMD64 and macOS ARM64. Use Bash, Git and Python **3.11+**.
Run the commands below from the installation root. Model-backed work requires
access to the configured LLM provider.

- For a source checkout, follow the [checkout prerequisites](README.md#checkout-prerequisites).
  Use `scripts/install-tools.sh` for the tools pinned in
  `config/offline-pack.<platform>.lock.json`. Use `./run.sh login` for provider sign-in.
- For a preinstalled image with `offline-pack-manifest.json`, go directly to
  [verification and configuration](#verify-and-configure-an-installed-image).
  The image must already contain the tools, native runtime, grammars and OSV databases.

## OSV snapshot maintenance

In a connected source checkout, download the snapshot pinned in
`config/osv-snapshot.lock.json` with the following command.

```bash
bash scripts/fetch-osv-db.sh
```

This preserves the lock. To prepare a new snapshot, run
`bash scripts/fetch-osv-db.sh --refresh-lock <snapshot-id>`. Review and commit
the updated lock. Do not refresh databases in a verified installation.

## Verify and configure an installed image

Use the matching host platform and run the following check before configuration.

```bash
bash setup.sh verify
```

Verification checks the immutable inventory, platform, tools, native assets,
grammars, Codegraph relocation, all locked OSV databases and OMP startup without
downloading dependencies. If it fails, restore a known-good image. Do not edit
the manifest or replace individual immutable files.

Edit `config.toml` for your provider, authentication and all twelve `[llm.routing]`
selectors, including optional workflows. Use [config.toml.example](config.toml.example)
for current defaults and supported fields. Legacy `llm.selector`, `llm.roles` and
`llm.verification` settings are unsupported.

For OAuth authentication, use the installation's local credential store.

```bash
bash setup.sh login openai-codex
```

Omit the provider to use the one in `llm.routing.audit_lead`. Login contacts that
provider's authentication service. It does not install dependencies. Configurations
with credentials already supplied through their supported provider mechanism can
skip login.

Generate the local OMP configuration.

```bash
bash setup.sh configure
```

This rechecks the installation, validates the configuration **offline** and
writes `.harness/offline-install.json`. Re-run it after configuration changes.
Check live provider access separately before an audit. The launchers also
run this check.

```bash
bash scripts/validate-config.sh
```

An unavailable configured route fails without model substitution. Correct its
selector, provider records or credentials. Use `setup.sh login <provider>` to
renew OAuth authentication. Do not refresh the model catalog or install tools to
repair an authentication failure.

## Run an assessment

Place the authorized application under `target/` as one Git repository or multiple
component repositories. Directory prefixes form the source namespace. Keep this
input read-only. Do not build, execute or install dependencies inside it.

```bash
./run.sh "audit the target application"

# Optional fresh informed-attacker investigation of a completed ordinary audit:
./advantage.sh <completed-audit-base> --mode deep --depth full
```

These are terminal entrypoints. Inside an existing prepared OMP session, request
Advantage through its controller instead of launching another OMP. The agents,
skills and schemas are already present. Ordinary incomplete work can resume.
Every explicit Advantage invocation starts fresh. See [README.md](README.md)
for workflow selection, authentication alternatives, follow-on actions and
separate production remediation.

For live verification on Linux, supply the lab's `context/target.json` after
setup. The inventory check treats the endpoint map as an extra file.
If you rerun `setup.sh`, move the map outside the installation for that command
and restore it afterward. [Live verification setup and example](WORKFLOWS.md#live-verification-after-publication)

Reports live in `scans/`, runtime state in `.harness/` or `work/`, and linked
remediation bundles in `remediations/`. Transfer completed reports with their
sanitized canonical evidence, excluding target source, runtime state, credentials
and recovery archives.

## Runtime boundaries and updates

The template uses `harness.network.linux_agent_egress = "policy_only"` and
`harness.reproduction.mode = "off"`. Ordinary audits with these settings run
without Bubblewrap. Agent-shell egress follows policy, and the configured LLM is
the only network service ordinary and Advantage audits require.

Install working Linux Bubblewrap on the host for enforced egress, safe
reproduction or live probes. Live probes use the host network in either egress
mode. Codegraph failures allow source-only investigation. Image verification
still checks the full immutable inventory. See [ARCHITECTURE.md](ARCHITECTURE.md)
for evidence and containment contracts.

- Leave existing verified images intact. Removing a listed file fails verification.
- When source, locks, schemas, runtime assets or the OSV snapshot change, prepare a
  new image from trusted inputs. Generate a fresh inventory with
  `scripts/offline_package.py create-manifest` and run `bash setup.sh verify` on
  the new image before deployment.
- Stop active sessions before updating runtime and instructions together.
  Preserve completed evidence. Runtime rollback does not rewrite assessment records.

## Workflow logging

Audit, Advantage and remediation launchers capture workflow metadata by default.
Provision the host service once per machine. It accepts bounded events on a local
FIFO and spools them in its own private directory. The host needs an absolute AWS
CLI executable supporting conditional PutObject, SHA-256 checksums and S3 Object
Lock. This is a host dependency only. Image verification and the audit can run
without the service or AWS connectivity.

1. Supply the existing bucket and optional prefix in
   `/etc/vulnops/harness-log-s3-uri`, one `s3://bucket/prefix` per host. Enable
   versioning and default Object Lock retention on that bucket. Configure the
   service identity through an instance role or service-readable
   `/etc/vulnops/aws-config` and `/etc/vulnops/aws-credentials`. Restrict credentials
   to the service account. Grant bucket Object Lock configuration read access and
   object write and checksum read access on the prefix. Grant `s3:ListBucket`
   with `s3:prefix` restricted to the configured prefix's `*/session.jsonl`
   keys so replay can recognize a completed capture. With SSE-KMS, grant the
   corresponding key permissions. Keep service code, AWS, configuration and
   credential helpers in operator-managed locations outside agent-writable paths.
2. Install `scripts/workflow-log-service.py` at
   `/usr/local/libexec/vulnops/workflow-log-service.py` as a root-owned file.
   On Linux, create the dedicated system user and group `vulnops-log`, and add
   harness operators to the group for FIFO write access. Install
   [the systemd unit](assets/log-service/vulnops-log.service) in
   `/etc/systemd/system/`, run `systemctl daemon-reload` and
   `systemctl enable --now vulnops-log`. A new operator login picks up group
   membership. The service defaults to `/usr/bin/aws`. If AWS is installed
   elsewhere, append `--aws /absolute/path/to/aws` to the unit's `ExecStart`.
3. On macOS use a dedicated `_vulnopslog` user and group. Grant operators group
   membership and provision `/var/db/vulnops-log-input` (0750) and
   `/var/db/vulnops-log` (0700) owned by that account. Install
   [the launchd plist](assets/log-service/org.vulnops.workflow-log.plist) as
   root under `/Library/LaunchDaemons/`. Set the Python and AWS executable paths
   to the host installation and run `launchctl bootstrap system /Library/LaunchDaemons/org.vulnops.workflow-log.plist`.

Each capture has immutable `events/<sha256>.json` objects and
a closing `session.jsonl` under the same prefix and capture ID. Controller and
worker sessions have distinct opaque IDs. The stream includes workflow transitions,
phase publications, tool types and statuses, and token counts when OMP supplies them.
Prompts, arguments, tool output, target source and artifact contents stay out
of the spool. The FIFO is a local input shared with the workflow account.
WORM protects accepted bytes after delivery. The stream does not establish an
independent finding verdict or authenticate arbitrary code running as that account.

To see pending events, oldest age and known loss in the current spool, run
`/usr/bin/python3 -I /usr/local/libexec/vulnops/workflow-log-service.py status`
as the Linux service account. On macOS use the plist's Python executable and
add `--spool /var/db/vulnops-log`.
The service retains spooled bytes across network failures and restarts. It
reuses the same conditional key and verifies the stored checksum on a duplicate.
Collector outages, full buffers, full disk or abrupt host loss can leave gaps.
Check service diagnostics for rejected delivery and capture warnings. Upload
continues after launcher exit. Local spools are removed after the final object
is confirmed. Keep the spool on storage sized for the expected outage window.
If a capture ID already has a different immutable final object, the service
retains the conflicting JSONL in a `.conflict` file for inspection.
