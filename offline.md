# VulnOps offline package guide

Build on a connected host, transfer the package, then install without downloading
dependencies. Model-backed work still needs the configured LLM provider. Offline
packaging does not impose a network sandbox or change runtime permissions.

| Platform | Build and destination host |
|---|---|
| `linux_amd64` | Linux x86-64/AMD64 |
| `darwin_arm64` | macOS Apple silicon/ARM64 |

The build host must match the package platform; cross-platform builds are rejected.

## 1. Build on the connected host

Use Bash, Git, `curl`, Python **3.11+**, a clean VulnOps worktree and enough space
for tools, databases, staging copies, the archive and transport chunks. Run these
commands from the repository root.

First download the snapshot pinned in `config/osv-snapshot.lock.json`:

```bash
bash scripts/fetch-osv-db.sh
```

This preserves the lock. To intentionally create a new reviewed snapshot, run
`bash scripts/fetch-osv-db.sh --refresh-lock <snapshot-id>`, then review and commit
the lock before packaging.

Build for the current host:

```bash
# Linux AMD64
bash scripts/offline-pack.sh --platform linux_amd64

# macOS ARM64
bash scripts/offline-pack.sh --platform darwin_arm64
```

The builder installs checksum-locked tools, OMP native dependencies and WASM
grammars, then copies the verified OSV snapshot. It checks the package inventory,
relocation and extracted `setup.sh verify` before publishing:

```text
vulnops-offline-linux-amd64-<12-character-commit>.tar.gz
# or vulnops-offline-darwin-arm64-<12-character-commit>.tar.gz
offline/<platform>/offline-pack-chunks.json
offline/<platform>/*.part-*
```

Tool versions come from `config/offline-pack.<platform>.lock.json`. The package
includes the required grammars and native runtime; system Node and zstd are not
installation prerequisites.

| Option | Purpose |
|---|---|
| `--output /path/to/archive.tar.gz` | Choose the archive destination, outside `offline/`. |
| `--force` | Replace an existing output. |
| `--allow-dirty` | Include uncommitted source and label the package as a development build. |
| `--include-config` | Include local `config.toml` instead of the template. This may disclose credentials in the archive and every chunk. |

Existing generated archives and platform chunks do not make a release build dirty.
Prefer the template and configure credentials after transfer.

## 2. Transfer the archive or its chunks

### Complete archive

Create a checksum on the build host and transfer both files. On Linux:

```bash
sha256sum vulnops-offline-linux-amd64-<commit>.tar.gz \
  > vulnops-offline-linux-amd64-<commit>.tar.gz.sha256
```

Verify on the destination:

```bash
sha256sum -c vulnops-offline-linux-amd64-<commit>.tar.gz.sha256
```

On macOS, use `shasum -a 256` and `shasum -a 256 -c` with the Darwin archive.
SHA-256 checks integrity against the received checksum; publisher authenticity
requires a separately authenticated channel.

### Transport chunks

Transfer this layout from the same release:

```text
offline-build.sh
scripts/offline_package.py
scripts/omp_agent_fields.py
scripts/osv_snapshot.py
offline/<platform>/offline-pack-chunks.json
offline/<platform>/*.part-*
```

Reconstruct the archive with one of:

```bash
./offline-build.sh --platform linux_amd64
./offline-build.sh --platform darwin_arm64
```

Optional `--output /path/to/archive.tar.gz` changes the destination; `--force`
replaces an existing archive. The command checks chunk names, order, sizes and
hashes, rejects unexpected chunks and verifies the final archive. Do not manually
concatenate parts or edit the manifest.

## 3. Install and configure

The destination needs the matching OS/architecture, Bash, Git, `tar`, Python
**3.11+**, standard command-line utilities and disk space for the installation
and assessment outputs. Tool registries and package managers are not needed.

Extract into an empty directory, using the matching archive name:

```bash
mkdir vulnops-offline
tar -xzf vulnops-offline-linux-amd64-<commit>.tar.gz -C vulnops-offline
cd vulnops-offline
bash setup.sh verify
```

Verification checks immutable inventory, platform, tools/native assets, grammars,
Codegraph relocation, all locked OSV databases and OMP startup without provisioning.
If it fails, obtain or rebuild a valid package; do not repair manifests or replace
individual immutable files.

Edit `config.toml` for your provider, authentication and all twelve `[llm.routing]`
selectors, including optional workflows. Use [config.toml.example](config.toml.example)
for current defaults and supported fields. Legacy `llm.selector`, `llm.roles` and
`llm.verification` settings are unsupported.

For OAuth authentication, use the installation's contained credential store:

```bash
bash setup.sh login openai-codex
```

Omit the provider to use the one in `llm.routing.audit_lead`. Login contacts that
provider's authentication service; it does not install dependencies. Configurations
with credentials already supplied through their supported provider mechanism can
skip login.

Generate the local OMP configuration:

```bash
bash setup.sh configure
```

This rechecks the package, performs **offline** configuration validation and writes
`.harness/offline-install.json`. It does not prove model entitlement or live
readiness. On a clean BlackArch host, the unauthenticated provider listed
zero models. Running `configure` before login failed the catalog check.
[Fresh launch evidence](deploy/live-engines/BENCHMARKS.md#fresh-blackarch-launch-with-artex-antifox-and-strix)
includes the pre-login checks that work without a model session. Re-run `setup.sh configure` after configuration changes. Before an audit, check provider
access explicitly; launchers also run this live gate:

```bash
bash scripts/validate-config.sh
```

An unavailable configured route fails without model substitution. Correct its
selector, provider records or credentials; use `setup.sh login <provider>` to
renew OAuth authentication. Do not refresh the model catalog or install tools to
repair an authentication failure.

## 4. Run an assessment

Place the authorized application under `target/` as one Git repository or multiple
component repositories. Directory prefixes form the source namespace. Keep this
input read-only: do not build, execute or install dependencies inside it.

```bash
./run.sh "audit the target application"

# Optional fresh informed-attacker investigation of a completed ordinary audit:
./advantage.sh <completed-audit-base> --mode deep --depth full
```

These are terminal entrypoints. Inside an existing prepared OMP session, request
Advantage through its controller instead of launching another OMP. The package
already includes its agents, skills and schemas; no plugin download is needed.
Ordinary incomplete work can resume; every explicit Advantage invocation starts
fresh. See [README.md](README.md) for workflow selection, authentication alternatives,
follow-on actions and separate production remediation.

## Live runtime on BlackArch

The Linux audit bundle includes the controller code, the [workflows](WORKFLOWS.md), the [operator guide](deploy/live-engines/README.md) and [benchmark evidence](deploy/live-engines/BENCHMARKS.md). The engine cache is provisioned separately on Linux AMD64. macOS can run source audits. The engine supervisor and its host firewall require Linux.

1. Install the audit package and verify OMP 19.7.0 and its matching Linux native module. The packer starts OMP with a temporary home to extract its embedded asset before it records the inventory. It checks the inventory again after launching the relocated tools. Repeat verification on a clean boot when preparing an image.
2. Stage the seven [pinned images](deploy/live-engines/images.lock.json), the prepared ARTEX controller, worker and proxy images, Compose v5.8.1 and the verified Strix v1.8.1 CLI archive. An offline host must already have these assets. Follow the [host installation and bootstrap procedure](deploy/live-engines/README.md#host-preparation).
3. Preserve a clean image boundary. Exclude provider logins, internal service secrets, machine identities, target source, endpoint files, audits and private engine state from reusable images. Generate service secrets per host. Sign in once as the audit operator.
4. Verify all images locally, bootstrap the REST engines and Strix, then confirm the stacks are stopped and no pulls occurred. Check model access separately. Local image availability cannot establish provider access or success on an application.

`setup.sh configure` creates `context/` if it is missing. Add the approved
endpoints to `context/target.json` as the audit operator. The packer excludes all of `context/`,
even with `--include-config`. The installed package accepts two local files
there, `target.json` and the optional legacy `live-scope.json`. Leave the
legacy file absent to derive permissions from the endpoint map. Both
files can stay in place during setup checks and subsequent launches.
Use regular files. Other additions and links outside the package fail
verification. Older packages need a rebuild to get this inventory policy.
[Target example and verification workflow](WORKFLOWS.md#live-verification-after-publication)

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
reproduction or live probes. Ordinary audit egress policy is independent of
live permissions. Direct verification without a scope file or exclusions retains
the host network. Configured scopes and exclusions select the scoped runner.
Engines and scoped replay use the filtered live network. Codegraph failures allow source-only investigation. Package verification
still checks its shipped inventory. See
[ARCHITECTURE.md](ARCHITECTURE.md) for evidence and containment contracts.

- Lost only the archive: reconstruct it from unchanged verified chunks.
- Changed source, locks, schemas, runtime assets or OSV snapshot: build a new package.
- Deploy runtime and instructions together after stopping active sessions. Preserve
  completed evidence; runtime rollback does not rewrite assessment records.

Never pair a new archive with an old chunk manifest or edit package manifests by hand.

## Workflow logging

Audit, Advantage and remediation launchers capture workflow metadata by default.
Provision the host service once per machine. It accepts bounded events on a local
FIFO and spools them in its own private directory. The host needs an absolute AWS
CLI executable supporting conditional PutObject, SHA-256 checksums and S3 Object
Lock. This is a host dependency only. Package verification and the audit can run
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
