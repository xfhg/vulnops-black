# ARTEX 0.7.1 sandbox startup

**The pinned runner can race during first use of a task.** The Open Lab
checklist pilot logged a container name conflict while two worker activity
windows overlapped. The saved evidence lacks the container name, owner and
Docker event sequence. The cause of that specific pause remains unconfirmed.

## Reproduce offline

Use Python 3.11+ and a Go toolchain that supports the race detector. Supply
the upstream source archive specified in [images.lock.json](../../images.lock.json).
From the repository root, run

```sh
python3 -B deploy/live-engines/artex-lab/runner/reproduce.py /path/to/ARTEX-source.tar.gz
```

The script checks the archive SHA-256 and runner revision. It copies only
the sandbox package sources and this test into a temporary directory.
The test calls the original `DockerBackend.Exec` with an in-memory HTTP
transport. It uses no Docker socket, shell commands inside a container, model,
credentials or live targets.

For task 1, the fake engine holds the missing-proxy DELETE responses until
all callers have passed the empty task lookup. It accepts just one create
per container name. A passing test reproduces this specific failure schedule.

| Concurrent first calls | Proxy creates rejected with HTTP 409 | Subsequent calls that succeeded |
|---:|---:|---:|
| 1 | 0 | 3 of 3 |
| 2 | 1 | 3 of 3 |
| 3 | 2 | 3 of 3 |

Observed with Go 1.27.4 on macOS arm64 at runner revision
`6479ed70f339057118e32b93df238850eed658b7`. These counts measure a forced
ordering, not incident frequency. The Go race detector reported no memory
race. The conflict occurs in the Docker name reservation.

## Scope of the mitigation

[ensureTask](https://github.com/BaaRai/ARTEX/blob/6479ed70f339057118e32b93df238850eed658b7/sandbox/docker.go#L441-L598)
unlocks after the task lookup. It removes and creates fixed names such as
`artex-egress-1` before publishing the task. Two calls can see the same
empty slot. Changing the Compose project or task network prefix does not
isolate these names.

The VulnOps preflight rejects existing foreign names, including stopped,
unlabelled containers. A name match never authorizes removal. This check
cannot prevent races after launch. Use a dedicated Docker daemon. On
recurrence, retain timestamps, task ID, component, container ID, ownership
and create/start/destroy events before cleanup. Exclude command arguments,
environment values, raw logs and credentials.

The runner still needs a task-scoped lock shared by initialization, kill
and deletion. Keep command execution concurrent once the worker is ready.
Before changing the runner pin, verify one owned worker/proxy pair under
concurrent starts, safe cancellation and deletion, and rejection of foreign
owners. The current model, worker slots and runner image are unchanged.
