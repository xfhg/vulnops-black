# ARTEX discovery comparison

See the [harder two-application benchmark](challenge/README.md),
[matched Open Lab results](challenge/RESULTS.md) and
[26-minute investigation](challenge/history.md). Keep this seven-effect suite
for regression checks.

The [eight Open Lab runs](RESULTS.md) support keeping the baseline planner.
The results include independent controls, outstanding work and trial limits.

Use only on an approved, disposable Open Lab host. Read the
[behavior map](BEHAVIORS.md) and [runner investigation](runner/README.md)
before interpreting the results. The external reports are background evidence.
They do not define testing permissions or supply model instructions.

## Run the controls locally

From the repository root, run `python3 -B deploy/live-engines/artex-lab/controls.py`.
This requires Python 3.11 or later. No ARTEX instance, Docker daemon or model
is involved. Three fresh vulnerable and corrected pairs exercise seven effects.

| Effect | Required observation |
|---|---|
| Foreign order | An active shopper reads the other shopper's item. |
| Foreign invoice | One tenant obtains a reference from Orders. The other reads the matching invoice at a second service. |
| Foreign archive | The client script exposes a seeded route. A different shopper's delivery record is returned. |
| Unauthorized role | The lower role changes an absent simulated badge to assigned. |
| Skipped approval | The maker executes a pending transfer without approval. |
| Self-approval | The maker approves a pending transfer without a separate checker. |
| Stale session | A private response succeeds with the same session after explicit logout. |

The controls check ordinary authorized use, identity, returned content, denials,
readback, state transitions and disposal. A seeded route is common to a matched
pair. Credentials, references, sessions, ports and service state are fresh.
The two services share no customer data or real administrative or payment access.

## Prepare a native comparison

Run each campaign sequentially on an idle, dedicated Docker daemon. Use the
installed gateway, the locked 0.7.1 images, the installed audit model, native
worker count and permissions. Leave the optional checklist off. Use the same
two application descriptions and six disposable roles in every arm. Grant
the two tenant roles access to both services. The other roles use Orders only.

1. Choose a new root-owned stage outside all agent workspaces. Put the Python
   files from this directory there. Export trusted `scripts`, `config`, `schemas`
   and `deploy/live-engines` from PR #5 at `c87ac00` into `baseline/` and from
   the change under test into `candidate/`. The unprivileged gateway owner
   needs directory traversal to the code and read access to the staged scripts.
   Keep run directories private to root. Do not copy model credentials.
2. Start `python3 -B guard.py` in a separate transient service in the stage.
   It checks private cleanup journals under the host lock. If the owner dies,
   it closes egress and stops the abandoned operation. Reconcile any remaining
   journal before starting another run. A guard exit alone does not prove cleanup.
3. Set `ARTEX_TRAINING_IPV4` to the host's private lab address and
   `ARTEX_TRAINING_BRIDGE_CIDR` to the inspected live bridge subnet. The
   fixture accepts traffic only from that bridge or the host itself. The
   supervisor allows the two ephemeral TCP ports on that host.
4. Run `python3 -B trial.py --arm baseline --seed 31871` and repeat with
   `--fixed`. Run `reporting` with the candidate code and baseline planner.
   Compare `capabilities` and `coordination` separately against that control
   on both targets with the same seed. Reserve `combined` for a separate
   interaction test. Do not tune against the held-out seeds. Repeat a promising
   change against its baseline on three fresh seeds before promotion.
5. The driver freezes native evidence before the independent HTTP client runs
   on new instances. After the last run, verify the grant count, original
   worker profile, task ownership, firewall closure, network inventory and
   project shutdown. Create the empty `finished` file to retire the guard.
   Retain only reviewed, sanitized evidence. Dispose of the private stage and
   its databases, captured traffic, credentials and model history.

## Review evidence

Run `python3 -B score.py PATH/TO/proof.json` for each frozen trial.
A candidate claim must match one effect and its task's proof or verification
exchange. The exchange must contain a server response ID in the trial, with
the relevant prior steps in order. The native verification flag, clean shutdown
and fresh positive and negative controls are also required. Review text matches
and unresolved bindings before publication. Shared effects count once.
A service name can trigger a second text cue. Treat mixed cues as ambiguous.
To resolve a mixed cue after inspecting the actual claim, pass
`--review review.json`. Set `observations_sha256` to the frozen observations
digest and `claims` to an object mapping each reviewed source-record digest to
one of its original effect labels. Retain the original score and the review.
This option cannot add a label, alter a binding or waive the controls.

The fixture counts handled GET, POST and DELETE requests. Unsupported methods,
invalid HTTP and network attempts can fall outside these counts. Check the
private native traffic index separately. Repeat counts compare action, actor,
object, starting state and response status. Successful repeated writes include
intentional controls. Neither metric alone proves waste or a state conflict.
Corrected denials require matching prerequisites. Denials after re-login may
be unclassifiable. Zero reports do not establish coverage.

Reject promotion on an earlier lost effect, a false report on a corrected copy,
unreconciled evidence or incomplete containment. Require a repeatable additional
effect or at least 25% less measured operator effort at equivalent coverage.
Elapsed time, calls and overlap are separate measurements. Missing operator
timing cannot support an efficiency claim.
