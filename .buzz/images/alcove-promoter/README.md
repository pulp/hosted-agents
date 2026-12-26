# alcove-promoter

A small ordinary program with no model in it. It watches the product repo's
releases and promotes each one: staging first, then the staging suite, then
production only on green.

Flow per release, oldest unfinished release first (a green release waiting
on production is never orphaned by a newer one; a release waiting behind the
production hold does not block the line):

1. Verify the tag's commit is on main and its required checks are green
   (only GitHub Actions runs count, newest run per name decides, skipped is
   not green), and that the release workflow's run on the tag has succeeded
   (the release page appears before the images are built). Anything else
   stops the release.
2. Open (or find, by exact title) the staging merge request on the
   app-interface fork path, /lgtm it, and let the self-service merge bot
   land it. The branch is cut from the current upstream commit, never from
   the lagging fork. The deploy file's `ref` is written as the release's
   40-hex commit, never its tag: the app-interface schema for a saas
   target allows only a commit or master, main, internal and stable, so a
   tag in `ref` fails the AppSRE merge check; anything that is not forty
   hex characters is refused before a write, and the fake GitLab refuses
   the same content in tests. A merge request found by title is trusted
   only after its author, branch and changed file are verified, and a
   missing /lgtm (a restart between create and note) is re-posted.
3. Wait for staging's `/api/v1/health` to report the new version, then run
   the staging suite from the repo at the tag, once per release; the suite
   gets the install base URL, never the health endpoint, and nothing else
   from the environment besides PATH and HOME.
4. On green, the same for production. On failure, stop the release for good.

Failures and production holds post a machine-formatted commit status on the
release commit (`PROMOTER stopped: <code>`, `PROMOTER production hold:
<code>` with a short fixed reason code; detail goes to the pod log) that
wakes alcove-dev. A promotion merge request whose own checks failed — its
pipeline, or the external status checks GitLab gates the merge on (the
AppSRE merge check) — is woken the same way at once with `PROMOTER:
staging_mr_checks_failed` or `PROMOTER: production_mr_checks_failed`, once
per release, instead of waiting the merge timeout out as "slow"; the
release keeps its place, because a check can also fail for reasons outside
this change. The wake is persisted as owed before the first post
attempt and retried on every tick until it lands. Statuses are one-way: the
promoter never reads them as input. A production hold never lifts by
itself: staging was green for the release that broke production too. It
ends with a reviewed one-line pull request (`unhold_production: <tag>` in
the config), effective only once that named release — strictly newer than
the one that broke production — is green on staging. The line works once.
Nothing is ever rolled back. When the release the unhold line names stays
slow, the promoter does not go back to an older held release: a person
decides — get that merge request merged, or name a newer release.

Every step is idempotent: state persists atomically per release phase, merge
requests are found by title before being created, and a restart never
promotes twice and never skips the tests. `hold_production: true` in the
config is the one-line gate that keeps production untouched until the first
deploy is approved.

Before the promoter was allowed to write anything on the pod, a rehearsal
(`-rehearse`) of the current release had to pass: every read went against the
real GitHub, GitLab, health endpoints and deploy file, every write was
printed instead (with the full deploy file diff), and nothing was persisted.
The rehearsal ran once, printed one clear final line (`REHEARSAL PASSED` or
`REHEARSAL FAILED` with the reason), and then waited for SIGTERM — the same
on a failure — so the pod stayed Running until a person had read the output.
It passed on v0.63.5 (2026-12-25); the pod now runs `-write`. A release tag
older than the staging suite directory cannot run it; in rehearsal that was
printed as an `ASSUMED` line and passed over, while a real promotion still
fails on it.

The image bakes Red Hat's internal root CA into the system trust store
(the same committed `rh-internal-root-ca.crt` and sha256 pin agent-base
uses), so its GitLab calls trust the internal chain; the system store, not
an env var, because the suite's scrubbed environment would drop the
variable. Pull request jobs build the image without pushing and run it
once with no flag: it must refuse to start.
Writing is the explicit `-write` choice: with neither `-write` nor
`-rehearse` the promoter prints why and refuses to start, both together
are an error, `-once` needs `-write`, and the image has no CMD, so a lost
or misspelled argument line can never make it write. A Go test holds the
deployment manifest to exactly one `args: ["-write"]` line (comments
ignored, a second container's arguments make it fail), and the promoter's
test workflow runs whenever the manifest changes, so turning on real
writes means visibly changing the manifest, the flag and the test in one
reviewed pull request.

Configuration on the pod is split by who reviews it: `PROMOTER_CONFIG`
holds the public part as one env value in the deployment manifest, and
`PROMOTER_INTERNAL` holds exactly the six install keys from a single-key
Secret mount (the four install keys plus the staging test login the suite
signs in with); the loader refuses each part's keys in the other. The two
login keys are optional: the promoter version before this one refuses any
internal key it does not know, so they land in the Vault entry only after
this version is live; until then the pod runs on the four old keys and the
suite reports its work checks as not run. The
process is non-dumpable from its first instruction, so the staging suite
it spawns — same user, clean environment — still cannot read its
environment where the tokens live.

Credentials: `GH_TOKEN` and `GITLAB_TOKEN` env vars from single-key Secret
mounts. No Bridge credentials; the health endpoints answer without login.

Rolling back to v0.3.4 (the digest pinned in the deployment manifest's
comment) is more than repinning the image: the older binary refuses config
it does not know, so the rollback pull request must also remove
`suite_mode` from `PROMOTER_CONFIG` and the Vault entry `agent-merge-bot-rh`
must go back to version 2 (the four old internal keys, without the staging
test login) — or the pod crash-loops on unknown keys. The same ordering
applies in reverse on the way forward.

See `config.example.yaml` for every key; the real values live only in the
pod's config. Tests (`go test ./...`) cover the promotion scenarios against
strict fakes (unknown parameters, wrong types and overlong status texts are
rejected): failed suite, version never comes up, unhealthy production,
restart mid-promotion, two releases close together, the off-main and
red-checks gates, the release-run gate, the deploy-file bump against golden
files, the hold rules, the wake retry, and the rehearsal.
