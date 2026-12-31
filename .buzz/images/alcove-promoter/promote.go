package main

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// errStopped is the sentinel stop() returns: a stopped release is a normal
// terminal state for the tick, not an error to log and retry.
var errStopped = errors.New("release stopped")

// errSuperseded is the sentinel a downgrade refusal returns: the release is
// over because a newer one already shipped, without a wake.
var errSuperseded = errors.New("release superseded")

// errSlow is the sentinel for "not done yet, not failed either": a merge
// request the bot has not merged, a release run still building or not
// dispatched yet. The release keeps its place and its failure streak; the
// caller nudges alcove-dev once and the next tick checks again.
var errSlow = errors.New("release is slow, not failed")

// errChecksFailed is the sentinel for "the promotion merge request's own
// checks failed": its pipeline, or the external status checks GitLab gates
// the merge on (the AppSRE merge check). Like slow, the release keeps its
// place — a check can fail for reasons outside this change — but unlike
// slow it is a failure on record, woken at once with its own code.
var errChecksFailed = errors.New("merge request checks failed")

// maxTickFailures is how many ticks in a row may end in an error for one
// release before it stops (staging phases) or puts production on hold
// (production phases) and wakes alcove-dev. Blips are retried well past a
// GitHub hiccup; a streak this long will not fix itself.
const maxTickFailures = 10

// Promoter drives one release at a time through the promotion flow, oldest
// unfinished release first, so a green release waiting on production is
// never orphaned by a newer one. Every step is idempotent: merge requests
// are found by title before being created, health is re-polled, and the
// staging suite runs once per release (persisted as its own phase), so a
// restart never promotes twice and never skips the tests.
type Promoter struct {
	Cfg        Config
	GH         *GitHubClient
	GL         *GitLabClient
	Staging    *HealthPoller
	Production *HealthPoller
	Suite      Suite
	State      *State
	StatePath  string
	Logf       func(format string, args ...any)

	// Canary is the suite the production canary runs; nil means it is
	// built from the config on first use (the tests inject a fake here).
	Canary Suite
	// Bridge provisions the suite's test credentials into the staging
	// Bridge; nil while the model keys or the staging login are unset.
	Bridge BridgeProvisioner
	// canaryFails and canaryRetryAt are the canary's retry bookkeeping, in
	// memory on purpose: a canary result reaches the state file only when
	// a run finishes, so a restart mid-canary starts it from scratch
	// instead of inheriting a half-decided retry.
	canaryFails   map[string]int
	canaryRetryAt map[string]time.Time

	// ShakedownSuite overrides the suite the shakedown runs, for the
	// tests; nil means the shakedown builds its own runner from the
	// config.
	ShakedownSuite Suite

	// rehearsing is set by Rehearse: every write is printed instead of
	// performed, and steps that need the write to have happened (an MR
	// merging, a rollout landing) are assumed and said so in the log.
	rehearsing bool

	// lastLinePost is the last posted line status per context, keyed
	// "head state description". GitHub caps a context at 1000 statuses per
	// commit, so an unchanged status is never reposted; a pod restart
	// reposts once.
	lastLinePost map[string]string
}

func (p *Promoter) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

func (p *Promoter) save() error {
	return p.State.Save(p.StatePath)
}

// Tick processes the release that still needs work, oldest first, so a
// green release waiting on production is never orphaned by a newer one.
// A release waiting behind the production hold does not block the line:
// staging keeps running new releases during a hold. A held release resumes
// only when it is the newest one, so an older held release is never
// re-promoted over a newer one already in production.
func (p *Promoter) Tick() error {
	// A wake that could not be posted when it was owed is retried on every
	// tick until it lands; GitHub statuses are the only channel that wakes
	// alcove-dev, so losing one silences the promoter for good.
	p.postOwedWakes()
	p.postOwedCloses()
	// The canary_rerun line is consumed before the releases are walked: it
	// is about a release that is already live, not one waiting its turn.
	p.tickCanaryRerun()

	rels, err := p.GH.ListReleases()
	if err != nil {
		return fmt.Errorf("list releases: %w", err)
	}
	if len(rels) == 0 {
		return nil
	}
	sort.SliceStable(rels, func(i, j int) bool {
		return compareTags(rels[i].Tag, rels[j].Tag) < 0
	})
	// The line statuses go up whatever else happens this tick: the queue
	// reads them even when the tick ends early or processes nothing.
	defer p.postLineState(rels)
	var held Release
	// heldNamed is the held release the armed unhold line names, if any:
	// it must run before any newer waiting one, or a fix parked behind a
	// newer green release could never ship (see the held branch below).
	var heldNamed Release
	slow := false
	for _, rel := range rels {
		// Releases at or below start_after are ignored completely: a first
		// start must not grind through dozens of old releases that predate
		// the functional checks, half an hour of check-waiting each.
		if p.Cfg.StartAfter != "" && !newerTag(rel.Tag, p.Cfg.StartAfter) {
			continue
		}
		st := p.State.Get(rel.Tag)
		if st.Phase == PhaseDone || st.Phase == PhaseStopped || st.Phase == PhaseSuperseded {
			continue
		}
		if st.Phase == PhaseProdHold {
			// The armed unhold line names this held release: remember it
			// apart. A used line names nothing.
			if p.Cfg.UnholdProduction != "" && p.State.UnholdConsumed != p.Cfg.UnholdProduction &&
				rel.Tag == p.Cfg.UnholdProduction {
				heldNamed = rel
			}
			held = rel // remember the newest held one
			continue
		}
		err := p.tickOne(rel, st.Phase)
		if errors.Is(err, errSlow) {
			slow = true
			// A slow release does not block the line: it keeps its place,
			// its failure streak and its single wake, and the next
			// strictly newer unfinished release takes over this tick, so
			// a merge bot behind forever or a release run that never
			// starts cannot starve the fix.
			continue
		}
		return p.finishTick(err)
	}
	// A held release runs only when no newer release was slow this tick:
	// the fix is already out with /lgtm on its own merge request, so going
	// back to the older one could reopen the merge request the hold closed
	// and put the broken version back. The one exception is the release the
	// armed unhold line names: a newer green release can be parked at the
	// hold while the reviewed fix waits behind it, and without this the
	// newest-parked rule would starve the fix for good. The named release
	// still passes the same gates as any held one (staging green, strictly
	// newer than the broken one, the downgrade refusal at the write), so
	// the line names it and the promoter only obeys.
	if held.Tag != "" && !slow {
		if heldNamed.Tag != "" {
			held = heldNamed
		}
		return p.finishTick(p.tickOne(held, PhaseProdHold))
	}
	return nil
}

// finishTick hides a terminal outcome from the caller: a release that
// stopped or was superseded is a recorded decision, not a failed tick, and
// a slow one keeps its place (a newer release may have taken over the
// tick, but nothing failed).
func (p *Promoter) finishTick(err error) error {
	if errors.Is(err, errStopped) || errors.Is(err, errSuperseded) || errors.Is(err, errSlow) {
		return nil
	}
	return err
}

// tickOne runs one release's turn and counts failures: a streak of errored
// ticks means something will not fix itself, and it must not fail silently
// in the pod log while blocking every later release.
func (p *Promoter) tickOne(rel Release, phase string) error {
	// The release's commit is resolved before anything can stop, slow or
	// hold the release, so a wake never carries target_commitish ("main")
	// as its status target: GitHub refuses it and the wake is retried for
	// ever. A tag that cannot be read leaves the sha empty; the wake is
	// then owed by tag and resolved at the post.
	if !isCommitSha(rel.Sha) {
		if sha, terr := p.GH.TagCommit(rel.Tag); terr == nil {
			rel.Sha = sha
		} else {
			p.logf("resolve %s for the wake: %v", rel.Tag, terr)
			rel.Sha = ""
		}
	}
	err := p.process(rel, phase)
	if errors.Is(err, errSlow) {
		// Slow is not failed: the release keeps its place, its failure
		// streak stays clean, and the next tick checks again. errSlow is
		// returned to the caller so Tick can let a newer release take
		// over this tick; finishTick hides it from the run loop.
		st := p.State.Get(rel.Tag)
		if st.FailCount != 0 || st.LastError != "" {
			st.FailCount, st.LastError = 0, ""
			p.State.Set(rel.Tag, st)
			if serr := p.save(); serr != nil {
				return serr
			}
		}
		return errSlow
	}
	if err == nil || errors.Is(err, errStopped) || errors.Is(err, errSuperseded) {
		st := p.State.Get(rel.Tag)
		if st.FailCount != 0 || st.LastError != "" {
			st.FailCount, st.LastError = 0, ""
			p.State.Set(rel.Tag, st)
			if serr := p.save(); serr != nil {
				return serr
			}
		}
		return err
	}
	st := p.State.Get(rel.Tag)
	st.FailCount++
	st.LastError = err.Error()
	p.State.Set(rel.Tag, st)
	p.logf("tick failed for %s (%d/%d): %v", rel.Tag, st.FailCount, maxTickFailures, err)
	if st.FailCount >= maxTickFailures {
		// Past staging a stop would strand a green release; production
		// holds instead, and staging keeps running.
		if phase == PhaseStagingGreen || phase == PhaseProdPending || phase == PhaseProdHold {
			if herr := p.holdProduction(rel, "tick_failures",
				fmt.Sprintf("%d ticks failed in a row, last: %v", st.FailCount, err)); herr != nil {
				return herr
			}
			return err
		}
		if serr := p.stop(rel, "tick_failures",
			fmt.Sprintf("%d ticks failed in a row, last: %v", st.FailCount, err)); serr != nil {
			return serr
		}
		return err
	}
	if serr := p.save(); serr != nil {
		return serr
	}
	return err
}

// compareTags orders vX.Y.Z tags; a non-parseable tag sorts last.
func compareTags(a, b string) int {
	pa, oka := parseTag(a)
	pb, okb := parseTag(b)
	switch {
	case oka && okb:
		for i := range pa {
			if pa[i] != pb[i] {
				if pa[i] < pb[i] {
					return -1
				}
				return 1
			}
		}
		return 0
	case oka:
		return -1
	case okb:
		return 1
	}
	return strings.Compare(a, b)
}

// newerTag reports whether a is a strictly newer release than b.
func newerTag(a, b string) bool {
	return compareTags(a, b) > 0
}

// newerVersion reports whether the install's plain version ("0.1.1") is
// strictly newer than the tag's ("v0.1.0").
func newerVersion(ver, tag string) bool {
	return newerTag("v"+strings.TrimPrefix(ver, "v"), tag)
}

// usableVersion reports whether a version read from an install or a deploy
// file parses as a full vX.Y.Z tag, with or without the v prefix. One that
// does not ("", "dev", "latest") is unreadable, never silently older: the
// caller writes nothing, returns the error and retries next tick.
func usableVersion(v string) bool {
	_, ok := parseTag("v" + strings.TrimPrefix(v, "v"))
	return ok
}

func parseTag(t string) ([3]int, bool) {
	var v [3]int
	if !strings.HasPrefix(t, "v") {
		return v, false
	}
	n, err := fmt.Sscanf(t[1:], "%d.%d.%d", &v[0], &v[1], &v[2])
	if err != nil || n != 3 {
		return v, false
	}
	return v, true
}

func (p *Promoter) setPhase(tag, phase, note string) error {
	p.State.Set(tag, ReleaseState{Phase: phase, Note: note})
	return p.save()
}

// supersede ends a release without a wake: a newer one already shipped, so
// promoting this one would be a downgrade. Its record says where it stopped.
func (p *Promoter) supersede(rel Release, where, live string) error {
	p.logf("superseding %s: %s already runs %s", rel.Tag, where, live)
	p.State.Set(rel.Tag, ReleaseState{Phase: PhaseSuperseded,
		Note: "a newer release already ships; " + where + " runs " + live})
	// An open promotion MR already carries /lgtm; the merge bot can land it
	// later and downgrade the target, so it is closed, not left behind.
	p.closePromotionMRs(rel.Tag)
	return p.save()
}

// stop ends a release for good and wakes alcove-dev: a machine-formatted
// commit status on the release commit. The status carries a short fixed
// reason code (it is public and capped at 140 characters); the detail goes
// in the state file and the pod log. Statuses are one-way signals; the
// promoter never reads them as input.
func (p *Promoter) stop(rel Release, code, detail string) error {
	return p.stopWake(rel, code, detail, "PROMOTER stopped: "+code)
}

// stopSuite is stop for a red suite run whose output the promoter holds:
// the wake names the run's failed checks (one status line is all a person
// reads before any log), and the stop record keeps the run's masked
// REPORT: lines. A run that died before its first REPORT: line wakes with
// the bare code and records no lines: there is nothing truer to say.
func (p *Promoter) stopSuite(rel Release, code, detail, runOut string) error {
	return p.stopWakeReport(rel, code, detail,
		failedChecksWake("PROMOTER stopped: "+code, runOut), reportLines(runOut))
}

// stopWake is stop with a wake description of its own: the staging_never_up
// wake says whether health never answered at all or named a version.
func (p *Promoter) stopWake(rel Release, code, detail, wake string) error {
	return p.stopWakeReport(rel, code, detail, wake, "")
}

// stopWakeReport is stopWake plus the run's REPORT: lines for the stop
// record. stop and stopWake are the no-report cases (nothing ran, or the
// run left no REPORT: lines).
func (p *Promoter) stopWakeReport(rel Release, code, detail, wake, report string) error {
	p.logf("stopping %s: %s: %s", rel.Tag, code, detail)
	st := ReleaseState{Phase: PhaseStopped, Note: code + ": " + detail,
		StoppedAt: time.Now().UTC()}
	if report != "" {
		st.StopReport = report
	}
	p.State.Set(rel.Tag, st)
	// A stopped release never leaves an open promotion MR behind: it
	// carries /lgtm and the merge bot can land it later.
	p.closePromotionMRs(rel.Tag)
	p.oweWake(rel, "failure", wake)
	if err := p.save(); err != nil {
		return err
	}
	p.postOwedWakes()
	return errStopped
}

// holdProduction puts production promotions on hold and wakes alcove-dev.
// Staging keeps running new releases; nothing is rolled back.
func (p *Promoter) holdProduction(rel Release, code, detail string) error {
	return p.holdProductionWake(rel, code, detail, "PROMOTER production hold: "+code)
}

// holdProductionWake is holdProduction with a wake of its own: the canary
// names its failed check in the wake, because that one line is all a
// person sees before opening the pod log. The code is recorded as
// State.HoldCode, which canary_rerun reads: a green re-run lifts only a
// canary hold.
func (p *Promoter) holdProductionWake(rel Release, code, detail, wake string) error {
	p.logf("production hold on %s: %s: %s", rel.Tag, code, detail)
	st := ReleaseState{Phase: PhaseProdHold, Note: code + ": " + detail}
	// The open production merge request already carries /lgtm, and a hold
	// can last for days: the merge bot must not land it while nobody is
	// watching. The promoter closes it itself, records that it did, and
	// reopens the same one when the release resumes. One closed by a person
	// is a decision and is never reopened.
	iid, err := p.closeOwnMR(rel.Tag, "production")
	if err != nil {
		p.logf("closing the production MR for the hold: %v; keeping it owed", err)
		p.State.CloseOwed = append(p.State.CloseOwed, rel.Tag+":production")
	} else if iid != 0 {
		st.HoldClosedMR = iid
		st.Note = st.Note + "; the promoter closed production MR !" + strconv.Itoa(iid)
	}
	p.State.ProductionHold = true
	p.State.HoldTag = rel.Tag
	p.State.HoldCode = code
	p.State.Set(rel.Tag, st)
	p.oweWake(rel, "failure", wake)
	if err := p.save(); err != nil {
		return err
	}
	p.postOwedWakes()
	return nil
}

// oweWake records a status the promoter owes alcove-dev. It is saved to the
// state file BEFORE any post is attempted, so a post that never lands is
// retried on later ticks instead of being lost. The wake is owed by tag;
// the sha is filled in only when it is a real commit, never the
// target_commitish placeholder, and a missing one is resolved at the post.
func (p *Promoter) oweWake(rel Release, state, description string) {
	sha := rel.Sha
	if !isCommitSha(sha) {
		sha = ""
	}
	p.State.WakeOwed = append(p.State.WakeOwed, WakeSignal{
		Tag:         rel.Tag,
		Sha:         sha,
		Context:     "alcove-promoter/wake",
		State:       state,
		Description: description,
	})
}

// isCommitSha says whether s is a commit sha: forty hex characters. The
// GitHub release's target_commitish is the text "main" on our releases and
// must never be used as a status target.
func isCommitSha(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// postOwedWakes tries the owed wake statuses in order; each one that lands
// is dropped. Ones that fail stay owed for the next tick. A wake without a
// commit is resolved from its tag at the post; a legacy wake with neither
// (a sha of "main" from before tags were recorded) is mapped to the one
// stopped or held release it can belong to, and dropped with a log line
// when even that cannot be decided.
func (p *Promoter) postOwedWakes() {
	if len(p.State.WakeOwed) == 0 {
		return
	}
	var still []WakeSignal
	for _, w := range p.State.WakeOwed {
		sha := w.Sha
		if !isCommitSha(sha) {
			tag := w.Tag
			if tag == "" {
				tag = p.legacyWakeTag(w)
			}
			if tag == "" {
				continue // dropped, logged in legacyWakeTag
			}
			resolved, terr := p.GH.TagCommit(tag)
			if terr != nil {
				p.logf("wake for %s still owed: resolve tag: %v", tag, terr)
				w.Tag = tag
				still = append(still, w)
				continue
			}
			w.Tag = tag
			sha = resolved
		}
		if err := p.GH.PostStatus(sha, w.Context, w.State, w.Description); err != nil {
			p.logf("wake status still owed: %v", err)
			still = append(still, w)
		}
	}
	if len(still) == 0 {
		p.State.WakeOwed = nil
	} else {
		p.State.WakeOwed = still
	}
	if err := p.save(); err != nil {
		p.logf("updating owed wakes: %v", err)
	}
}

// legacyWakeTag maps an owed wake that carries no tag of its own to the
// release it stopped or held. Wakes like this were recorded before the tag
// was part of the signal, with the placeholder "main" as the sha. When
// exactly one release in the state is stopped or held, the wake is its;
// with none, or more than one, nobody can say, and the wake is dropped
// with a log line instead of guessed at.
func (p *Promoter) legacyWakeTag(w WakeSignal) string {
	var candidates []string
	for tag, st := range p.State.Releases {
		if st.Phase == PhaseStopped || st.Phase == PhaseProdHold {
			candidates = append(candidates, tag)
		}
	}
	if len(candidates) == 1 {
		p.logf("wake for %s carries no tag; mapped to the one stopped or held release", candidates[0])
		return candidates[0]
	}
	p.logf("dropping owed wake with no tag and sha %q (%s): %d stopped or held releases",
		w.Sha, w.Description, len(candidates))
	return ""
}

func (p *Promoter) process(rel Release, phase string) error {
	tag := rel.Tag

	// The release's commit is resolved once, here, for every phase: the
	// GitHub release's target_commitish is the text "main" on our releases
	// and must never be used as a status target. A wake posted on "main"
	// is refused by GitHub and retried forever. tickOne usually resolved it
	// already; this stays for any caller that comes in without a sha.
	if !isCommitSha(rel.Sha) {
		var terr error
		rel.Sha, terr = p.GH.TagCommit(tag)
		if terr != nil {
			return fmt.Errorf("resolve tag %s: %w", tag, terr)
		}
	}

	// The downgrade refusal runs before anything that waits, in both
	// directions: an old release must not sit through half an hour of
	// check-waiting only to be refused at the write, and the release it
	// would downgrade is staging. When the version cannot be read, nothing
	// is written: the error is returned and the tick retries, and only the
	// failure streak escalates it. Past staging the production target
	// decides, and its check runs at the write.
	if phase != PhaseStagingGreen && phase != PhaseProdPending && phase != PhaseProdHold {
		raw, rerr := p.GL.rawFile(p.Cfg.UpstreamBranch, p.Cfg.DeployFile)
		if rerr != nil {
			return fmt.Errorf("read the deploy file: %w", rerr)
		}
		live, verr := p.deployedVersion("staging", p.Cfg.StagingNamespace, p.Staging, raw)
		if verr != nil {
			return verr
		}
		if newerVersion(live, tag) {
			if serr := p.supersede(rel, "staging", live); serr != nil {
				return serr
			}
			return errSuperseded
		}
	}

	// Releases past staging keep their place: re-running the staging suite
	// every tick would hammer staging while a hold lasts, and the suite
	// already passed for this release (persisted as its own phase).
	if phase != PhaseStagingGreen && phase != PhaseProdPending && phase != PhaseProdHold {
		if err := p.staging(rel, phase); err != nil {
			if errors.Is(err, errStopped) || errors.Is(err, errSuperseded) {
				return err
			}
			return err
		}
	}

	// A production hold set by a failure never lifts by itself: staging was
	// green for the release that broke production too. It lifts only by the
	// reviewed one-line pull request (unhold_production: <tag>), and only
	// once that named release is green on staging and strictly newer than
	// the release that broke production. The line works once; after that it
	// is ignored until it is removed.
	if p.State.ProductionHold && p.Cfg.UnholdProduction != "" {
		switch {
		case p.State.UnholdConsumed == p.Cfg.UnholdProduction:
			p.logf("unhold line for %s already used; remove the line to arm a new one",
				p.Cfg.UnholdProduction)
		case p.Cfg.UnholdProduction != tag:
			p.logf("%s is green on staging but the unhold line names %s; hold from %s stays",
				tag, p.Cfg.UnholdProduction, p.State.HoldTag)
		case p.State.HoldTag != "" && !newerTag(tag, p.State.HoldTag):
			p.logf("unhold line names %s, not newer than the broken release %s; hold stays",
				tag, p.State.HoldTag)
		default:
			p.logf("production hold from %s lifted by reviewed unhold line for %s, green on staging",
				p.State.HoldTag, tag)
			p.State.ProductionHold = false
			p.State.HoldTag = ""
			p.State.HoldCode = ""
			p.State.UnholdConsumed = tag
			if err := p.save(); err != nil {
				return err
			}
		}
	}

	if phase != PhaseProdPending && phase != PhaseProdHold {
		p.setPhase(tag, PhaseProdPending, "")
	}

	// --- the production gates ---
	if p.Cfg.HoldProduction {
		if p.rehearsing {
			// A rehearsal must pass with the hold on: that is how the first
			// real config looks. Print that the hold would stop here and go
			// on through production.
			p.logf("ASSUMED: hold_production would stop here; the rehearsal goes on")
		} else {
			p.setPhase(tag, PhaseProdHold, "waiting for the first-deploy approval")
			p.logf("%s waits behind the config's first-deploy hold", tag)
			return nil
		}
	}
	if p.State.ProductionHold {
		if p.rehearsing {
			p.logf("ASSUMED: the production hold would stop here; the rehearsal goes on")
		} else {
			if st := p.State.Get(tag); st.Phase != PhaseProdHold {
				p.setPhase(tag, PhaseProdHold, "production promotions are on hold")
			}
			return nil
		}
	}
	return p.promoteProduction(rel)
}

// staging takes a release through the pre-promotion gate and the staging
// deploy, and runs the suite once it is live.
func (p *Promoter) staging(rel Release, phase string) error {
	tag := rel.Tag

	// Never trust a tag blindly: anyone with write access can push a v* tag
	// by hand and the release workflow will build it. Before anything is
	// promoted, the tag's commit must be on main with the required checks
	// green on it.
	onMain, err := p.GH.CommitIsOnMain(rel.Sha)
	if err != nil {
		return fmt.Errorf("is %s on main: %w", rel.Sha, err)
	}
	if !onMain {
		return p.stop(rel, "not_on_main", fmt.Sprintf("%s's commit %s is not on main", tag, rel.Sha))
	}
	if err := p.GH.WaitChecksGreen(rel.Sha, p.Cfg.MRTimeout, p.Cfg.HealthPollInterval); err != nil {
		return p.stop(rel, "checks_red", err.Error())
	}
	// The release page appears before the images are built; wait for the
	// release workflow's run on the tag to have succeeded. A run that has
	// not been dispatched yet (the stranded-tag case) or is still building
	// is slow, not failed: the release keeps its place. A run that completed
	// with a failure stops the release.
	if err := p.GH.WaitReleaseRun(tag, p.Cfg.ReleaseRunTimeout, p.Cfg.HealthPollInterval); err != nil {
		if errors.Is(err, errSlow) {
			return p.slowWake(rel, "release_run_slow", err.Error())
		}
		return p.stop(rel, "release_run_not_done", err.Error())
	}

	// --- staging merge request, idempotent ---
	mr, created, err := p.ensureMR(rel, "staging", p.Cfg.StagingNamespace, p.Staging)
	if err != nil {
		return err
	}
	if mr != nil {
		if created {
			p.logf("opened staging MR !%d for %s", mr.IID, tag)
		}
		if mr.State != "merged" {
			if err := p.waitMR(mr, p.Cfg.MRTimeout); err != nil {
				if errors.Is(err, errChecksFailed) {
					return p.checksFailedWake(rel, "staging_mr_checks_failed", err.Error())
				}
				if errors.Is(err, errSlow) {
					return p.slowWake(rel, "staging_mr_slow", err.Error())
				}
				return p.stop(rel, "staging_mr_not_merged", err.Error())
			}
		}
	}

	// --- wait for staging to run the new version ---
	// suiteOut carries the suite's output out of both branches so the
	// staging status text can include its REPORT summary line.
	suiteOut := ""
	if p.rehearsing {
		// The provisioning is a write, so a rehearsal only prints it; the
		// suite run below is a real clone-and-run either way (report mode
		// decides nothing), and the credential it would read is not there.
		if perr := p.provisionModelCredential(); perr != nil {
			return perr
		}
		if h, ok, herr := p.Staging.CheckVersion(tag); herr != nil || !ok {
			p.logf("ASSUMED: staging would come up on %s (it reports %+v now)", tag, h)
			p.logf("ASSUMED: staging suite green on %s", tag)
		} else if out, err := p.Suite.Run(tag, baseURL(p.Cfg.StagingHealthURL), time.Time{}); err != nil {
			p.logf("staging suite output:\n%s", out)
			// In rehearsal only, a release older than the staging suite
			// cannot run it; the assumption is printed and the pass goes
			// on. A real promotion still fails on it below.
			if errors.Is(err, errSuiteMissing) {
				p.logf("ASSUMED: %s predates the staging suite", tag)
			} else {
				return p.stopSuite(rel, "suite_failed", err.Error(), out)
			}
		}
	} else {
		// After the merge, unreadable health for the whole timeout is the
		// result of this release, whether staging answered with an old
		// version or not at all: the release is stopped, the wake fires,
		// and the next release gets its turn. (Before the write, in
		// deployedVersion, unreadable health says nothing about this
		// release and is skipped.)
		h, werr := p.Staging.WaitVersion(tag, p.Cfg.HealthTimeout, p.Cfg.HealthPollInterval)
		if werr != nil {
			// The wake says which of the two it was: health that never
			// answered at all, or an install that answered with something
			// else. Both are public fixed wordings, no error detail.
			wake := "PROMOTER stopped: staging_never_up: health never answered"
			if h.Version != "" || h.Status != "" {
				switch {
				case h.Version == strings.TrimPrefix(tag, "v"):
					// The version is there but not healthy: saying it
					// "stayed on" it would read as a rollout that never
					// happened.
					wake = "PROMOTER stopped: staging_never_up: staging is unhealthy on " + h.Version
				default:
					wake = "PROMOTER stopped: staging_never_up: staging stayed on " + h.Version
				}
			}
			return p.stopWake(rel, "staging_never_up", werr.Error(), wake)
		}
		if phase != PhaseStagingUp {
			p.setPhase(tag, PhaseStagingUp, "")
		}
		// The deploy this suite run judges slots against: the moment this
		// release's version was first seen healthy on staging. It is
		// recorded in the state the first time staging is seen up on this
		// tag and reused after a restart, so the epoch never moves later:
		// a promoter restart between the deploy and the suite must not
		// forgive the deploy's own slots to a run that never crossed the
		// deploy.
		deployedAt := p.State.Get(tag).DeployedAt
		if deployedAt.IsZero() {
			deployedAt = time.Now()
			st := p.State.Get(tag)
			st.DeployedAt = deployedAt
			p.State.Set(tag, st)
			if err := p.save(); err != nil {
				return err
			}
		}
		// --- the staging suite. Runs once per release; a restart before it
		// passed runs it, a restart after does not. ---
		if perr := p.provisionModelCredential(); perr != nil {
			// A failed provisioning must not stop the release: the
			// model-call check is still report-only, and it fails by
			// itself in the suite's report below. Once that check decides,
			// its own failure is what stops the release, in the right
			// place; ten bad provisioning ticks must not end in
			// tick_failures over a check that decides nothing.
			p.logf("model credential provisioning failed (%v); running the suite anyway", perr)
		}
		out, err := p.Suite.Run(tag, baseURL(p.Cfg.StagingHealthURL), deployedAt)
		suiteOut = out
		if strings.TrimSpace(out) != "" {
			p.logf("staging suite output:\n%s", out)
		}
		if err != nil {
			return p.stopSuite(rel, "suite_failed", err.Error(), out)
		}
	}
	p.GH.PostStatus(rel.Sha, "alcove-promoter/staging", "success",
		stagingGreenDescription(trimV(tag), suiteOut))
	p.setPhase(tag, PhaseStagingGreen, "")
	return nil
}

// stagingGreenDescription carries the suite's REPORT summary line into the
// staging status text. While suite_mode is report the work checks decide
// nothing, but their result must still be visible here, beside the decision,
// so two passing releases in a row can be read off the statuses before the
// flip to decide.
func stagingGreenDescription(version, suiteOut string) string {
	if line := reportLine(suiteOut); line != "" {
		return "staging green on " + version + "; " + line
	}
	return "staging green on " + version
}

// reportLines keeps the run's masked REPORT: lines, one per line, for the
// stop record: the suite masks its own credentials before printing, so the
// lines are stored exactly as they ran. A run that died before its first
// REPORT: line yields "".
func reportLines(runOut string) string {
	var lines []string
	for _, line := range strings.Split(runOut, "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "REPORT: ") {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// failedChecksWake appends the run's failed check names to a wake prefix,
// keeping the whole wake within GitHub's 140-character status cap: names in
// run order, and a "+N more" tail when they do not all fit. Check names
// only, never output, because the status is public. A run with no REPORT:
// FAIL line leaves the prefix as it was.
func failedChecksWake(prefix, runOut string) string {
	names := failedCheckNames(runOut)
	if len(names) == 0 {
		return prefix
	}
	// named counts the names as they are added, never by searching the
	// wake: a name that is a substring of another (or of the prefix)
	// would otherwise count double and shrink the "+N more" tail.
	named := 0
	wake := prefix
	for _, name := range names {
		add := ": " + name
		if named > 0 {
			add = ", " + name
		}
		if len(wake)+len(add) > 140 {
			break
		}
		wake += add
		named++
	}
	// The names that did not fit are counted by a tail, and the tail must
	// fit too: names are dropped to make room for it.
	if tail := len(names) - named; tail > 0 {
		suffix := fmt.Sprintf(" (+%d more)", tail)
		for named > 0 && len(wake)+len(suffix) > 140 {
			// Drop the last added name (cut at its separator) and try again.
			if i := strings.LastIndex(wake, ", "); i >= 0 {
				wake = wake[:i]
			} else {
				wake = prefix
			}
			named--
			suffix = fmt.Sprintf(" (+%d more)", len(names)-named)
		}
		if len(wake)+len(suffix) <= 140 {
			wake += suffix
		}
	}
	return wake
}

// reportLine returns the suite's REPORT summary line ("REPORT: staging-work
// checks: N passed, N failed, N skipped"), or "" when the output carries
// none. The shakedown reads its verdict from it: in report mode a failed
// work check does not fail the suite's exit code, so the summary line is
// the only place the result is written down.
func reportLine(suiteOut string) string {
	for _, line := range strings.Split(suiteOut, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "REPORT: staging-work checks: ") {
			return line
		}
	}
	return ""
}

func (p *Promoter) promoteProduction(rel Release) error {
	tag := rel.Tag
	mr, created, err := p.ensureMR(rel, "production", p.Cfg.ProductionNamespace, p.Production)
	if err != nil {
		return err
	}
	if mr != nil {
		if created {
			p.logf("opened production MR !%d for %s", mr.IID, tag)
		}
		if mr.State != "merged" {
			if err := p.waitMR(mr, p.Cfg.MRTimeout); err != nil {
				if errors.Is(err, errChecksFailed) {
					return p.checksFailedWake(rel, "production_mr_checks_failed", err.Error())
				}
				if errors.Is(err, errSlow) {
					return p.slowWake(rel, "prod_mr_slow", err.Error())
				}
				return p.holdProduction(rel, "prod_mr_not_merged", err.Error())
			}
		}
	}
	if p.rehearsing {
		if h, ok, herr := p.Production.CheckVersion(tag); herr != nil || !ok {
			p.logf("ASSUMED: production would come up on %s (it reports %+v now)", tag, h)
		}
	} else if _, err := p.Production.WaitVersion(tag, p.Cfg.HealthTimeout, p.Cfg.HealthPollInterval); err != nil {
		return p.holdProduction(rel, "prod_unhealthy", err.Error())
	}
	// --- the production canary (goal 11 criterion 8). Runs once the
	// release is live: health says the install came up, the canary says it
	// works. A first failure is retried after the pause (errSlow, so a
	// newer release can take the tick); a second holds production. ---
	canaryOut, canaryRecord, cerr := p.canaryStep(rel)
	if cerr != nil {
		return cerr
	}
	p.GH.PostStatus(rel.Sha, "alcove-promoter/production", "success",
		productionGreenDescription(trimV(tag), canaryOut))
	if err := p.setPhase(tag, PhaseDone, ""); err != nil {
		return err
	}
	// setPhase replaces the whole record, so the canary's verdict is
	// written after it: green (with its summary), skipped, or empty when
	// the canary never ran (an old tag, or the runner unconfigured).
	st := p.State.Get(tag)
	st.Canary = canaryRecord
	p.State.Set(tag, st)
	// A release that shipped ends every older release still unfinished,
	// wherever it stopped — a staging merge request included: promoting any
	// of them would be a downgrade, so they are superseded, without a wake,
	// and their open merge requests are closed.
	for _, other := range p.State.releasesOlderThan(tag) {
		if serr := p.supersede(Release{Tag: other}, "production", trimV(tag)); serr != nil {
			return serr
		}
	}
	return p.save()
}

// waitMR polls until the merge request merges or the timeout runs out.
func (p *Promoter) waitMR(mr *mrInfo, timeout time.Duration) error {
	// A rehearsal's merge requests are prints, so they never merge; go on
	// as if they had and say so.
	if p.rehearsing {
		if mr.State != "merged" {
			p.logf("ASSUMED: MR !%d (%s) would merge", mr.IID, mr.Title)
		}
		return nil
	}
	deadline := time.Now().Add(timeout)
	for {
		p.refreshLine()
		if mr.State == "merged" {
			return nil
		}
		// Someone closing the merge request is a decision, not a delay.
		if mr.State == "closed" {
			return fmt.Errorf("merge request !%d was closed", mr.IID)
		}
		if time.Now().After(deadline) {
			// Slow, not failed: the self-service merge bot may simply be
			// behind. The caller keeps the release where it is.
			return fmt.Errorf("%w: merge request !%d still %s after %s",
				errSlow, mr.IID, mr.State, timeout)
		}
		time.Sleep(p.Cfg.MRPollInterval)
		next, err := p.GL.getMR(mr.IID)
		if err != nil {
			p.logf("poll MR !%d: %v", mr.IID, err)
			continue
		}
		mr.State = next.State
		// Failed checks are not slow: the merge bot will never land this
		// merge request, and waiting the timeout out hides the failure. The
		// caller wakes alcove-dev with its own code; the release keeps its
		// place, because a check can also fail for reasons outside this
		// change.
		if mr.State == "opened" && mrChecksFailed(next) {
			return fmt.Errorf("%w: MR !%d", errChecksFailed, mr.IID)
		}
	}
}

// slowWake nudges alcove-dev once about a slow step and reports the release
// as slow: it keeps its place and its failure streak, and the next tick
// checks again. The wake is posted once per release, not every tick. The
// status is public, so it carries the fixed reason code only; the detail
// goes in the pod log.
func (p *Promoter) slowWake(rel Release, code, detail string) error {
	st := p.State.Get(rel.Tag)
	if !st.SlowWarned {
		st.SlowWarned = true
		p.State.Set(rel.Tag, st)
		p.oweWake(rel, "pending", "PROMOTER slow: "+code)
		if err := p.save(); err != nil {
			return err
		}
		p.postOwedWakes()
	}
	p.logf("%s is slow (%s: %s); keeping it and checking again next tick", rel.Tag, code, detail)
	return errSlow
}

// checksFailedWake wakes alcove-dev at once about a promotion merge request
// whose own checks failed — its pipeline or the external status checks —
// instead of letting it look slow until the timeout runs out. Like slow,
// the release keeps its place and its failure streak: a check can also
// fail for reasons outside this change, and the next release must not be
// blocked by this one. The wake is posted once per release; the status is
// public, so it carries the fixed reason code only, and the detail goes in
// the pod log.
func (p *Promoter) checksFailedWake(rel Release, code, detail string) error {
	st := p.State.Get(rel.Tag)
	if !st.ChecksWarned {
		st.ChecksWarned = true
		p.State.Set(rel.Tag, st)
		p.oweWake(rel, "failure", "PROMOTER: "+code)
		if err := p.save(); err != nil {
			return err
		}
		p.postOwedWakes()
	}
	p.logf("%s's merge request checks failed (%s: %s); keeping the release and checking again next tick",
		rel.Tag, code, detail)
	return errSlow
}

// closeOwnMR finds the release's still-open promotion merge request for one
// target, verifies it is the promoter's own — same author and branch, as
// verifyMR checks — closes it and returns its IID. A merge request carrying
// the same title by anyone else, or on any other branch, stays untouched.
// A zero IID means nothing was open.
func (p *Promoter) closeOwnMR(tag, target string) (int, error) {
	title := "Promote " + tag + " to " + target
	mr, err := p.GL.findMR(title)
	if err != nil {
		return 0, err
	}
	if mr == nil || mr.State != "opened" {
		return 0, nil
	}
	login, err := p.GL.botLogin()
	if err != nil {
		return 0, err
	}
	if mr.Author.Username != login {
		// Someone else's merge request is not ours to close: say so once
		// and treat it as nothing to close, so it never lands in the owed
		// list to be retried forever.
		p.logf("not closing MR !%d (%s): authored by %q, not the promoter", mr.IID, title, mr.Author.Username)
		return 0, nil
	}
	branch := "alcove-" + tag + "-" + target
	if mr.SourceBranch != branch {
		p.logf("not closing MR !%d (%s): on branch %q, expected %q", mr.IID, title, mr.SourceBranch, branch)
		return 0, nil
	}
	if err := p.GL.closeMR(mr.IID); err != nil {
		return mr.IID, err
	}
	p.logf("closed MR !%d (%s)", mr.IID, title)
	return mr.IID, nil
}

// closePromotionMRs closes the release's still-open promotion merge
// requests, both targets: a superseded or stopped release must never leave
// one behind, because it carries /lgtm and the merge bot can land it later.
// A close that fails stays owed, like a wake, and is retried every tick.
func (p *Promoter) closePromotionMRs(tag string) {
	for _, target := range []string{"staging", "production"} {
		if _, err := p.closeOwnMR(tag, target); err != nil {
			p.logf("close the %s MR for %s: %v; keeping it owed", target, tag, err)
			p.State.CloseOwed = append(p.State.CloseOwed, tag+":"+target)
		}
	}
}

// postOwedCloses retries the merge requests whose close failed: each one
// that lands is dropped from the list.
func (p *Promoter) postOwedCloses() {
	if len(p.State.CloseOwed) == 0 {
		return
	}
	var still []string
	for _, key := range p.State.CloseOwed {
		tag, target, _ := strings.Cut(key, ":")
		iid, err := p.closeOwnMR(tag, target)
		if err != nil {
			p.logf("closing the %s MR for %s still owed: %v", target, tag, err)
			still = append(still, key)
			continue
		}
		// A hold that could not close its production merge request at the
		// time records it here once the owed close lands, so the release
		// still resumes by reopening that same one.
		if iid != 0 && target == "production" {
			if st := p.State.Get(tag); st.Phase == PhaseProdHold && st.HoldClosedMR == 0 {
				st.HoldClosedMR = iid
				p.State.Set(tag, st)
			}
		}
	}
	if len(still) == 0 {
		p.State.CloseOwed = nil
	} else {
		p.State.CloseOwed = still
	}
	if err := p.save(); err != nil {
		p.logf("updating owed closes: %v", err)
	}
}

// ensureMR finds the target's merge request by its exact title, or creates
// it: branch on the fork from the current upstream commit, bump the deploy
// file, open the merge request, /lgtm it. The self-service merge bot lands
// it; the promoter never merges. A found merge request is trusted only
// after its author, branch and changed file are verified, and its /lgtm is
// re-posted if a restart landed between the create and the note.
//
// Right before the write, the release is refused as a downgrade when either
// the target's health endpoint or the deploy file already names something
// newer: an old release in the list must never roll a target back.
func (p *Promoter) ensureMR(rel Release, target, namespace string, live *HealthPoller) (*mrInfo, bool, error) {
	tag := rel.Tag
	title := "Promote " + tag + " to " + target
	branch := "alcove-" + tag + "-" + target
	raw, err := p.GL.rawFile(p.Cfg.UpstreamBranch, p.Cfg.DeployFile)
	if err != nil {
		return nil, false, err
	}
	if mr, err := p.GL.findMR(title); err != nil {
		return nil, false, err
	} else if mr != nil {
		// The downgrade refusal runs on the found merge request too: it
		// already carries /lgtm, so the merge bot can land it any moment.
		// A found merge request is verified only after the version check,
		// so an old one can never be merged into a downgrade.
		if err := p.downgradeCheck(rel, target, namespace, live, raw); err != nil {
			return nil, false, err
		}
		if err := p.verifyMR(mr, branch, title); err != nil {
			return nil, false, err
		}
		// A hold that closed this very merge request reopens the same one
		// when the release resumes: the promoter closed it itself and
		// recorded the IID. One closed by a person is a decision; it stays
		// closed and waitMR reports it.
		if st := p.State.Get(tag); st.HoldClosedMR != 0 && st.HoldClosedMR == mr.IID && mr.State == "closed" {
			if err := p.GL.reopenMR(mr.IID); err != nil {
				return nil, false, err
			}
			mr.State = "opened"
			st.HoldClosedMR = 0
			p.State.Set(tag, st)
			if err := p.save(); err != nil {
				return nil, false, err
			}
			p.logf("reopened MR !%d (%s); the hold on %s lifted", mr.IID, title, tag)
		}
		ok, err := p.GL.hasLGTM(mr.IID)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			if err := p.GL.note(mr.IID, "/lgtm"); err != nil {
				return nil, false, err
			}
			p.logf("re-posted /lgtm on MR !%d after restart", mr.IID)
		}
		return mr, false, nil
	}

	// Close first: end every older unfinished release on this target
	// before pinning the upstream head, so a merge of theirs that lands
	// right as it is closed is inside the sha this edit starts from.
	if err := p.takeOverOlder(rel, target); err != nil {
		return nil, false, err
	}
	// Then pin: the deploy file is read at this exact sha and the branch
	// is cut from the same one, so a merge that lands after the pin can
	// conflict with this merge request but never be undone by its commit.
	ref, err := p.GL.upstreamBranchSHA()
	if err != nil {
		return nil, false, err
	}
	// Then read: an older merge request that merged in the meantime has
	// changed the file, so the edit must start from what the pinned sha
	// holds, not from what this tick read before the takeover.
	if raw, err = p.GL.rawFile(ref, p.Cfg.DeployFile); err != nil {
		return nil, false, err
	}
	edited, err := BumpDeployFile(raw, namespace, tag, rel.Sha)
	if err != nil {
		return nil, false, err
	}
	// The downgrade refusal, right before the write.
	if err := p.downgradeCheck(rel, target, namespace, live, raw); err != nil {
		return nil, false, err
	}
	// The target block already pins this release: there is nothing to
	// write, so no merge request is opened (an empty diff never merges).
	// The caller goes on to the health check.
	if edited == raw {
		p.logf("%s already pins %s for %s; no merge request needed", namespace, tag, target)
		return nil, false, nil
	}
	if p.GL.DryRun {
		p.logf("DRY: deploy file write for %s, diff:\n%s", target, lineDiff(raw, edited))
	}
	// Branch and commit in one call, started from the pinned upstream sha:
	// the fork lags behind upstream, so a branch cut from the fork's own
	// head would fail or leak reversions. A leftover branch from an
	// earlier try must not block the write, so the branch is forced onto
	// the pinned sha — but never while a merge request is open from it:
	// GitLab refuses the unforced commit with "already exists", the tick
	// fails with that message in the pod log, and the release stops with
	// it after ten ticks rather than moving a live review's source.
	force := true
	if open, oerr := p.GL.openMRForBranch(branch); oerr != nil {
		return nil, false, oerr
	} else if open {
		force = false
	}
	if err := p.GL.commitBranch(branch, p.Cfg.DeployFile, edited, title, ref, force); err != nil {
		return nil, false, err
	}
	mr, err := p.GL.createMR(title, branch)
	if err != nil {
		return nil, false, err
	}
	if err := p.GL.note(mr.IID, "/lgtm"); err != nil {
		return nil, false, err
	}
	return mr, true, nil
}

// deployedVersion reads what the target already runs from two sources: the
// deploy file, which is the source of truth (its target block's ref and
// BRIDGE_IMAGE_TAG), and the health endpoint, which only adds. The ref the
// promoter writes is the release's 40-hex commit, which names no version,
// so the version comes from BRIDGE_IMAGE_TAG; a vX.Y.Z tag in the ref, from
// a promotion before the commit-ref change, still names one. Health that
// does not answer, or answers without a usable version, is logged and
// skipped: a broken install is exactly the case where health cannot be
// read, and the release that fixes it must still go through. Only a deploy
// file whose target block gives no usable version at all is an error:
// nothing is written and the tick retries.
func (p *Promoter) deployedVersion(target, namespace string, live *HealthPoller, raw string) (string, error) {
	var newest string
	// The deploy file first: the source of truth for what is deployed. A
	// commit ref is the normal pinned state and says nothing about the
	// version on its own; the image tag below does.
	if cur, ok := CurrentTargetRef(raw, namespace); ok && cur != "main" && !isCommitSha(cur) {
		if usableVersion(cur) {
			newest = cur
		} else {
			p.logf("the deploy file pins ref %q for %s, not a vX.Y.Z tag; ignoring it", cur, namespace)
		}
	}
	if v, ok := CurrentTargetImageTag(raw, namespace); ok {
		if usableVersion(v) {
			if vv := "v" + strings.TrimPrefix(v, "v"); newest == "" || newerTag(vv, newest) {
				newest = vv
			}
		} else {
			p.logf("the deploy file pins BRIDGE_IMAGE_TAG %q for %s, not a vX.Y.Z version; ignoring it", v, namespace)
		}
	}
	if newest == "" {
		return "", fmt.Errorf("the deploy file gives no version for %s; nothing written", namespace)
	}
	// Health only adds: a usable version there that is newer than the file
	// counts too, but an unreadable endpoint never blocks the release.
	if live != nil {
		if h, err := live.fetch(); err != nil {
			p.logf("%s health unreadable (%v); the deploy file decides", target, err)
		} else if !usableVersion(h.Version) {
			p.logf("%s health reports an unusable version %q; the deploy file decides", target, h.Version)
		} else if newerVersion(h.Version, newest) {
			newest = h.Version
		}
	}
	return newest, nil
}

// downgradeCheck refuses to promote a release older than what the target
// already runs, per deployedVersion: the deploy file decides, health only
// adds. It runs on the found-merge-request path too — that one already
// carries /lgtm, so the merge bot can land it any moment.
func (p *Promoter) downgradeCheck(rel Release, target, namespace string, live *HealthPoller, raw string) error {
	live2, err := p.deployedVersion(target, namespace, live, raw)
	if err != nil {
		return err
	}
	if newerVersion(live2, rel.Tag) {
		if serr := p.supersede(rel, target, live2); serr != nil {
			return serr
		}
		return fmt.Errorf("%w: %s already runs %s, refusing to promote %s",
			errSuperseded, target, live2, rel.Tag)
	}
	return nil
}

// takeOverOlder ends every older unfinished release on the target, right
// before this release reads the deploy file for the write: an open
// promotion merge request carries /lgtm, so leaving it behind lets the
// merge bot land it after this release's write and undo it. Per target:
// opening a staging merge request never touches an older release already
// past staging, whose production merge request may still legitimately
// land. The older release is superseded whatever state its merge request
// is in, and the caller reads the deploy file again afterwards, so a
// merge that landed in the meantime is already in the fresh file. A close
// that fails, or an owed close of an older release on this target, writes
// nothing; the next tick retries, not owed.
func (p *Promoter) takeOverOlder(rel Release, target string) error {
	rels, err := p.GH.ListReleases()
	if err != nil {
		return fmt.Errorf("list releases for the %s takeover: %w", target, err)
	}
	// An owed close of an older release on this target means its merge
	// request is still open with /lgtm: writing this release's would let
	// the merge bot land the older one on top. Write nothing this tick;
	// the owed close is retried on every tick.
	for _, key := range p.State.CloseOwed {
		if t, tg, _ := strings.Cut(key, ":"); tg == target && newerTag(rel.Tag, t) {
			return fmt.Errorf("the %s merge request of %s is still open; writing nothing", target, t)
		}
	}
	for _, older := range rels {
		// Releases at or below start_after are ignored completely, here
		// too: a release the first start skipped must not block a new one
		// through a leftover merge request.
		if !newerTag(rel.Tag, older.Tag) ||
			(p.Cfg.StartAfter != "" && !newerTag(older.Tag, p.Cfg.StartAfter)) {
			continue
		}
		st := p.State.Get(older.Tag)
		if st.Phase == PhaseDone || st.Phase == PhaseStopped || st.Phase == PhaseSuperseded {
			continue
		}
		// Per target: an older release past staging keeps its production
		// merge request until this release opens its own production one;
		// taking over staging never touches it.
		if target == "staging" &&
			(st.Phase == PhaseStagingGreen || st.Phase == PhaseProdPending || st.Phase == PhaseProdHold) {
			continue
		}
		// Close whatever state the merge request is in: open, it is closed
		// here; already merged or gone, there is nothing to close. Either
		// way the older release is superseded — this release owns the
		// target now, and the edit below starts from a freshly read file,
		// so a merge that landed in the meantime needs no special case.
		if _, err := p.closeOwnMR(older.Tag, target); err != nil {
			return fmt.Errorf("close the %s merge request of %s before opening %s's: %w", target, older.Tag, rel.Tag, err)
		}
		p.logf("superseding %s: %s takes over %s", older.Tag, rel.Tag, target)
		p.State.Set(older.Tag, ReleaseState{Phase: PhaseSuperseded, Note: rel.Tag + " took over " + target})
	}
	return p.save()
}

// verifyMR checks a merge request found by title before trusting it: same
// author as the promoter's own GitLab identity, the expected branch, and
// exactly the deploy file changed.
func (p *Promoter) verifyMR(mr *mrInfo, branch, title string) error {
	login, err := p.GL.botLogin()
	if err != nil {
		return err
	}
	if mr.Author.Username != login {
		return fmt.Errorf("MR !%d titled %q is authored by %q, not the promoter (%s)",
			mr.IID, title, mr.Author.Username, login)
	}
	if mr.SourceBranch != branch {
		return fmt.Errorf("MR !%d titled %q is on branch %q, expected %q",
			mr.IID, title, mr.SourceBranch, branch)
	}
	changes, err := p.GL.mrChanges(mr.IID)
	if err != nil {
		return err
	}
	if len(changes) != 1 || changes[0] != p.Cfg.DeployFile {
		return fmt.Errorf("MR !%d titled %q changes %v, expected only %s",
			mr.IID, title, changes, p.Cfg.DeployFile)
	}
	return nil
}

// Rehearse runs the whole promotion pass for the newest release with every
// write turned into a print: it reads the real GitHub, GitLab, health
// endpoints and deploy file, and reports exactly what it would write. It
// must pass on the pod for the current release before the promoter is
// allowed to write anything for real. State changes go to a scratch file,
// never to the real one, and no wake is ever owed.
//
// A release that has not been promoted yet is the rehearsal's whole point,
// so the steps that need a write to have happened (an MR merging, a rollout
// landing, the suite against a version staging does not run yet) are
// assumed and marked ASSUMED in the output; the live version is checked
// only where the install already runs it.
func (p *Promoter) Rehearse() error {
	p.GH.DryRun = true
	p.GL.DryRun = true
	p.rehearsing = true

	rels, err := p.GH.ListReleases()
	if err != nil {
		return fmt.Errorf("list releases: %w", err)
	}
	if len(rels) == 0 {
		return fmt.Errorf("no releases found")
	}
	// The API lists releases by created_at, not by version; the rehearsal
	// is for the newest version, whatever order the list came in.
	sort.SliceStable(rels, func(i, j int) bool {
		return compareTags(rels[i].Tag, rels[j].Tag) < 0
	})
	rel := rels[len(rels)-1]
	p.logf("rehearsing the promotion of %s with every write printed and none performed", rel.Tag)

	// Scratch state: the real file is never touched, and the release is run
	// from the top so every step is exercised.
	p.StatePath = p.StatePath + ".rehearse"
	p.State.Set(rel.Tag, ReleaseState{})
	p.State.WakeOwed = nil
	p.State.ProductionHold = false
	p.State.HoldTag = ""

	if err := p.process(rel, PhaseNew); err != nil {
		return err
	}
	if ph := p.State.Get(rel.Tag).Phase; ph != PhaseDone {
		return fmt.Errorf("rehearsal stopped at phase %q (note %q)",
			ph, p.State.Get(rel.Tag).Note)
	}
	return os.Remove(p.StatePath)
}

// lineDiff renders changed lines between two texts as a minus/plus diff.
func lineDiff(oldText, newText string) string {
	var out []string
	oldLines := strings.Split(oldText, "\n")
	newLines := strings.Split(newText, "\n")
	for i := 0; i < len(oldLines) || i < len(newLines); i++ {
		switch {
		case i >= len(oldLines):
			out = append(out, "+ "+newLines[i])
		case i >= len(newLines):
			out = append(out, "- "+oldLines[i])
		case oldLines[i] != newLines[i]:
			out = append(out, "- "+oldLines[i], "+ "+newLines[i])
		}
	}
	return strings.Join(out, "\n")
}
