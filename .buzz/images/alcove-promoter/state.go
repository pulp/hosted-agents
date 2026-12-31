package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Release phases, in order. A release is only skipped when its phase is
// done or stopped; everything else is re-derived or re-run on restart.
const (
	PhaseNew          = ""              // seen for the first time
	PhaseStagingMR    = "staging_mr"    // staging MR open or merging
	PhaseStagingUp    = "staging_up"    // staging reports the new version
	PhaseStagingGreen = "staging_green" // staging suite passed; production not done
	PhaseProdPending  = "prod_pending"  // staging tests passed, production not done
	PhaseProdHold     = "prod_hold"     // waiting behind the production hold
	PhaseDone         = "done"          // production healthy on the new version
	PhaseStopped      = "stopped"       // staging failure: this release is over for good
	PhaseSuperseded   = "superseded"    // a newer release already shipped; never promoted
)

type ReleaseState struct {
	Phase string `json:"phase"`
	Note  string `json:"note,omitempty"`
	// FailCount is how many ticks in a row ended in an error for this
	// release. A blip is retried; a streak means something will not fix
	// itself, and after maxTickFailures the release stops (or production
	// holds) and alcove-dev is woken, instead of failing silently in the
	// pod log forever.
	FailCount int `json:"fail_count,omitempty"`
	// HoldClosedMR is the production merge request the promoter itself
	// closed when a hold started, so the release resumes by reopening that
	// same MR. A merge request closed by anyone else is a decision and is
	// never reopened.
	HoldClosedMR int `json:"hold_closed_mr,omitempty"`
	// SlowWarned records that the one-time slow wake for this release has
	// been posted: slow is not failed, and the nudge must not repeat every
	// tick.
	SlowWarned bool `json:"slow_warned,omitempty"`
	// ChecksWarned records that the one-time checks-failed wake for this
	// release has been posted: the merge request's own checks failed, and
	// the wake must not repeat every tick.
	ChecksWarned bool `json:"checks_warned,omitempty"`
	// LastError is the most recent tick error, for the person reading the
	// state file. Detail lives here and in the pod log, never in a status.
	LastError string `json:"last_error,omitempty"`
	// StoppedAt is when the release stopped, UTC. The line status carries
	// it in its description so the merge queue's line-fix rule can tell
	// whether an approval is newer than the stop; the status's own
	// updated_at cannot serve, because every later repost is newer than
	// the approval.
	StoppedAt time.Time `json:"stopped_at,omitempty"`
	// DeployedAt is the moment this release's version was first seen
	// healthy on staging, recorded once and reused after a restart: the
	// suite's schedule-survival walk judges slots against the deploy that
	// actually happened, so a promoter restart between the deploy and the
	// suite must not move the epoch later — that would forgive the
	// deploy's own slots to a run that never crossed the deploy.
	DeployedAt time.Time `json:"deployed_at,omitempty"`
	// Canary records the canary's outcome for a release that reached
	// production: "passed", "skipped" or "failed: <summary>". Written only
	// when a canary run finishes, so a restart in the middle of one leaves
	// it empty and the canary starts again — never taken as passed or
	// failed on a run that did not complete.
	Canary string `json:"canary,omitempty"`
	// StopReport keeps the suite's or the canary's masked REPORT: lines
	// from the run that stopped the release (or set the production
	// hold), so the verdict survives the pod log: the status names only
	// the failed checks, the person reads the full lines here. Empty
	// when the run died before its first REPORT: line.
	StopReport string `json:"stop_report,omitempty"`
}

// DequeuedPR is a pull request the promoter cancelled from the merge
// queue when the line stopped, to be put back when the line reopens.
// The node id, not the number, is what the queue mutations take, and the
// head is what the pull request must still sit on when it goes back.
type DequeuedPR struct {
	Number   int    `json:"number"`
	PRNodeID string `json:"pr_node_id"`
	HeadOID  string `json:"head_oid"`
}

// WakeSignal is a commit status the promoter owes alcove-dev: a release that
// stopped, or a production hold. It is persisted the moment it is owed; the
// status post is retried on every tick until it succeeds, so a GitHub hiccup
// at the moment of the stop never silences the promoter for good.
type WakeSignal struct {
	// Tag names the release the wake is about; Sha is its commit, filled
	// in when it is known. A wake is owed by tag first: the commit is
	// resolved at the post, so a wake can be owed before the tag resolves
	// and never goes to a placeholder like target_commitish ("main").
	Tag         string `json:"tag,omitempty"`
	Sha         string `json:"sha"`
	Context     string `json:"context"`
	State       string `json:"state"`
	Description string `json:"description"`
}

// State is everything the promoter persists. Written atomically after every
// phase transition, so a restart loses at most the transition it died in,
// and every step is idempotent (MRs are found by title before being created,
// tests always re-run, health is re-polled).
type State struct {
	Releases map[string]ReleaseState `json:"releases"`
	// ProductionHold is set when a production deploy came up unhealthy;
	// HoldTag is the release it happened on. The hold never lifts by
	// itself: staging was green for the release that broke production too.
	// It lifts only by the reviewed one-line pull request
	// (unhold_production: <tag>), once that release is green on staging.
	// Nothing rolls back.
	ProductionHold bool   `json:"production_hold"`
	HoldTag        string `json:"hold_tag,omitempty"`
	// HoldCode is the reason the hold started (prod_unhealthy,
	// tick_failures, canary_failed). canary_rerun lifts only a hold whose
	// code is canary_failed: a re-run says nothing about a release that
	// never came up at all.
	HoldCode string `json:"hold_code,omitempty"`
	// UnholdConsumed records the tag the unhold line already lifted a hold
	// with; the line works once and is then ignored until it is removed.
	UnholdConsumed string `json:"unhold_consumed,omitempty"`
	// CanaryRerunConsumed records the tag the canary_rerun line already ran
	// with; that line works once too and is then ignored until it is
	// removed. A re-run that could not decide (production not live on the
	// named tag, health unreadable) leaves the line armed.
	CanaryRerunConsumed string `json:"canary_rerun_consumed,omitempty"`
	// CloseOwed holds "tag:target" promotion merges whose close failed and
	// are retried on every tick: a superseded or stopped release must never
	// leave an open /lgtm'd MR behind.
	CloseOwed []string `json:"close_owed,omitempty"`
	// WakeOwed holds every status that could not be posted when it was
	// owed, in order; each is retried on every tick until it lands. A list,
	// not one entry: a second stop before the first wake posts must not
	// erase the first.
	WakeOwed []WakeSignal `json:"wake_owed,omitempty"`
	// Dequeued holds the pull requests cancelled from the merge queue
	// while the line was stopped, to be re-enqueued when it reopens.
	// Persisted the moment a cancel lands, so a pod restart between the
	// stop and the reopen loses none of them.
	Dequeued []DequeuedPR `json:"dequeued,omitempty"`
}

func LoadState(path string) (State, error) {
	st := State{Releases: map[string]ReleaseState{}}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("state %s: %w", path, err)
	}
	if st.Releases == nil {
		st.Releases = map[string]ReleaseState{}
	}
	return st, nil
}

func (st *State) Save(path string) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (st *State) Get(tag string) ReleaseState {
	return st.Releases[tag]
}

func (st *State) Set(tag string, rs ReleaseState) {
	st.Releases[tag] = rs
}

// releasesOlderThan lists the tracked releases older than tag that are not
// finished (done, stopped or already superseded): once tag ships, promoting
// any of them would be a downgrade, so they are superseded instead —
// wherever they stopped, including with a staging merge request still open.
func (st *State) releasesOlderThan(tag string) []string {
	var out []string
	for t, rs := range st.Releases {
		if !newerTag(tag, t) {
			continue
		}
		switch rs.Phase {
		case PhaseDone, PhaseStopped, PhaseSuperseded, "":
			continue
		}
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}
