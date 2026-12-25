package main

import (
	"fmt"
	"sort"
	"time"
)

// The merge queue's required check (check-line-open.sh in the product
// repo) reads two commit statuses on main and verifies who posted them,
// not just their name and value. This file writes them. Posting never
// gates a promotion: a status that cannot be posted is logged and
// retried next tick, and the queue fails closed until it lands.
//
//	alcove-line       success "open"
//	                  failure "stopped at <tag> on <short sha> since <UTC time>"
//	alcove-production success "production at <tag>"
//	                  failure "behind: production <tag or none>, newest <tag>"
//
// The line state is derived from the promoter's own progress. The line is
// open while no release is stopped, or while a release newer than the
// newest stopped one has passed the staging suite — a newer release that
// merely exists does not reopen the line, or new work would land on a
// broken main. Production is behind while the newest release has not
// finished production. The stop time comes from the promoter's state, not
// from the status's updated_at: every repost is newer than an approval
// posted between them, so the queue's line-fix rule must compare against
// the recorded stop, and it reads the "since <time>" in the description.
//
// An unchanged status is never reposted: GitHub caps a context at 1000
// statuses per commit, which a post-every-tick promoter burns through in
// hours. A head change counts as a change; a pod restart reposts once.

const (
	lineContext   = "alcove-line"
	prodContext   = "alcove-production"
	mainBranchRef = "main"
)

// MainHead returns the sha main points at.
func (g *GitHubClient) MainHead() (string, error) {
	var resp struct {
		Sha string `json:"sha"`
	}
	if _, err := g.getJSON("/repos/"+g.Repo+"/commits/"+mainBranchRef, &resp); err != nil {
		return "", err
	}
	return resp.Sha, nil
}

// stagingPassed reports whether a phase means the release went through the
// staging suite.
func stagingPassed(phase string) bool {
	switch phase {
	case PhaseStagingGreen, PhaseProdPending, PhaseProdHold, PhaseDone:
		return true
	}
	return false
}

// postLineState posts the two line statuses for the queue's required
// check and then steps the merge queue. rels is the full release list as
// Tick sees it, oldest first; releases at or below start_after are
// ignored, so a first start posts nothing until it has a release of its
// own to speak about.
func (p *Promoter) postLineState(rels []Release) {
	lineOpen, stopAt, ok := p.postLineStatuses(rels)
	if !ok {
		return
	}
	// Only now that the line state is up does the queue learn it: entries
	// are cancelled against the status the queue will read, not against a
	// state that never landed. The stop time tells the cancel which
	// entries were queued before the line stopped; the fix for the stop
	// is queued after it and must survive.
	p.manageQueue(lineOpen, stopAt)
}

// postLineStatuses posts the two line statuses and reports the line state
// they carry. ok is false when there is nothing to say yet (no release
// above start_after, or an unreadable main head): no status was posted.
func (p *Promoter) postLineStatuses(rels []Release) (lineOpen bool, stopAt time.Time, ok bool) {
	var usable []Release
	for _, rel := range rels {
		if p.Cfg.StartAfter != "" && !newerTag(rel.Tag, p.Cfg.StartAfter) {
			continue
		}
		usable = append(usable, rel)
	}
	if len(usable) == 0 {
		return false, time.Time{}, false
	}
	newest := usable[len(usable)-1]
	head, err := p.GH.MainHead()
	if err != nil {
		p.logf("line state: main head: %v", err)
		return false, time.Time{}, false
	}

	lineState, lineDesc, err := p.lineStateOf(usable)
	if err != nil {
		p.logf("line state: %v", err)
		return false, time.Time{}, false
	}
	prodState, prodDesc := "success", "production at "+newest.Tag
	if p.State.Get(newest.Tag).Phase != PhaseDone {
		lastDone := "none"
		for i := len(usable) - 1; i >= 0; i-- {
			if p.State.Get(usable[i].Tag).Phase == PhaseDone {
				lastDone = usable[i].Tag
				break
			}
		}
		prodState, prodDesc = "failure",
			"behind: production "+lastDone+", newest "+newest.Tag
	}
	p.postLineStatus(head, lineContext, lineState, lineDesc)
	p.postLineStatus(head, prodContext, prodState, prodDesc)
	if lineState != "success" {
		if _, st, ok2 := p.newestStopped(usable); ok2 {
			stopAt = st.StoppedAt
		}
	}
	return lineState == "success", stopAt, true
}

// refreshLine posts the line statuses from inside the long waits. A tick
// can sit in one of them for up to an hour (a release run, a health
// rollout, a merge request) while main moves, and a new head with no
// alcove-line status fails the queue's required check closed — its
// 6-minute patience is shorter than the wait, and a dropped queue entry
// does not come back on its own. Every poll loop calls this; a changed
// head is posted, an unchanged one is not, because postLineStatus already
// skips a repeat of the same context, state and description. It runs on
// the tick's own goroutine, between the wait's polls, so the state it
// reads is never concurrently written; it never steps the merge queue,
// which stays a whole-tick decision in postLineState.
func (p *Promoter) refreshLine() {
	rels, err := p.GH.ListReleases()
	if err != nil {
		p.logf("line refresh: list releases: %v", err)
		return
	}
	sort.SliceStable(rels, func(i, j int) bool {
		return compareTags(rels[i].Tag, rels[j].Tag) < 0
	})
	p.postLineStatuses(rels)
}

// newestStopped is the newest stopped release in usable, oldest first.
func (p *Promoter) newestStopped(usable []Release) (Release, ReleaseState, bool) {
	for i := len(usable) - 1; i >= 0; i-- {
		st := p.State.Get(usable[i].Tag)
		if st.Phase == PhaseStopped {
			return usable[i], st, true
		}
	}
	return Release{}, ReleaseState{}, false
}

// lineStateOf derives the alcove-line status from the releases and the
// promoter's state. usable is oldest first.
func (p *Promoter) lineStateOf(usable []Release) (string, string, error) {
	stopped, stoppedState, ok := p.newestStopped(usable)
	if !ok {
		return "success", "open", nil
	}
	for _, rel := range usable {
		if newerTag(rel.Tag, stopped.Tag) && stagingPassed(p.State.Get(rel.Tag).Phase) {
			return "success", "open", nil
		}
	}
	sha, err := p.GH.TagCommit(stopped.Tag)
	if err != nil {
		return "", "", fmt.Errorf("tag commit for %s: %w", stopped.Tag, err)
	}
	since := "unknown"
	if !stoppedState.StoppedAt.IsZero() {
		since = stoppedState.StoppedAt.UTC().Format(time.RFC3339)
	}
	return "failure",
		"stopped at " + stopped.Tag + " on " + shortSha(sha) + " since " + since, nil
}

// postLineStatus posts one line status unless the same one is already up.
func (p *Promoter) postLineStatus(head, context, state, description string) {
	if p.lastLinePost == nil {
		p.lastLinePost = map[string]string{}
	}
	key := head + " " + state + " " + description
	if p.lastLinePost[context] == key {
		return
	}
	if err := p.GH.PostStatus(head, context, state, description); err != nil {
		// Not recorded as posted: the next tick retries.
		p.logf("line state: post %s: %v", context, err)
		return
	}
	p.lastLinePost[context] = key
}

func shortSha(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}
