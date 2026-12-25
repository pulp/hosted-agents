package main

import (
	"sort"
	"time"
)

// manageQueue keeps the merge queue in step with the line state the
// promoter just posted.
//
// A stopped line means nothing may merge onto a broken main. Entries
// that were already queued when the line stopped would run their whole
// functional suite only to fail the line check at the end of it, so they
// are cancelled (dequeuePullRequest) and remembered in the state file.
// Entries queued after the stop are left alone: the fix for the stopped
// release is among them, and cancelling every entry every tick would
// cancel the fix too — the line could never reopen. The line check
// refuses the non-fixes on its own.
//
// When the line reopens, every remembered pull request is put back
// (enqueuePullRequest) in its old queue order, on the head it had at the
// cancel (expectedHeadOid). One already back in the queue on its own —
// its author or a merge bot re-added it — is not enqueued twice. One
// that closed, merged or moved to a new head while the line was stopped
// is dropped with a log line, not retried for ever. Pull requests that
// left the queue on their own while the line was open, a failed check or
// a conflict, are theirs to re-add: the promoter re-enqueues only what
// it cancelled.
//
// Queue calls never gate a promotion: a failure is logged and retried
// next tick, and an entry that is still listed is cancelled again.

func (p *Promoter) manageQueue(lineOpen bool, stopAt time.Time) {
	entries, err := p.GH.QueueEntries()
	if err != nil {
		p.logf("queue: list entries: %v", err)
		return
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Position < entries[j].Position })
	if !lineOpen {
		p.cancelEntries(entries, stopAt)
		return
	}
	p.reenterEntries(entries)
}

// cancelEntries dequeues the entries that were queued before the stop.
// stopAt is when the newest stopped release stopped; a zero stopAt
// (a stop recorded before StoppedAt existed) cancels nothing rather than
// everything, because cancelling everything would cancel a fix forever.
func (p *Promoter) cancelEntries(entries []QueueEntry, stopAt time.Time) {
	if stopAt.IsZero() {
		p.logf("queue: line stopped but no stop time recorded; leaving the queue alone")
		return
	}
	// Remember first, save, then cancel: a pod death between the dequeue
	// and the save must not lose the pull request. One whose dequeue
	// failed stays listed, so the next tick cancels it again.
	var toCancel []QueueEntry
	changed := false
	before := len(p.State.Dequeued)
	for _, e := range entries {
		when, err := time.Parse(time.RFC3339, e.EnqueuedAt)
		if err != nil {
			p.logf("queue: entry #%d has an unreadable enqueuedAt %q: %v", e.PRNumber, e.EnqueuedAt, err)
			continue
		}
		if when.After(stopAt) {
			continue // queued after the stop: the fix, or the line check's to refuse
		}
		toCancel = append(toCancel, e)
		if !p.hasDequeued(e.PRNumber) {
			p.State.Dequeued = append(p.State.Dequeued, DequeuedPR{
				Number:   e.PRNumber,
				PRNodeID: e.PRNodeID,
				HeadOID:  e.HeadOID,
			})
			changed = true
		}
	}
	if changed {
		if err := p.save(); err != nil {
			// Nothing was cancelled this tick. Dequeueing with the
			// remembers unsaved would lose the pull request on a pod
			// death, and the entries are still listed, so the cancel
			// is retried next tick instead.
			p.logf("queue: save dequeued: %v", err)
			p.State.Dequeued = p.State.Dequeued[:before]
			return
		}
	}
	for _, e := range toCancel {
		if err := p.GH.DequeuePR(e.PRNodeID); err != nil {
			// Still listed next tick: the cancel is retried, not lost.
			p.logf("queue: dequeue #%d: %v", e.PRNumber, err)
		}
	}
}

// reenterEntries puts the cancelled pull requests back once the line is
// open, in their old order, and forgets them whether they were re-added
// here, were already in the queue on their own, or can no longer go back.
func (p *Promoter) reenterEntries(entries []QueueEntry) {
	if len(p.State.Dequeued) == 0 {
		return
	}
	var kept []DequeuedPR
	for _, d := range p.State.Dequeued {
		if queuedEntry(entries, d.Number) != nil {
			continue // already back: never enqueue twice
		}
		pr, err := p.GH.PRStateOf(d.Number)
		if err != nil {
			p.logf("queue: read #%d for re-entry: %v", d.Number, err)
			kept = append(kept, d) // retried next tick
			continue
		}
		if pr.State != "OPEN" || pr.HeadOid != d.HeadOID {
			p.logf("queue: dropping #%d from re-entry: state %s, head %s (was %s)",
				d.Number, pr.State, pr.HeadOid, d.HeadOID)
			continue
		}
		if err := p.GH.EnqueuePR(d.PRNodeID, d.HeadOID); err != nil {
			p.logf("queue: re-enqueue #%d: %v", d.Number, err)
			kept = append(kept, d) // retried next tick
			continue
		}
	}
	p.State.Dequeued = kept
	if err := p.save(); err != nil {
		p.logf("queue: save dequeued: %v", err)
	}
}

func (p *Promoter) hasDequeued(number int) bool {
	for _, d := range p.State.Dequeued {
		if d.Number == number {
			return true
		}
	}
	return false
}

func queuedEntry(entries []QueueEntry, number int) *QueueEntry {
	for i := range entries {
		if entries[i].PRNumber == number {
			return &entries[i]
		}
	}
	return nil
}
