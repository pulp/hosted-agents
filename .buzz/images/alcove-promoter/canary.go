package main

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

// The production canary (goal 11 criterion 8). Once a release is live on
// production, the promoter runs canary.sh from the release tag against the
// production install, with the canary's own plain test login. A green
// canary completes the release; a red one, after one retry past a blip,
// puts production on hold — the same hold a broken deploy sets, lifted the
// same way, by the reviewed one-line unhold naming the fix release. A
// canary_rerun line re-runs the canary of a release that is already live:
// green lifts a canary hold without cutting a new release (an outage that
// cleared by itself), red keeps it.
//
// The retry bookkeeping (canaryFails, canaryRetryAt) is in memory on
// purpose: it must not survive a restart, because a canary result is
// written to the state only when a run finishes. A restart mid-canary
// starts the canary from scratch — never taken as passed or failed —
// which is exactly what the tests hold.

// buildCanaryRunner assembles the canary runner from the config: the same
// clone-and-run shape as the staging suite, but the production install as
// the target, the canary's own command and timeout, and the canary's own
// test login. The GitLab keys are shared with the staging suite: the
// canary's gitlab checks publish to the same throwaway test project. While
// the canary login is unset the canary skips its sign-in visibly, and with
// canary_required off that is a pass.
func buildCanaryRunner(cfg Config) SuiteRunner {
	return SuiteRunner{
		RepoURL:            "https://github.com/" + cfg.GitHubRepo + ".git",
		Command:            cfg.CanaryCommand,
		Timeout:            cfg.CanaryTimeout,
		Mode:               "report",
		Label:              "canary",
		TestUser:           cfg.CanaryTestUser,
		TestPass:           cfg.CanaryTestPass,
		SuiteGitlabURL:     cfg.SuiteGitlabURL,
		SuiteGitlabProject: cfg.SuiteGitlabProject,
		SuiteGitlabToken:   cfg.SuiteGitlabToken,
		// The canary's gitlab and workflow checks dispatch the fixture
		// agents from the canary fixture branch, so without the repo URL
		// they skip on every run while sign-in passes - a canary that
		// looks green and proves nothing. The ref, slot and state file
		// stay out: canary.sh reads none of them.
		FixtureRepoURL: cfg.SuiteFixtureRepoURL,
		CanaryRequired: cfg.CanaryRequired,
	}
}

// canarySuite returns the suite the canary runs with: the tests inject
// p.Canary; otherwise it is built from the config so every caller that
// built a Promoter straight from a Config (reload, direct use) is safe.
func (p *Promoter) canarySuite() Suite {
	if p.Canary != nil {
		return p.Canary
	}
	return buildCanaryRunner(p.Cfg)
}

// canaryConfigured says whether a canary runs at all. The command defaults
// to ./staging-tests/canary.sh in a loaded config, so this is false only
// for a raw Config in the tests, where releases must keep flowing on
// health alone exactly as before this change.
func (p *Promoter) canaryConfigured() bool {
	return p.Canary != nil || p.Cfg.CanaryCommand != ""
}

// canaryStep runs the canary for a release that just came up on
// production. It returns the run's output (for the status text), the
// record for the release's state ("passed: ...", "skipped", or "" when
// nothing ran), and the tick outcome: a first failure returns errSlow
// after arming the retry pause; a second failure holds production. A tag
// older than canary.sh skips the canary, logged: canary_required is
// flipped on only after the first passing canary, by which time every
// release tag carries the script.
func (p *Promoter) canaryStep(rel Release) (string, string, error) {
	if p.rehearsing {
		// A rehearsal writes nothing, so production never comes up on the
		// new version; the canary is assumed like the deploy it judges.
		p.logf("ASSUMED: the canary (%s) would run here against production", p.Cfg.CanaryCommand)
		return "", "", nil
	}
	if !p.canaryConfigured() {
		return "", "", nil
	}
	if p.canaryFails == nil {
		p.canaryFails = map[string]int{}
		p.canaryRetryAt = map[string]time.Time{}
	}
	tag := rel.Tag
	if p.canaryFails[tag] > 0 {
		// The retry pause: an internal-GitLab blip holds nothing. Slow,
		// not failed — the release keeps its place and its streak clean.
		if time.Now().Before(p.canaryRetryAt[tag]) {
			p.logf("canary for %s: first run failed; retrying after %s",
				tag, time.Until(p.canaryRetryAt[tag]).Round(time.Second))
			return "", "", errSlow
		}
		// The pause can outlast this release: a newer one may have shipped
		// in the meantime (a slow release does not block the line). A
		// canary run against an install that no longer runs this tag would
		// fail on the version check and hold production over nothing, so
		// the moved-on case skips the canary and completes the release.
		h, ok, herr := p.Production.CheckVersion(tag)
		if herr != nil {
			p.logf("canary retry for %s: production health unreadable (%v); waiting", tag, herr)
			return "", "", errSlow
		}
		if !ok {
			p.logf("canary retry for %s skipped: production no longer runs it (it reports %+v)", tag, h)
			p.canaryFails[tag] = 0
			return "", "skipped", nil
		}
	}
	out, err := p.canarySuite().Run(tag, baseURL(p.Cfg.ProductionHealthURL), time.Now())
	if strings.TrimSpace(out) != "" {
		p.logf("canary output:\n%s", out)
	}
	if err == nil {
		p.canaryFails[tag] = 0
		if names := canarySkipNames(out); len(names) > 0 {
			p.logf("canary for %s passed with skipped checks: %s", tag, strings.Join(names, ", "))
		}
		if summary := canarySummaryNamingSkips(out); summary != "" {
			return out, "passed: " + summary, nil
		}
		return out, "passed", nil
	}
	if errors.Is(err, errSuiteMissing) {
		p.logf("canary skipped: %v", err)
		p.canaryFails[tag] = 0
		return "", "skipped", nil
	}
	p.canaryFails[tag]++
	if p.canaryFails[tag] == 1 {
		p.canaryRetryAt[tag] = time.Now().Add(p.Cfg.CanaryRetryAfter)
		p.logf("canary failed once for %s (%v); a second failure after %s holds production",
			tag, err, p.Cfg.CanaryRetryAfter)
		return "", "", errSlow
	}
	return "", "", p.holdCanary(rel, out, err)
}

// holdCanary puts production on hold after a twice-failed canary. The
// broken release is already live — it is done, not held, and everything
// older is superseded — so the hold stops the NEXT release, and the fix
// follows through the same one-line unhold as any production hold.
func (p *Promoter) holdCanary(rel Release, out string, runErr error) error {
	detail := runErr.Error()
	if line := canaryFailLine(out); line != "" {
		detail = line + ": " + detail
	}
	wake := failedChecksWake("PROMOTER production hold: canary_failed", out)
	if err := p.holdProductionWake(rel, "canary_failed", detail, wake); err != nil {
		return err
	}
	// The release stays done (it is live) with the canary's verdict on its
	// record; a PhaseProdHold here would send Tick down the held-release
	// branch and risk re-promoting it over a newer release.
	st := p.State.Get(rel.Tag)
	st.Phase = PhaseDone
	st.Note = "canary failed: " + detail
	st.Canary = "failed: " + canarySummary(out)
	st.StopReport = reportLines(out)
	p.State.Set(rel.Tag, st)
	for _, other := range p.State.releasesOlderThan(rel.Tag) {
		if serr := p.supersede(Release{Tag: other}, "production", trimV(rel.Tag)); serr != nil {
			return serr
		}
	}
	if err := p.save(); err != nil {
		return err
	}
	p.postOwedWakes()
	return errStopped
}

// tickCanaryRerun consumes the canary_rerun line, once: it re-runs the
// canary of the release the line names, which must be live on production
// (the whole point is deciding whether an outage cleared without a new
// release). Green lifts a hold whose code is canary_failed and posts the
// production success status; red keeps the hold; production not running
// the named tag, or health that cannot be read, leaves the line armed for
// the next tick. Removing the line re-arms it: a red re-run spends the
// line, but an empty line at a tick clears the spent record, so the same
// tag can be named again once the outage really ends without editing the
// state by hand. Like unhold_production, the line is public and reviewed:
// it moves production state, so it never lives in Vault.
func (p *Promoter) tickCanaryRerun() {
	tag := p.Cfg.CanaryRerun
	if tag == "" {
		// An empty line re-arms the last consumed one: removing the line is
		// the arming gesture, the reverse of writing it.
		if prev := p.State.CanaryRerunConsumed; prev != "" {
			p.State.CanaryRerunConsumed = ""
			p.logf("canary_rerun: the line is empty again; %s can be named once more", prev)
			if err := p.save(); err != nil {
				p.logf("canary_rerun: %v", err)
			}
		}
		return
	}
	if p.State.CanaryRerunConsumed == tag || p.rehearsing {
		return
	}
	h, ok, herr := p.Production.CheckVersion(tag)
	if herr != nil {
		p.logf("canary_rerun for %s: production health unreadable (%v); the line stays armed", tag, herr)
		return
	}
	if !ok {
		p.logf("canary_rerun for %s: production does not run it (it reports %+v); the line stays armed", tag, h)
		return
	}
	rel := Release{Tag: tag}
	if !isCommitSha(rel.Sha) && p.GH != nil {
		if sha, terr := p.GH.TagCommit(tag); terr == nil {
			rel.Sha = sha
		}
	}
	out, err := p.canarySuite().Run(tag, baseURL(p.Cfg.ProductionHealthURL), time.Now())
	if strings.TrimSpace(out) != "" {
		p.logf("canary_rerun output:\n%s", out)
	}
	if err != nil {
		if errors.Is(err, errSuiteMissing) {
			p.logf("canary_rerun for %s: the tag predates the canary; the line stays armed", tag)
			return
		}
		// Red: the hold (when there is one) stays exactly as it is, with
		// its own wake already posted. The line is spent either way — a
		// re-run that decided red must not re-run every tick.
		p.State.CanaryRerunConsumed = tag
		if st := p.State.Get(tag); st.Phase == PhaseDone {
			st.Canary = "rerun failed: " + canarySummary(out)
			p.State.Set(tag, st)
		}
		p.logf("canary_rerun for %s failed (%v); the hold stays", tag, err)
		if err := p.save(); err != nil {
			p.logf("canary_rerun: %v", err)
		}
		return
	}
	p.State.CanaryRerunConsumed = tag
	if st := p.State.Get(tag); st.Phase == PhaseDone {
		st.Canary = "passed on rerun: " + canarySummaryNamingSkips(out)
		p.State.Set(tag, st)
	}
	if p.State.ProductionHold && p.State.HoldCode == "canary_failed" {
		p.logf("canary_rerun for %s is green; lifting the canary hold from %s", tag, p.State.HoldTag)
		p.State.ProductionHold = false
		p.State.HoldTag = ""
		p.State.HoldCode = ""
	}
	if isCommitSha(rel.Sha) && p.GH != nil {
		if err := p.GH.PostStatus(rel.Sha, "alcove-promoter/production", "success",
			productionGreenDescription(trimV(tag), out)); err != nil {
			p.logf("canary_rerun: posting the production status: %v", err)
		}
	}
	if names := canarySkipNames(out); len(names) > 0 {
		p.logf("canary_rerun for %s passed with skipped checks: %s", tag, strings.Join(names, ", "))
	}
	p.logf("canary_rerun for %s passed: %s", tag, canarySummaryNamingSkips(out))
	if err := p.save(); err != nil {
		p.logf("canary_rerun: %v", err)
	}
}

// productionGreenDescription carries the canary's REPORT summary line into
// the production status text, beside the health decision, so the canary's
// verdict is readable off the commit without the pod log.
func productionGreenDescription(version, canaryOut string) string {
	if line := canarySummaryNamingSkips(canaryOut); line != "" {
		return "production green on " + version + "; " + line
	}
	return "production green on " + version
}

// canarySummary returns the canary's REPORT summary line ("REPORT: canary
// checks: N passed, N failed, N skipped"), or "" when the output carries
// none — the skip case prints a summary too, so an absent line means the
// canary never ran (old tag, not configured).
func canarySummary(canaryOut string) string {
	for _, line := range strings.Split(canaryOut, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "REPORT: canary checks: ") {
			return line
		}
	}
	return ""
}

// canarySkipNames returns the names of the canary's skipped checks, from
// its "REPORT: SKIP <check>: ..." lines. The first automatic canary run
// reported "1 passed, 0 failed, 2 skipped" and read like a pass; the names
// make a skipped run say what it skipped, in the log and in the record.
func canarySkipNames(canaryOut string) []string {
	var names []string
	for _, line := range strings.Split(canaryOut, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "REPORT: SKIP ") {
			continue
		}
		name := strings.TrimPrefix(line, "REPORT: SKIP ")
		if i := strings.Index(name, ":"); i >= 0 {
			name = name[:i]
		}
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

// canarySummaryNamingSkips is canarySummary with the skipped checks named:
// "REPORT: canary checks: 1 passed, 0 failed, 2 skipped (skipped:
// gitlab-publish, workflow-run)". With no skips it is the summary line
// itself, unchanged.
func canarySummaryNamingSkips(canaryOut string) string {
	summary := canarySummary(canaryOut)
	if summary == "" {
		return ""
	}
	if names := canarySkipNames(canaryOut); len(names) > 0 {
		summary += " (skipped: " + strings.Join(names, ", ") + ")"
	}
	return summary
}

// canaryFailLine returns the canary's first failing check line
// ("REPORT: FAIL <check>: msg"), the line a person reads to know what
// broke; "" when the run produced none.
func canaryFailLine(canaryOut string) string {
	for _, line := range strings.Split(canaryOut, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "REPORT: FAIL ") {
			return line
		}
	}
	return ""
}

// failedCheckNames returns the names of every failed check that DECIDES,
// from the run's "REPORT: FAIL <check>: ..." lines, in run order,
// deduplicated. The suite and the canary print the same line shape, so one
// parser serves both; the wake names them all, because a person reading
// one status line must learn every failed check, not just the first.
//
// Two shapes never reach the status. A "REPORT: FAIL <check> (report
// only): ..." line failed a check that decides nothing — the release was
// not stopped by it — so it is left out (it still lands in StopReport).
// And a name is accepted only when it is all lowercase letters, digits
// and dashes (the suite's check names are exactly that shape): the status
// is public, and a malformed line — no colon, a detail the parser mistook
// for a name — must never put free text on it.
func failedCheckNames(runOut string) []string {
	var names []string
	seen := map[string]bool{}
	for _, line := range strings.Split(runOut, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "REPORT: FAIL ") {
			continue
		}
		name := strings.TrimPrefix(line, "REPORT: FAIL ")
		if i := strings.Index(name, ":"); i >= 0 {
			name = name[:i]
		}
		// The report-only tag sits after the check name ("REPORT: FAIL
		// gitlab-publish (report only): ..."): the check decided nothing,
		// so it never reaches the status.
		if strings.HasSuffix(name, " (report only)") {
			continue
		}
		if !checkNameRe.MatchString(name) || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	return names
}

// checkNameRe is the shape of a check name: lowercase letters, digits and
// dashes, nothing else. Anchored, so a name that is part of a longer word
// does not pass.
var checkNameRe = regexp.MustCompile(`^[a-z0-9-]+$`)

// provisionModelCredential puts the model provider credential into the
// staging Bridge before the suite runs, so the suite's model-call check
// can read it by name. No-op while the model keys or the staging login are
// unset (the check then skips visibly) and in a rehearsal (nothing is
// written, so there is nothing to provision against).
func (p *Promoter) provisionModelCredential() error {
	if p.Bridge == nil || p.Cfg.SuiteModelCredential == "" {
		return nil
	}
	if p.rehearsing {
		p.logf("ASSUMED: the model credential %q would be provisioned into staging here", p.Cfg.SuiteModelCredential)
		return nil
	}
	return p.Bridge.EnsureModelCredential(p.Cfg.SuiteModelCredential,
		p.Cfg.SuiteModelProject, p.Cfg.SuiteModelRegion, p.Cfg.SuiteModelCredentialJSON)
}
