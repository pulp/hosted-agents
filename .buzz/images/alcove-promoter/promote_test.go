package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The scenarios Brian's Claude asked for, run against fakes: a failed test,
// a version that never comes up, an unhealthy production, a restart in the
// middle of a promotion, and two releases close together. A restart must
// never promote twice and never skip the tests.

func TestHappyPathPromotesToProduction(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("want done, got %q (note %q)", ph, s.state.Get("v0.1.0").Note)
	}
	for _, title := range []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"} {
		if s.gl.mrByTitle(title) == nil {
			t.Fatalf("missing MR %q; have %v", title, s.gl.titles())
		}
	}
	// The staging and production deploy files carry the new version and ref,
	// and nothing else changed (whole files compared against literals).
	for branch, want := range map[string]string{
		"alcove-v0.1.0-staging":    deployFileStagingBumped,
		"alcove-v0.1.0-production": deployFileProductionBumped,
	} {
		if got := s.gl.FileContents[branch]; got != want {
			t.Fatalf("%s: deploy file mismatch\n--- want ---\n%s\n--- got ---\n%s", branch, want, got)
		}
	}
	// The branch was cut from the upstream head, not the fork's.
	if ref := s.gl.Branches["alcove-v0.1.0-staging"]; ref != "upsha" {
		t.Fatalf("branch cut from %q, want the upstream head upsha", ref)
	}
	// Every posted status description is short and carries no detail.
	for _, st := range s.gh.statuses() {
		parts := strings.SplitN(st, " ", 3)
		if len(parts) < 3 {
			t.Fatalf("malformed status %q", st)
		}
		if len(parts[2]) > 140 {
			t.Fatalf("status description over 140 characters: %q", parts[2])
		}
		if strings.Contains(parts[2], "http") {
			t.Fatalf("status description leaks a URL: %q", parts[2])
		}
	}
}

func TestFailedSuiteStopsRelease(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	s.suite.Err = errors.New("health check failed")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseStopped {
		t.Fatalf("want stopped, got %q", ph)
	}
	if s.gl.mrByTitle("Promote v0.1.0 to production") != nil {
		t.Fatal("a failed suite must never reach production")
	}
	// The wake status went out.
	found := false
	for _, st := range s.gh.statuses() {
		if strings.HasPrefix(st, "alcove-promoter/wake failure PROMOTER stopped:") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no wake status; got %v", s.gh.statuses())
	}
	// A stopped release is never retried.
	calls := s.suite.Calls
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.suite.Calls != calls {
		t.Fatal("stopped release was retried")
	}
}

// A red suite run names its failed checks in the wake status and keeps its
// masked REPORT: lines in the stop record, so nobody waits for a person
// with pod access to learn which check failed.
func TestFailedSuiteNamesItsChecks(t *testing.T) {
	for _, tc := range []struct {
		name       string
		out        string
		wantWake   string
		wantReport []string
	}{
		{
			name: "one failed check",
			out: "REPORT: PASS sign-in: login accepted\n" +
				"REPORT: FAIL model-call: proxy log of 528a has no model-call entry after 60s\n" +
				"REPORT: staging-work checks: 13 passed, 1 failed, 1 skipped\n",
			wantWake:   "alcove-promoter/wake failure PROMOTER stopped: suite_failed: model-call",
			wantReport: []string{"REPORT: PASS sign-in: login accepted", "REPORT: FAIL model-call: proxy log of 528a has no model-call entry after 60s", "REPORT: staging-work checks: 13 passed, 1 failed, 1 skipped"},
		},
		{
			name: "several failed checks",
			out: "REPORT: FAIL model-call: no entry after 60s\n" +
				"REPORT: FAIL dev-container-run: the prompt run did not record completed\n" +
				"REPORT: staging-work checks: 12 passed, 2 failed, 1 skipped\n",
			wantWake: "alcove-promoter/wake failure PROMOTER stopped: suite_failed: model-call, dev-container-run",
			wantReport: []string{"REPORT: FAIL model-call: no entry after 60s",
				"REPORT: FAIL dev-container-run: the prompt run did not record completed",
				"REPORT: staging-work checks: 12 passed, 2 failed, 1 skipped"},
		},
		{
			name:     "died before its first REPORT line",
			out:      "git clone: fatal: repository not found\n",
			wantWake: "alcove-promoter/wake failure PROMOTER stopped: suite_failed",
		},
		{
			// The real v0.63.36 staging run (bench 2d152cde): the two
			// report-only failures must not be named as if they stopped
			// the release, only dev-container-run did.
			name: "report-only failures are not named",
			out: "REPORT: FAIL gitlab-publish (report only): the fixture's push returned HTTP none\n" +
				"REPORT: FAIL workflow-run (report only): the workflow run ended as 'failed'\n" +
				"REPORT: FAIL dev-container-run: the prompt run did not record completed with the dev-container and repo-group proofs\n" +
				"REPORT: staging-work checks: 14 passed, 1 failed, 1 skipped\n" +
				"REPORT: staging-work report-only checks: 2 failed (report only: a check not yet proven on the real staging decides nothing yet)\n",
			wantWake: "alcove-promoter/wake failure PROMOTER stopped: suite_failed: dev-container-run",
			wantReport: []string{"REPORT: FAIL gitlab-publish (report only): the fixture's push returned HTTP none",
				"REPORT: FAIL workflow-run (report only): the workflow run ended as 'failed'",
				"REPORT: FAIL dev-container-run: the prompt run did not record completed with the dev-container and repo-group proofs",
				"REPORT: staging-work checks: 14 passed, 1 failed, 1 skipped",
				"REPORT: staging-work report-only checks: 2 failed (report only: a check not yet proven on the real staging decides nothing yet)"},
		},
		{
			// A FAIL line with no colon carries free text, not a check
			// name: the status is public, so nothing of it is named.
			name: "a FAIL line with no colon is left out",
			out: "REPORT: FAIL the pod exploded and scattered error detail everywhere\n" +
				"REPORT: FAIL model-call: no entry after 60s\n",
			wantWake: "alcove-promoter/wake failure PROMOTER stopped: suite_failed: model-call",
			wantReport: []string{"REPORT: FAIL the pod exploded and scattered error detail everywhere",
				"REPORT: FAIL model-call: no entry after 60s"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStack(t, "v0.1.0", nil)
			s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
			s.suite.Out = tc.out
			s.suite.Err = errors.New("staging suite failed: exit status 1")
			if err := s.p.Tick(); err != nil {
				t.Fatal(err)
			}
			if ph := s.phase("v0.1.0"); ph != PhaseStopped {
				t.Fatalf("want stopped, got %q", ph)
			}
			var wake string
			for _, st := range s.gh.statuses() {
				if strings.HasPrefix(st, "alcove-promoter/wake failure PROMOTER stopped: suite_failed") {
					wake = st
				}
			}
			if wake == "" {
				t.Fatalf("no suite_failed wake status; got %v", s.gh.statuses())
			}
			if wake != tc.wantWake {
				t.Fatalf("wake: want %q, got %q", tc.wantWake, wake)
			}
			if len(wake) > 140 {
				t.Fatalf("wake over 140 characters: %q", wake)
			}
			st := s.state.Get("v0.1.0")
			if tc.wantReport == nil {
				if st.StopReport != "" {
					t.Fatalf("a run with no REPORT: lines must record none, got %q", st.StopReport)
				}
			} else {
				if got := st.StopReport; got != strings.Join(tc.wantReport, "\n") {
					t.Fatalf("stop report:\nwant %q\ngot %q", strings.Join(tc.wantReport, "\n"), got)
				}
			}
		})
	}
}

// failedChecksWake alone: the names are capped, never the whole status, a
// long list ends with a +N more tail instead of overflowing, and the tail
// counts the names that were actually added — parsed out of the wake, not
// searched for, so a short name contained in a longer one cannot count
// itself as named.
func TestFailedChecksWakeCap(t *testing.T) {
	// Forty long names first, then "model-call", a substring of every one
	// of them: an implementation that counted with Contains would count
	// "model-call" as named whenever any "model-call-NN" made it in.
	var sb strings.Builder
	names := []string{"model-call"}
	for i := 0; i < 40; i++ {
		names = append(names, fmt.Sprintf("model-call-%02d", i))
	}
	for _, n := range names[1:] {
		sb.WriteString("REPORT: FAIL " + n + ": something red\n")
	}
	sb.WriteString("REPORT: FAIL model-call: something red\n")
	wake := failedChecksWake("PROMOTER stopped: suite_failed", sb.String())
	if len(wake) > 140 {
		t.Fatalf("wake over 140 characters: %q", wake)
	}
	if !strings.HasPrefix(wake, "PROMOTER stopped: suite_failed: ") {
		t.Fatalf("wake must lead with the prefix and a name, got %q", wake)
	}
	// The tail is mandatory here: 41 names cannot fit.
	i := strings.LastIndex(wake, " (+")
	if i < 0 {
		t.Fatalf("no +N more tail: %q", wake)
	}
	var tail int
	if _, err := fmt.Sscanf(wake[i+2:], "+%d more)", &tail); err != nil {
		t.Fatalf("cannot read the +N more tail: %v: %q", err, wake)
	}
	// Count the named entries by splitting the name list, so a name that
	// is a substring of another cannot sneak in as named.
	list := wake[len("PROMOTER stopped: suite_failed: "):i]
	named := len(strings.Split(list, ", "))
	if named+tail != len(names) {
		t.Fatalf("named %d + tail %d != %d checks: %q", named, tail, len(names), wake)
	}
}

// The newest release can be older than the staging suite (the suite landed
// after it). In rehearsal only that is an assumption, printed and passed
// over; a real promotion still fails on it. One test for each, plus the
// SuiteRunner's own detection of the missing file.

func TestRehearseAssumesTagPredatesSuite(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.suite.Err = fmt.Errorf("%w: v0.1.0 has no ./staging-tests/run.sh", errSuiteMissing)
	var logs []string
	collect := func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	s.p.Logf = collect
	s.p.GH.Logf = collect
	s.p.GL.Logf = collect
	if err := s.p.Rehearse(); err != nil {
		t.Fatalf("rehearsal must assume a tag that predates the suite: %v", err)
	}
	found := false
	for _, l := range logs {
		if l == "ASSUMED: v0.1.0 predates the staging suite" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing the assumption line; logs:\n%s", strings.Join(logs, "\n"))
	}
}

func TestRealRunFailsWhenTagPredatesSuite(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	s.suite.Err = fmt.Errorf("%w: v0.1.0 has no ./staging-tests/run.sh", errSuiteMissing)
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	st := s.state.Get("v0.1.0")
	if st.Phase != PhaseStopped || !strings.HasPrefix(st.Note, "suite_failed") {
		t.Fatalf("want stopped on suite_failed, got %+v", st)
	}
	if !strings.Contains(st.Note, "predates the staging suite") {
		t.Fatalf("the stop note must say the tag predates the suite, got %q", st.Note)
	}
	if s.gl.mrByTitle("Promote v0.1.0 to production") != nil {
		t.Fatal("a tag that predates the suite must never reach production")
	}
}

func TestSuiteRunnerReportsMissingSuiteFile(t *testing.T) {
	// A local repo tagged before the suite directory existed.
	repo := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "-q", ".")
	run("config", "user.email", "t@example.com")
	run("config", "user.name", "t")
	if err := os.WriteFile(repo+"/README", []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	run("add", "README")
	run("commit", "-qm", "init")
	run("tag", "v0.1.0")

	s := SuiteRunner{RepoURL: "file://" + repo, Command: "./staging-tests/run.sh", Timeout: time.Minute}
	_, err := s.Run("v0.1.0", "http://example.invalid", time.Time{})
	if !errors.Is(err, errSuiteMissing) {
		t.Fatalf("want errSuiteMissing, got %v", err)
	}
	// The same repo with the suite file present gets past the check.
	if err := os.MkdirAll(repo+"/staging-tests", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(repo+"/staging-tests/run.sh", []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	run("add", "staging-tests")
	run("commit", "-qm", "add suite")
	run("tag", "-f", "v0.1.0")
	s2 := SuiteRunner{RepoURL: "file://" + repo, Command: "./staging-tests/run.sh", Timeout: time.Minute}
	if _, err := s2.Run("v0.1.0", "http://example.invalid", time.Time{}); err != nil {
		t.Fatalf("suite with the file present must run: %v", err)
	}
}

func TestVersionNeverComesUpStopsRelease(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	// Staging keeps reporting an older version; the merge rolled out nothing.
	s.staging.set("0.0.9")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	st := s.state.Get("v0.1.0")
	if st.Phase != PhaseStopped || !strings.HasPrefix(st.Note, "staging_never_up") {
		t.Fatalf("want stopped on staging never coming up, got %+v", st)
	}
	if s.suite.Calls != 0 {
		t.Fatal("suite ran although the version never came up")
	}
}

func TestUnhealthyProductionHolds(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	s.prod.setUnhealthy()
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	st := s.state.Get("v0.1.0")
	if st.Phase != PhaseProdHold {
		t.Fatalf("want prod_hold, got %+v", st)
	}
	if !s.state.ProductionHold || s.state.HoldTag != "v0.1.0" {
		t.Fatalf("production hold not recorded: %+v", s.state)
	}
	found := false
	for _, stat := range s.gh.statuses() {
		if strings.HasPrefix(stat, "alcove-promoter/wake failure PROMOTER production hold:") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no hold wake status; got %v", s.gh.statuses())
	}
}

func holdStack(t *testing.T) *stack {
	// v0.1.0 lands in production unhealthy: hold.
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	s.prod.setUnhealthy()
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if !s.state.ProductionHold {
		t.Fatal("want a production hold after the unhealthy deploy")
	}
	return s
}

func releaseGreenOnStaging(t *testing.T, s *stack) {
	s.gh.set("v0.1.1", fakeCommitSha2)
	s.staging.set("0.1.1")
	s.prod.set("0.1.1")
	s.prod.Status = "healthy"
	s.prod.DB = true
	s.gl.MergeTitles = append(s.gl.MergeTitles, "Promote v0.1.1 to staging", "Promote v0.1.1 to production")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
}

func TestHoldDoesNotLiftOnGreenStagingAlone(t *testing.T) {
	// Staging was green for the release that broke production too, so a
	// newer green release must not lift the hold by itself.
	s := holdStack(t)
	releaseGreenOnStaging(t, s)
	if !s.state.ProductionHold {
		t.Fatal("hold must stay when no unhold line exists")
	}
	if ph := s.phase("v0.1.1"); ph != PhaseProdHold {
		t.Fatalf("want v0.1.1 waiting on hold, got %q", ph)
	}
	// v0.1.0 stays where it stopped: nothing was rolled back.
	if ph := s.phase("v0.1.0"); ph != PhaseProdHold {
		t.Fatalf("v0.1.0 must stay on hold, got %q", ph)
	}
}

func TestHoldLiftedByReviewedUnholdLine(t *testing.T) {
	// The one-line pull request names v0.1.1; once v0.1.1 is green on
	// staging the hold lifts and it deploys.
	s := holdStack(t)
	s.cfg.UnholdProduction = "v0.1.1"
	s.reload() // the reviewed one-line pull request, loaded at restart
	releaseGreenOnStaging(t, s)
	if s.state.ProductionHold {
		t.Fatal("hold must lift once the named release passes staging")
	}
	if ph := s.phase("v0.1.1"); ph != PhaseDone {
		t.Fatalf("want v0.1.1 done, got %q (note %q)", ph, s.state.Get("v0.1.1").Note)
	}
	// v0.1.1 shipping supersedes the older v0.1.0: promoting it afterwards
	// would be a downgrade.
	if ph := s.phase("v0.1.0"); ph != PhaseSuperseded {
		t.Fatalf("v0.1.0 must be superseded by v0.1.1, got %q", ph)
	}
}

func TestUnholdLineNamingAnotherTagDoesNotLift(t *testing.T) {
	s := holdStack(t)
	s.cfg.UnholdProduction = "v0.2.0"
	s.reload()
	releaseGreenOnStaging(t, s)
	if !s.state.ProductionHold {
		t.Fatal("hold must stay: the unhold line names a different release")
	}
	if ph := s.phase("v0.1.1"); ph != PhaseProdHold {
		t.Fatalf("want v0.1.1 waiting on hold, got %q", ph)
	}
}

func TestRestartMidPromotion(t *testing.T) {
	// Half a promotion on disk: the staging MR is merged, staging reports
	// the new version, and the pod dies before the suite runs.
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	s.gl.merge("Promote v0.1.0 to staging")
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseStagingUp})
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	suiteCallsBeforeRestart := s.suite.Calls // a fresh fake, but keep the shape explicit

	// Restart: fresh promoter, same state file, same fakes.
	s.reload()
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}

	// The tests ran (never skipped), exactly once.
	if s.suite.Calls != suiteCallsBeforeRestart+1 {
		t.Fatalf("suite must run after restart, ran %d times", s.suite.Calls)
	}
	// The staging MR was found by title, not created again.
	stagingMRs := 0
	for _, title := range s.gl.titles() {
		if title == "Promote v0.1.0 to staging" {
			stagingMRs++
		}
	}
	if stagingMRs != 1 {
		t.Fatalf("staging MR must exist exactly once, have %v", s.gl.titles())
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("want done after restart, got %q (note %q)", ph, s.state.Get("v0.1.0").Note)
	}

	// A second restart must not promote twice.
	prodMRs := 0
	for _, title := range s.gl.titles() {
		if title == "Promote v0.1.0 to production" {
			prodMRs++
		}
	}
	if prodMRs != 1 {
		t.Fatalf("production MR must exist exactly once, have %v", s.gl.titles())
	}
	s.reload()
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.suite.Calls != suiteCallsBeforeRestart+1 {
		t.Fatal("a done release must not re-run the suite")
	}
	for _, title := range s.gl.titles() {
		if strings.HasPrefix(title, "Promote v0.1.0 to") {
			if s.gl.mrByTitle(title) == nil {
				t.Fatal("impossible")
			}
		}
	}
}

func TestTwoReleasesCloseTogether(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("v0.1.0 want done, got %q", ph)
	}

	// v0.1.1 lands while the promoter is idle between ticks.
	s.gh.set("v0.1.1", fakeCommitSha2)
	s.staging.set("0.1.1")
	s.prod.set("0.1.1")
	s.gl.MergeTitles = append(s.gl.MergeTitles, "Promote v0.1.1 to staging", "Promote v0.1.1 to production")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.1"); ph != PhaseDone {
		t.Fatalf("v0.1.1 want done, got %q (note %q)", ph, s.state.Get("v0.1.1").Note)
	}
	// Each release has exactly one staging and one production MR.
	for _, tag := range []string{"v0.1.0", "v0.1.1"} {
		for _, target := range []string{"staging", "production"} {
			n := 0
			for _, title := range s.gl.titles() {
				if title == "Promote "+tag+" to "+target {
					n++
				}
			}
			if n != 1 {
				t.Fatalf("%s %s MR: want exactly 1, have %v", tag, target, s.gl.titles())
			}
		}
	}
	// The suite ran against each release.
	if s.suite.Calls != 2 {
		t.Fatalf("suite must run per release, ran %d times", s.suite.Calls)
	}
}

func TestConfigHoldBlocksProduction(t *testing.T) {
	s := newStack(t, "v0.1.0", func(c *Config) { c.HoldProduction = true })
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseProdHold {
		t.Fatalf("want prod_hold behind the config hold, got %q", ph)
	}
	if s.gl.mrByTitle("Promote v0.1.0 to production") != nil {
		t.Fatal("the config hold must keep production untouched")
	}
}

// --- the pre-promotion gate ---

func TestTagCommitNotOnMainStops(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gh.CompareStatus = "diverged"
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	st := s.state.Get("v0.1.0")
	if st.Phase != PhaseStopped || !strings.Contains(st.Note, "not on main") {
		t.Fatalf("want stopped for off-main tag, got %+v", st)
	}
	if len(s.gl.titles()) != 0 {
		t.Fatalf("an off-main tag must not open any MR, have %v", s.gl.titles())
	}
}

func TestChecksNotGreenOnTagStop(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gh.setChecks(t, "failure", "functional-tests-k8s")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	st := s.state.Get("v0.1.0")
	if st.Phase != PhaseStopped || !strings.Contains(st.Note, "not green") {
		t.Fatalf("want stopped on red checks, got %+v", st)
	}
	if len(s.gl.titles()) != 0 {
		t.Fatalf("red checks must not open any MR, have %v", s.gl.titles())
	}
}

func TestAnnotatedTagResolvesToCommit(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gh.TagObjectType = "tag" // the ref points at a tag object, not a commit
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("annotated tag must resolve to its commit, got %q (note %q)",
			ph, s.state.Get("v0.1.0").Note)
	}
}

// --- the GitLab deploy-file bump ---

func TestBumpDeployFileWholeFile(t *testing.T) {
	// The whole edited file is compared against a literal: the key names
	// must survive the edit (an early version wrote indent plus value and
	// dropped "BRIDGE_IMAGE_TAG:"), and a second resourceTemplate that
	// references the same namespace must stay untouched.
	out, err := BumpDeployFile(deployFileSample, "pulp-stage.a.yml", "v0.2.3", fakeCommitSha)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.ReplaceAll(deployFileStagingBumped, "0.1.0", "0.2.3")
	want = strings.ReplaceAll(want, "v0.1.0", "v0.2.3")
	if out != want {
		t.Fatalf("bump mismatch\n--- want ---\n%s\n--- got ---\n%s", want, out)
	}
}

func TestBumpDeployFileBadLayoutFails(t *testing.T) {
	if _, err := BumpDeployFile("ref: main\n", "pulp-stage.a.yml", "v0.2.3", fakeCommitSha); err == nil {
		t.Fatal("a deploy file without the expected edits must fail loudly")
	}
	// A target block without all four editable lines fails instead of
	// silently promoting with half the images bumped.
	broken := strings.Replace(deployFileSample, `      BRIDGE_IMAGE_TAG: "0.0.9"`, `      OTHER: "x"`, 1)
	if _, err := BumpDeployFile(broken, "pulp-stage.a.yml", "v0.2.3", fakeCommitSha); err == nil {
		t.Fatal("a target missing one of the four lines must fail loudly")
	}
}

// --- state file behavior ---

func TestStateSaveAtomicAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st, _ := LoadState(path)
	st.Set("v1.0.0", ReleaseState{Phase: PhaseDone})
	if err := st.Save(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}
	again, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Get("v1.0.0").Phase != PhaseDone {
		t.Fatalf("state did not round-trip: %+v", again)
	}
	if err := again.Save(filepath.Join(t.TempDir(), "missing", "state.json")); err != nil {
		t.Fatalf("save must create the directory: %v", err)
	}
}

func TestStateFormatExample(t *testing.T) {
	// The state file's shape is what a person debugging a stuck promoter
	// reads first; keep it readable.
	st, _ := LoadState(filepath.Join(t.TempDir(), "state.json"))
	st.Set("v0.1.0", ReleaseState{Phase: PhaseStopped, Note: "staging tests failed"})
	st.ProductionHold = true
	st.HoldTag = "v0.1.0"
	path := filepath.Join(t.TempDir(), "state.json")
	if err := st.Save(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"stopped", "staging tests failed", "production_hold", "hold_tag"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("state file missing %q:\n%s", want, data)
		}
	}
	fmt.Println(string(data))
}

// --- the review findings ---

func TestSuiteGetsBaseURLNotHealthURL(t *testing.T) {
	// The suite's contract is an install base URL: it appends /api/v1/health
	// itself. The health poller keeps the full endpoint from the same key.
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(s.suite.TargetURLs) == 0 {
		t.Fatal("suite never ran")
	}
	if got, want := s.suite.TargetURLs[0], strings.TrimSuffix(s.cfg.StagingHealthURL, "/api/v1/health"); got != want {
		t.Fatalf("suite got %q, want the base URL %q", got, want)
	}
	// The real promotion passes the deploy epoch so the suite's
	// schedule-survival check judges slots against this deploy; the
	// rehearsal branch passes a zero time and the check skips.
	if s.suite.DeployedAts[0].IsZero() {
		t.Fatal("a real promotion must pass the deploy epoch")
	}
}

func TestDeployEpochSurvivesRestartBetweenStagingUpAndSuite(t *testing.T) {
	// The deploy epoch is recorded the first time staging is seen up on a
	// tag. A promoter restart between "staging up" and the suite must
	// reuse it: a fresh now would move the epoch later, forgive the
	// deploy's own slots, and point the crossing check at a run that
	// never crossed the deploy.
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	epoch := time.Unix(1798450000, 0).UTC()
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseStagingUp, DeployedAt: epoch})
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	// The restart: the promoter comes back from the same state file.
	s.reload()
	s.staging.set("0.1.0")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(s.suite.DeployedAts) != 1 {
		t.Fatal("suite never ran")
	}
	if !s.suite.DeployedAts[0].Equal(epoch) {
		t.Fatalf("the suite must judge against the recorded epoch %v, got %v",
			epoch, s.suite.DeployedAts[0])
	}
}

func TestHeldReleaseDoesNotRerunSuiteEveryTick(t *testing.T) {
	// A release waiting behind a hold must not hammer staging: the suite
	// ran once for it and stays run.
	s := newStack(t, "v0.1.0", func(c *Config) { c.HoldProduction = true })
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseProdHold {
		t.Fatalf("want prod_hold, got %q", ph)
	}
	if s.suite.Calls != 1 {
		t.Fatalf("suite ran %d times, want 1", s.suite.Calls)
	}
	for i := 0; i < 3; i++ {
		s.reload()
		if err := s.p.Tick(); err != nil {
			t.Fatal(err)
		}
	}
	if s.suite.Calls != 1 {
		t.Fatalf("held release re-ran the suite: %d calls", s.suite.Calls)
	}
}

func TestGreenReleaseNotOrphanedByNewerOne(t *testing.T) {
	// v0.1.0 is green on staging and waiting on production when v0.1.1
	// lands: v0.1.0 is finished first, never lost.
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	s.gh.Releases = []Release{{Tag: "v0.1.0", Sha: fakeCommitSha}, {Tag: "v0.1.1", Sha: fakeCommitSha2}}
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseProdPending})
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	s.reload()
	// v0.1.0's staging MR is merged and staging already runs it.
	s.gl.merge("Promote v0.1.0 to staging")
	s.staging.set("0.1.0")

	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("v0.1.0 must be finished first, got %q (note %q)",
			ph, s.state.Get("v0.1.0").Note)
	}
	if s.gl.mrByTitle("Promote v0.1.1 to staging") != nil {
		t.Fatal("v0.1.1 must wait its turn")
	}
}

func TestWakeIsRetriedUntilItPosts(t *testing.T) {
	// The status post fails at the moment of the stop: the wake stays owed
	// in the state file and is posted on a later tick, not lost.
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	s.suite.Err = errors.New("health check failed")
	s.gh.FailStatuses = 99 // every post fails while the release stops
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseStopped {
		t.Fatalf("want stopped, got %q", ph)
	}
	if s.state.WakeOwed == nil {
		t.Fatal("wake must stay owed while the post fails")
	}
	// A restart with GitHub healthy again posts it and clears the debt.
	s.gh.FailStatuses = 0
	s.reload()
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.state.WakeOwed != nil {
		t.Fatal("wake must be cleared once posted")
	}
	found := false
	for _, st := range s.gh.statuses() {
		if strings.HasPrefix(st, "alcove-promoter/wake failure PROMOTER stopped: suite_failed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no wake status posted; got %v", s.gh.statuses())
	}
}

func TestOnMainIsAheadNotBehind(t *testing.T) {
	// compare sha...main answers "ahead" for a commit main has moved past
	// and "behind" for an unmerged head: only ahead and identical count as
	// on main.
	s := newStack(t, "v0.1.0", nil)
	s.gh.CompareStatus = "ahead"
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("an on-main commit behind the head must promote, got %q (note %q)",
			ph, s.state.Get("v0.1.0").Note)
	}

	s = newStack(t, "v0.1.0", nil)
	s.gh.CompareStatus = "behind"
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	st := s.state.Get("v0.1.0")
	if st.Phase != PhaseStopped || !strings.HasPrefix(st.Note, "not_on_main") {
		t.Fatalf("an unmerged head must be refused, got %+v", st)
	}
}

func TestWaitsForReleaseRunSuccess(t *testing.T) {
	// The release page appears before the images are built: a failed or
	// missing release workflow run stops the release before any MR opens.
	s := newStack(t, "v0.1.0", nil)
	s.gh.ReleaseRunStatus = "completed"
	s.gh.ReleaseRunConclusion = "failure"
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	st := s.state.Get("v0.1.0")
	if st.Phase != PhaseStopped || !strings.HasPrefix(st.Note, "release_run_not_done") {
		t.Fatalf("want stopped on a failed release run, got %+v", st)
	}
	if len(s.gl.titles()) != 0 {
		t.Fatalf("no MR may open before the images are built, have %v", s.gl.titles())
	}
}

func TestTransientCheckFailuresAreTolerated(t *testing.T) {
	// A blip in the GitHub API must not stop the release for good.
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	s.gh.FailChecks = 3
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("transient check failures must be retried, got %q (note %q)",
			ph, s.state.Get("v0.1.0").Note)
	}
}

func TestUnholdLineMustNameNewerRelease(t *testing.T) {
	// The unhold line names the green release, but the hold sits on
	// something newer: the hold stays.
	s := holdStack(t)
	s.state.HoldTag = "v0.2.0" // a hold recorded on a newer release
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	s.cfg.UnholdProduction = "v0.1.1"
	s.reload()
	releaseGreenOnStaging(t, s)
	if !s.state.ProductionHold {
		t.Fatal("an unhold line naming a release older than the broken one must not lift the hold")
	}
	if ph := s.phase("v0.1.1"); ph != PhaseProdHold {
		t.Fatalf("want v0.1.1 waiting on hold, got %q", ph)
	}
}

func TestUnholdLineWorksOnce(t *testing.T) {
	// After a line has lifted a hold, the same line is ignored until it is
	// removed from the config, even if it names the current release.
	s := holdStack(t)
	s.state.UnholdConsumed = "v0.1.1" // the line already did its one job
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	s.cfg.UnholdProduction = "v0.1.1"
	s.reload()
	releaseGreenOnStaging(t, s)
	if !s.state.ProductionHold {
		t.Fatal("a used unhold line must not lift a later hold")
	}
}

func TestRestartBetweenCreateAndLGTMReposts(t *testing.T) {
	// The MR exists with no /lgtm yet — exactly the state a restart
	// between the create and the note leaves. The promoter finds it,
	// verifies it, and posts the missing note.
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	s.gl.MRs = []*glMR{{
		IID: 1, Title: "Promote v0.1.0 to staging", State: "merged",
		SourceBranch: "alcove-v0.1.0-staging", Author: "bot",
		Files: []string{"data/deploy.yml"},
	}}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	mr := s.gl.mrByTitle("Promote v0.1.0 to staging")
	if len(mr.Notes) != 1 || mr.Notes[0] != "/lgtm" {
		t.Fatalf("missing /lgtm must be posted exactly once, have %v", mr.Notes)
	}
}

func TestForeignMRFoundByTitleIsRejected(t *testing.T) {
	// A merge request with the promoter's title but a different author is
	// not trusted.
	s := newStack(t, "v0.1.0", nil)
	s.gl.MRs = []*glMR{{
		IID: 1, Title: "Promote v0.1.0 to staging", State: "opened",
		SourceBranch: "alcove-v0.1.0-staging", Author: "someone-else",
		Files: []string{"data/deploy.yml"},
	}}
	err := s.p.Tick()
	if err == nil || !strings.Contains(err.Error(), "authored by") {
		t.Fatalf("a foreign MR must be rejected, got err %v", err)
	}
	if ph := s.phase("v0.1.0"); ph == PhaseStopped {
		t.Fatal("a bookkeeping error must not stop the release for good")
	}
}

func TestRehearsePassesAfterRealPromotion(t *testing.T) {
	// A rehearsal of an already-promoted release reads everything real and
	// performs no write: no statuses, no MRs, no change to the state file.
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	statusesBefore := len(s.gh.statuses())
	mrsBefore := len(s.gl.titles())
	stateBefore, _ := LoadState(s.cfg.StateFile)

	s.p.GH.DryRun = true
	s.p.GL.DryRun = true
	var logs []string
	collect := func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	s.p.Logf = collect
	s.p.GH.Logf = collect
	s.p.GL.Logf = collect
	if err := s.p.Rehearse(); err != nil {
		t.Fatalf("rehearsal of a promoted release must pass: %v", err)
	}
	if len(s.gh.statuses()) != statusesBefore {
		t.Fatal("rehearsal posted a status")
	}
	if len(s.gl.titles()) != mrsBefore {
		t.Fatal("rehearsal opened or merged an MR")
	}
	after, _ := LoadState(s.cfg.StateFile)
	if after.Get("v0.1.0").Phase != stateBefore.Get("v0.1.0").Phase {
		t.Fatal("rehearsal changed the real state file")
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "DRY:") {
		t.Fatalf("rehearsal must print each write it would make:\n%s", joined)
	}
	if _, err := os.Stat(s.cfg.StateFile + ".rehearse"); !os.IsNotExist(err) {
		t.Fatal("rehearsal left its scratch state behind")
	}
}

// The review-round tests from Brian's Claude, kept under the BC_ names so the
// fault each one pins stays findable: a second release after a first one
// shipped, a first start that must not downgrade staging, an older held
// release never shipping after a newer one, a wake posted on the tag's real
// commit, a rehearsal on an unpromoted release, and a rehearsal that picks
// the newest release, not the first in the list.

func both(s *stack, tags ...string) {
	s.gh.mu.Lock()
	s.gh.Releases = nil
	for _, t := range tags {
		s.gh.Releases = append(s.gh.Releases, Release{Tag: t, Sha: fakeCommitSha})
	}
	s.gh.mu.Unlock()
}

func mergeAll(s *stack, tags ...string) {
	for _, t := range tags {
		s.gl.MergeTitles = append(s.gl.MergeTitles, "Promote "+t+" to staging", "Promote "+t+" to production")
	}
}

func TestBC_A_SecondRelease(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	mergeAll(s, "v0.1.0", "v0.1.1")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	// The deploy file after the first promotion pins the tag, not main: the
	// second release must bump whatever ref it finds.
	r, err := BumpDeployFile(deployFileStagingBumped, "pulp-stage.b.yml", "v0.1.0", fakeCommitSha)
	if err != nil {
		t.Fatal(err)
	}
	s.gl.RawFile = r
	both(s, "v0.1.1", "v0.1.0")
	s.staging.set("0.1.1")
	s.prod.set("0.1.1")
	err = s.p.Tick()
	if s.phase("v0.1.1") != PhaseDone {
		t.Fatalf("second release: err=%v phase=%q note=%q wakes=%v", err, s.phase("v0.1.1"), s.state.Get("v0.1.1").Note, s.state.WakeOwed)
	}
}

func TestBC_B_FirstStartDowngrade(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	both(s, "v0.1.1", "v0.1.0")
	mergeAll(s, "v0.1.0", "v0.1.1")
	s.p.Tick()
	if s.gl.mrByTitle("Promote v0.1.0 to staging") != nil {
		t.Fatalf("staging already on v0.1.1, promoter opened %v", s.gl.titles())
	}
	if ph := s.phase("v0.1.0"); ph != PhaseSuperseded {
		t.Fatalf("v0.1.0 phase %q, want superseded", ph)
	}
}

func TestBC_C_OldHeldAfterNewer(t *testing.T) {
	s := newStack(t, "v0.1.0", func(c *Config) { c.HoldProduction = true })
	mergeAll(s, "v0.1.0", "v0.1.1")
	s.p.Tick()
	both(s, "v0.1.1", "v0.1.0")
	s.staging.set("0.1.1")
	s.p.Tick()
	s.p.Cfg.HoldProduction = false
	s.prod.set("0.1.1")
	s.p.Tick()
	a := s.phase("v0.1.1")
	s.p.Tick()
	if s.gl.mrByTitle("Promote v0.1.0 to production") != nil {
		t.Fatalf("v0.1.1 is %q in production, then promoter opened: %v", a, s.gl.titles())
	}
}

func TestBC_E_WakeSha(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gh.mu.Lock()
	s.gh.Releases = []Release{{Tag: "v0.1.0", Sha: "main"}}
	s.gh.mu.Unlock()
	mergeAll(s, "v0.1.0")
	s.prod.setUnhealthy()
	s.p.Tick()
	if w := s.state.WakeOwed; len(w) > 0 {
		t.Fatalf("wake never posted, sha=%q", w[0].Sha)
	}
	// The wake must name the tag's real commit, not the literal string the
	// release page carries in target_commitish.
	var found bool
	for _, sha := range s.gh.wakeSHAs() {
		if sha == fakeCommitSha {
			found = true
		}
	}
	if !found {
		t.Fatalf("wake posted on %v, want the tag's real commit %s", s.gh.wakeSHAs(), fakeCommitSha)
	}
}

func TestBC_F_RehearseUnpromoted(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	if err := s.p.Rehearse(); err != nil {
		t.Fatal(err)
	}
}

func TestBC_G_RehearseNewest(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	both(s, "v0.0.9", "v0.1.0")
	var l []string
	s.p.Logf = func(f string, a ...any) { l = append(l, fmt.Sprintf(f, a...)) }
	s.p.Rehearse()
	if len(l) == 0 || !strings.Contains(l[0], "v0.1.0") {
		t.Fatalf("%v", l[:1])
	}
}

// The round-5 tests: a first start that must not grind through old
// releases, a health endpoint that cannot be read, a rehearsal under the
// first-deploy hold, an already-pinned target, open merge requests closed
// when a release is superseded, slow steps that keep the release, and
// start_after fencing off history.

func seedMR(s *stack, iid int, title, branch, state string) {
	s.gl.mu.Lock()
	s.gl.MRs = append(s.gl.MRs, &glMR{
		IID: iid, Title: title, State: state, SourceBranch: branch,
		Author: "bot", Files: []string{"data/deploy.yml"},
	})
	s.gl.mu.Unlock()
}

func TestBC2_FirstStartOldRelease(t *testing.T) {
	// v0.1.0 predates the functional checks; staging already runs v0.1.1.
	s := newStack(t, "v0.1.1", nil)
	both(s, "v0.1.1", "v0.1.0")
	mergeAll(s, "v0.1.0", "v0.1.1")
	s.gh.mu.Lock()
	s.gh.Checks = s.gh.Checks[:1]
	s.gh.mu.Unlock()
	s.p.Tick()
	if st := s.state.Get("v0.1.0"); st.Phase != PhaseSuperseded {
		t.Fatalf("%+v statuses=%v", st, s.gh.statuses())
	}
}

func TestBC2_HealthDown(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	both(s, "v0.1.1", "v0.1.0")
	// The deploy file says staging runs 0.1.1 (the file is the source of
	// truth); health is down, which must not block the fix.
	s.gl.mu.Lock()
	s.gl.RawFile = strings.Replace(deployFileStagingBumped, "0.1.0", "0.1.1", -1)
	s.gl.mu.Unlock()
	s.staging.mu.Lock()
	s.staging.Code = 503
	s.staging.mu.Unlock()
	s.p.Tick()
	// v0.1.0 is superseded by the deploy file, not by unreadable health.
	if ph := s.phase("v0.1.0"); ph != PhaseSuperseded {
		t.Fatalf("expected the deploy file to supersede v0.1.0, got %q", ph)
	}
	s.p.Tick()
	// The fix is already pinned by the deploy file and staging stayed
	// unreadable for the whole timeout after the merge: that is the
	// release's own result now, so it stops and the wake fires.
	if st := s.state.Get("v0.1.1"); st.Phase != PhaseStopped || !strings.HasPrefix(st.Note, "staging_never_up") {
		t.Fatalf("expected staging_never_up, got %+v", st)
	}
}

func TestBC2_RehearseWithHoldConfig(t *testing.T) {
	s := newStack(t, "v0.1.0", func(c *Config) { c.HoldProduction = true })
	if err := s.p.Rehearse(); err != nil {
		t.Fatal(err)
	}
}

func TestBC2_AlreadyPinned(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	mergeAll(s, "v0.1.0")
	s.gl.RawFile = deployFileStagingBumped
	s.p.Tick()
	if s.gl.mrByTitle("Promote v0.1.0 to staging") != nil {
		t.Fatal("opened an MR with an empty diff")
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("an already-pinned target must still finish, got %q (note %q)",
			ph, s.state.Get("v0.1.0").Note)
	}
}

func TestBC2_FoundMRStagingDowngradeClosed(t *testing.T) {
	// v0.1.0 sits in staging_mr with its MR open; staging already runs
	// v0.1.1. One tick: superseded, and the open MR is closed, because it
	// carries /lgtm and the merge bot could land it.
	s := newStack(t, "v0.1.1", nil)
	both(s, "v0.1.1", "v0.1.0")
	seedMR(s, 1, "Promote v0.1.0 to staging", "alcove-v0.1.0-staging", "opened")
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseStagingMR})
	s.state.Save(s.cfg.StateFile)
	s.reload()
	s.p.Tick()
	if ph := s.phase("v0.1.0"); ph != PhaseSuperseded {
		t.Fatalf("want superseded, got %q (note %q)", ph, s.state.Get("v0.1.0").Note)
	}
	mr := s.gl.mrByTitle("Promote v0.1.0 to staging")
	if mr == nil || mr.State != "closed" {
		t.Fatalf("the open staging MR must be closed, got %+v", mr)
	}
}

func TestBC2_FoundMRProductionDowngradeClosed(t *testing.T) {
	// Same rule on the found production MR: production already runs v0.1.1.
	s := newStack(t, "v0.1.1", nil)
	both(s, "v0.1.1", "v0.1.0")
	seedMR(s, 1, "Promote v0.1.0 to production", "alcove-v0.1.0-production", "opened")
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseProdPending})
	s.state.Save(s.cfg.StateFile)
	s.reload()
	s.p.Tick()
	if ph := s.phase("v0.1.0"); ph != PhaseSuperseded {
		t.Fatalf("want superseded, got %q (note %q)", ph, s.state.Get("v0.1.0").Note)
	}
	mr := s.gl.mrByTitle("Promote v0.1.0 to production")
	if mr == nil || mr.State != "closed" {
		t.Fatalf("the open production MR must be closed, got %+v", mr)
	}
}

func TestBC2_SlowMRKeepsRelease(t *testing.T) {
	// The merge bot never merges: after the timeout the release keeps its
	// place, one slow wake goes out, and no second wake follows.
	s := newStack(t, "v0.1.0", nil) // no MergeTitles: the MR stays open
	s.p.Tick()
	if ph := s.phase("v0.1.0"); ph == PhaseStopped || ph == PhaseSuperseded {
		t.Fatalf("a slow MR must not end the release, got %q", ph)
	}
	slow := 0
	for _, st := range s.gh.statuses() {
		if strings.Contains(st, "PROMOTER slow") {
			slow++
		}
	}
	if slow != 1 {
		t.Fatalf("want exactly one slow wake, got %d: %v", slow, s.gh.statuses())
	}
	s.p.Tick()
	slow = 0
	for _, st := range s.gh.statuses() {
		if strings.Contains(st, "PROMOTER slow") {
			slow++
		}
	}
	if slow != 1 {
		t.Fatalf("the slow wake must not repeat every tick, got %d", slow)
	}
}

func TestBC2_ClosedMRStops(t *testing.T) {
	// Someone closed the merge request: a decision, not a delay.
	s := newStack(t, "v0.1.0", nil)
	seedMR(s, 1, "Promote v0.1.0 to staging", "alcove-v0.1.0-staging", "closed")
	s.p.Tick()
	if ph := s.phase("v0.1.0"); ph != PhaseStopped {
		t.Fatalf("a closed MR must stop the release, got %q (note %q)",
			ph, s.state.Get("v0.1.0").Note)
	}
}

func TestBC2_SlowReleaseRunKeepsRelease(t *testing.T) {
	// The release run is still building: slow, not failed.
	s := newStack(t, "v0.1.0", nil)
	mergeAll(s, "v0.1.0")
	s.gh.mu.Lock()
	s.gh.ReleaseRunStatus = "in_progress"
	s.gh.mu.Unlock()
	s.p.Tick()
	if ph := s.phase("v0.1.0"); ph == PhaseStopped || ph == PhaseSuperseded {
		t.Fatalf("a slow release run must not end the release, got %q", ph)
	}
	slow := 0
	for _, st := range s.gh.statuses() {
		if strings.Contains(st, "PROMOTER slow") {
			slow++
		}
	}
	if slow != 1 {
		t.Fatalf("want exactly one slow wake, got %d: %v", slow, s.gh.statuses())
	}
}

func TestBC2_FailedReleaseRunStops(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	mergeAll(s, "v0.1.0")
	s.gh.mu.Lock()
	s.gh.ReleaseRunStatus = "completed"
	s.gh.ReleaseRunConclusion = "failure"
	s.gh.mu.Unlock()
	s.p.Tick()
	st := s.state.Get("v0.1.0")
	if st.Phase != PhaseStopped || !strings.HasPrefix(st.Note, "release_run_not_done") {
		t.Fatalf("a failed release run must stop the release, got %+v", st)
	}
}

func TestBC2_StartAfterIgnoresOlder(t *testing.T) {
	// Releases at or below start_after are ignored completely: no state,
	// no merge request, no wait.
	s := newStack(t, "v0.1.1", func(c *Config) { c.StartAfter = "v0.1.0" })
	both(s, "v0.1.1", "v0.1.0")
	mergeAll(s, "v0.1.0", "v0.1.1")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.1"); ph != PhaseDone {
		t.Fatalf("v0.1.1 must still promote, got %q", ph)
	}
	if st := s.state.Get("v0.1.0"); st.Phase != "" {
		t.Fatalf("v0.1.0 must be ignored completely, got %+v", st)
	}
	for _, title := range s.gl.titles() {
		if strings.Contains(title, "v0.1.0") {
			t.Fatalf("ignored release opened %q", title)
		}
	}
}

// --- Brian's Claude round 4 (BC3) ---

// An install that answers without a usable version is unreadable, not newer.
func TestBC3_EmptyVersionIsNotNewer(t *testing.T) {
	for _, ver := range []string{"", "dev"} {
		s := newStack(t, "v0.1.0", nil)
		s.staging.set(ver)
		s.p.Tick()
		if st := s.state.Get("v0.1.0"); st.Phase == PhaseSuperseded {
			t.Errorf("version %q: %+v", ver, st)
		}
	}
}

// Only the promoter's own merge requests may be closed.
func TestBC3_ForeignMRIsNotClosed(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.MRs = append(s.gl.MRs, &glMR{IID: 50, Title: "Promote v0.1.0 to staging", State: "opened",
		SourceBranch: "someone", Author: "person", Files: []string{"other.yml"}})
	s.staging.set("0.1.1")
	s.p.Tick()
	if mr := s.gl.mrByTitle("Promote v0.1.0 to staging"); mr.State != "opened" {
		t.Fatalf("closed another author's MR: %+v", mr)
	}
}

// A production hold must not leave an open /lgtm'd production MR behind.
func TestBC3_HoldLeavesNoOpenProductionMR(t *testing.T) {
	s := newStack(t, "v0.1.0", func(c *Config) { c.MRTimeout = c.MRPollInterval })
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	s.p.Tick()
	// The production deploy file no longer gives a usable version, so every
	// tick fails and the ten-failure rule holds production.
	s.gl.mu.Lock()
	s.gl.RawFile = strings.Replace(deployFileSample, "0.0.9", "dev", -1)
	s.gl.mu.Unlock()
	for i := 0; i < maxTickFailures; i++ {
		s.p.Tick()
	}
	if !s.state.ProductionHold {
		t.Fatalf("expected a hold: %+v", s.state)
	}
	if mr := s.gl.mrByTitle("Promote v0.1.0 to production"); mr != nil && mr.State == "opened" {
		t.Fatal("production is on hold, and its open /lgtm'd MR can still merge")
	}
}

// Public statuses carry reason codes only.
func TestBC3_SlowWakeHasNoDetail(t *testing.T) {
	s := newStack(t, "v0.1.0", func(c *Config) { c.MRTimeout = c.MRPollInterval })
	s.p.Tick()
	for _, st := range s.gh.statuses() {
		if strings.Contains(st, "merge request") {
			t.Fatalf("public status carries detail: %q", st)
		}
	}
}

// --- Brian's Claude round 5 (BC4) ---

// Staging is down because v0.1.0 broke it. The release that fixes it must
// still be promoted: the deploy file says what is deployed.
func TestBC4_BrokenStagingTakesTheFix(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	s.staging.mu.Lock()
	s.staging.Code = 503
	s.staging.mu.Unlock()
	s.p.Tick()
	if s.gl.mrByTitle("Promote v0.1.1 to staging") == nil {
		t.Fatalf("no staging MR for the fix: %+v", s.state.Get("v0.1.1"))
	}
}

// Same for production: the reviewed unhold line names the fix, production is
// down, and the fix must still go out.
func TestBC4_BrokenProductionTakesTheFix(t *testing.T) {
	s := newStack(t, "v0.1.1", func(c *Config) { c.UnholdProduction = "v0.1.1" })
	s.state.ProductionHold, s.state.HoldTag = true, "v0.1.0"
	s.gl.MergeTitles = []string{"Promote v0.1.1 to staging"}
	s.prod.mu.Lock()
	s.prod.Code = 503
	s.prod.mu.Unlock()
	s.p.Tick()
	if s.gl.mrByTitle("Promote v0.1.1 to production") == nil {
		t.Fatalf("no production MR for the fix: %+v", s.state.Get("v0.1.1"))
	}
}

// --- Brian's Claude round 6 (BC5) ---

// v0.1.0 is merged to staging and breaks it: health answers 503 from then
// on. v0.1.1 is the fix. The broken release must end, so that the fix gets
// its turn.
func TestBC5_ReleaseThatBreaksStagingDoesNotBlockItsFix(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	both(s, "v0.1.1", "v0.1.0")
	mergeAll(s, "v0.1.0", "v0.1.1")
	s.staging.mu.Lock()
	s.staging.Code = 503
	s.staging.mu.Unlock()
	s.p.Tick()
	s.gl.mu.Lock()
	s.gl.RawFile = deployFileStagingBumped
	s.gl.mu.Unlock()
	for i := 0; i < 3; i++ {
		s.p.Tick()
	}
	if s.gl.mrByTitle("Promote v0.1.1 to staging") == nil {
		t.Fatalf("the fix never got its turn: v0.1.0 is %+v, MRs %v", s.state.Get("v0.1.0"), s.gl.titles())
	}
}

// --- Brian's Claude round 7 (BC6): close before write ---

// release_run_slow on v0.1.0; v0.1.1 goes out in the same tick.
func TestBC6_ReleaseRunSlowTakeover(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	s.staging.set("0.0.9")
	both(s, "v0.1.1", "v0.1.0")
	mergeAll(s, "v0.1.0", "v0.1.1")
	s.gh.mu.Lock()
	s.gh.SlowRunTags = []string{"v0.1.0"}
	s.gh.mu.Unlock()
	s.p.Tick()
	if s.gl.mrByTitle("Promote v0.1.1 to staging") == nil {
		t.Fatalf("the fix never went out: v0.1.0 %+v MRs %v", s.state.Get("v0.1.0"), s.gl.titles())
	}
}

// staging_mr_slow on v0.1.0: its merge request is closed and the release
// superseded before v0.1.1's is created.
func TestBC6_StagingMRSlowTakeoverClosesFirst(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	s.staging.set("0.0.9")
	both(s, "v0.1.1", "v0.1.0")
	s.gl.MergeTitles = []string{"Promote v0.1.1 to staging"}
	s.p.Tick()
	old := s.gl.mrByTitle("Promote v0.1.0 to staging")
	if old == nil || old.State != "closed" {
		t.Fatalf("v0.1.0's staging MR not closed: %+v", old)
	}
	if st := s.state.Get("v0.1.0"); st.Phase != PhaseSuperseded {
		t.Fatalf("v0.1.0 not superseded: %+v", st)
	}
	fresh := s.gl.mrByTitle("Promote v0.1.1 to staging")
	if fresh == nil || fresh.IID <= old.IID {
		t.Fatalf("v0.1.1's staging MR not created after the close: %+v", fresh)
	}
}

// prod_mr_slow on v0.1.0: v0.1.1 goes through staging while v0.1.0's
// production merge request stays open, and it is closed right before
// v0.1.1 opens its own.
func TestBC6_ProdMRSlowTakeoverPerTarget(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	both(s, "v0.1.1", "v0.1.0")
	s.staging.set("0.1.0")
	s.prod.set("0.1.0")
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	s.p.Tick()
	prodOld := s.gl.mrByTitle("Promote v0.1.0 to production")
	if prodOld == nil || prodOld.State != "opened" {
		t.Fatalf("v0.1.0's production MR must stay open while v0.1.1 is still in staging: %+v", prodOld)
	}
	s.gl.merge("Promote v0.1.1 to staging")
	s.staging.set("0.1.1")
	s.p.Tick()
	if prodOld = s.gl.mrByTitle("Promote v0.1.0 to production"); prodOld.State != "closed" {
		t.Fatalf("v0.1.0's production MR must be closed right before v0.1.1's: %+v", prodOld)
	}
	if s.gl.mrByTitle("Promote v0.1.1 to production") == nil {
		t.Fatal("v0.1.1's production MR never created")
	}
}

// v0.1.0's production merge request merged during the hold (the hold only
// closes open ones), so the deploy file already carries it. v0.1.1 still
// writes: the takeover supersedes v0.1.0 whatever its merge request state,
// re-reads the file, and the edit starts from that fresh content.
func TestBC7_MergedOlderStillWritesFromFreshFile(t *testing.T) {
	s := newStack(t, "v0.1.1", func(c *Config) { c.UnholdProduction = "v0.1.1" })
	both(s, "v0.1.1", "v0.1.0")
	s.state.ProductionHold, s.state.HoldTag = true, "v0.1.0"
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseProdHold, Note: "prod_unhealthy"})
	seedMR(s, 1, "Promote v0.1.0 to production", "alcove-v0.1.0-production", "merged")
	// Upstream serves the file with v0.1.0's production merge already in it.
	s.gl.RawFile = deployFileProductionBumped
	s.gl.MergeTitles = []string{"Promote v0.1.1 to staging"}
	s.p.Tick()
	mr := s.gl.mrByTitle("Promote v0.1.1 to production")
	if mr == nil {
		t.Fatalf("the merged older merge request kept the fix out: v0.1.0 %+v v0.1.1 %+v",
			s.state.Get("v0.1.0"), s.state.Get("v0.1.1"))
	}
	if st := s.state.Get("v0.1.0"); st.Phase != PhaseSuperseded {
		t.Fatalf("v0.1.0 not superseded: %+v", st)
	}
	want, err := BumpDeployFile(deployFileProductionBumped, "pulp-stage.b.yml", "v0.1.1", fakeCommitSha)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.gl.FileContents["alcove-v0.1.1-production"]; got != want {
		t.Fatalf("the edit did not start from the fresh file:\n got: %s\nwant: %s", got, want)
	}
}

// The close fails: nothing is written in that tick, and the takeover
// retries on the next one.
func TestBC6_TakeoverCloseFailureWritesNothing(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	s.staging.set("0.0.9")
	both(s, "v0.1.1", "v0.1.0")
	s.gl.mu.Lock()
	s.gl.FailCloses = 1
	s.gl.mu.Unlock()
	s.p.Tick()
	if mr := s.gl.mrByTitle("Promote v0.1.1 to staging"); mr != nil {
		t.Fatalf("the close failed, so nothing should be written: %+v", mr)
	}
	if mr := s.gl.mrByTitle("Promote v0.1.0 to staging"); mr == nil || mr.State != "opened" {
		t.Fatalf("v0.1.0's staging MR must stay open: %+v", mr)
	}
	s.p.Tick()
	if s.gl.mrByTitle("Promote v0.1.1 to staging") == nil {
		t.Fatal("the takeover never retried")
	}
}

// v0.1.1 has a failed release run: v0.1.0 keeps its place and its merge
// request, because the takeover happens only at the write.
func TestBC6_BrokenNewerKeepsOlder(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	s.staging.set("0.0.9")
	both(s, "v0.1.1", "v0.1.0")
	s.gh.mu.Lock()
	s.gh.FailedRunTags = []string{"v0.1.1"}
	s.gh.mu.Unlock()
	s.p.Tick()
	st := s.state.Get("v0.1.0")
	if st.Phase == PhaseSuperseded || st.Phase == PhaseStopped {
		t.Fatalf("v0.1.0 ended: %+v", st)
	}
	mr := s.gl.mrByTitle("Promote v0.1.0 to staging")
	if mr == nil || mr.State != "opened" {
		t.Fatalf("v0.1.0's staging MR: %+v", mr)
	}
	if s.state.Get("v0.1.1").Phase != PhaseStopped {
		t.Fatalf("v0.1.1 should have stopped on its failed release run: %+v", s.state.Get("v0.1.1"))
	}
}

// --- Brian's Claude round 7, take two (BC7): close first, then read, then write ---

// v0.1.0 was merged to production and broke it, so production is on hold.
// v0.1.1 is the fix and the reviewed unhold line names it. The merged
// production merge request of v0.1.0 must not keep the fix out.
func TestBC7_BrokenMergedProductionTakesTheFix(t *testing.T) {
	s := newStack(t, "v0.1.1", func(c *Config) { c.UnholdProduction = "v0.1.1" })
	both(s, "v0.1.1", "v0.1.0")
	s.state.ProductionHold, s.state.HoldTag = true, "v0.1.0"
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseProdHold, Note: "prod_unhealthy"})
	seedMR(s, 1, "Promote v0.1.0 to production", "alcove-v0.1.0-production", "merged")
	s.gl.MergeTitles = []string{"Promote v0.1.1 to staging"}
	s.prod.mu.Lock()
	s.prod.Code = 503
	s.prod.mu.Unlock()
	for i := 0; i < 3; i++ {
		s.p.Tick()
	}
	if s.gl.mrByTitle("Promote v0.1.1 to production") == nil {
		t.Fatalf("the fix never reached production: hold=%v/%q consumed=%q v0.1.0=%+v v0.1.1=%+v",
			s.state.ProductionHold, s.state.HoldTag, s.state.UnholdConsumed, s.state.Get("v0.1.0"), s.state.Get("v0.1.1"))
	}
}

// v0.1.0 stopped, but closing its staging merge request failed and is still
// owed. That merge request is open and carries /lgtm, so v0.1.1 must not
// write until it is closed.
func TestBC7_OwedCloseBlocksTheWrite(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	s.staging.set("0.0.9")
	both(s, "v0.1.1", "v0.1.0")
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseStopped})
	s.state.CloseOwed = []string{"v0.1.0:staging"}
	seedMR(s, 1, "Promote v0.1.0 to staging", "alcove-v0.1.0-staging", "opened")
	s.gl.mu.Lock()
	s.gl.FailCloses = 100
	s.gl.mu.Unlock()
	s.p.Tick()
	if mr := s.gl.mrByTitle("Promote v0.1.1 to staging"); mr != nil {
		t.Fatalf("wrote !%d while v0.1.0's merge request is still open", mr.IID)
	}
}

// Releases at or below start_after are ignored completely, their old merge
// requests included.
func TestBC7_TakeoverIgnoresStartAfter(t *testing.T) {
	s := newStack(t, "v0.1.1", func(c *Config) { c.StartAfter = "v0.1.0" })
	s.staging.set("0.0.9")
	both(s, "v0.1.1", "v0.1.0")
	seedMR(s, 1, "Promote v0.1.0 to staging", "alcove-v0.1.0-staging", "merged")
	s.p.Tick()
	s.p.Tick()
	if s.gl.mrByTitle("Promote v0.1.1 to staging") == nil {
		t.Fatalf("an ignored release blocks v0.1.1: %+v", s.state.Get("v0.1.1"))
	}
}

// v0.1.0 broke production and its merge request was closed for the hold.
// v0.1.1 is allowed out, but its production merge request is slow to merge.
// The promoter must not go back to v0.1.0 and reopen the broken one.
func TestBC7_SlowFixDoesNotReviveTheBrokenRelease(t *testing.T) {
	s := newStack(t, "v0.1.1", func(c *Config) { c.UnholdProduction = "v0.1.1" })
	both(s, "v0.1.1", "v0.1.0")
	s.state.ProductionHold, s.state.HoldTag = true, "v0.1.0"
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseProdHold, HoldClosedMR: 1})
	seedMR(s, 1, "Promote v0.1.0 to production", "alcove-v0.1.0-production", "closed")
	s.prod.set("0.0.9")
	s.gl.MergeTitles = []string{"Promote v0.1.1 to staging"}
	for i := 0; i < 3; i++ {
		s.p.Tick()
		if mr := s.gl.mrByTitle("Promote v0.1.0 to production"); mr.State != "closed" {
			t.Fatalf("tick %d: the broken release came back: %+v", i, mr)
		}
	}
	if mr := s.gl.mrByTitle("Promote v0.1.0 to production"); mr.State != "closed" {
		t.Fatalf("the broken release came back: %+v, state %+v", mr, s.state.Get("v0.1.0"))
	}
	if mr := s.gl.mrByTitle("Promote v0.1.1 to production"); mr == nil || mr.State != "opened" {
		t.Fatalf("the fix is not waiting to merge: %+v", mr)
	}
}

// cos-rh's break case: v0.1.0 is past staging (production pending, its
// production merge request open with /lgtm) and v0.1.1 takes over staging.
// A staging write must not supersede it or touch its production merge
// request; only v0.1.1's own production write may.
func TestBC7_StagingWriteDoesNotTouchPastStaging(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	s.staging.set("0.0.9")
	s.prod.set("0.0.9")
	both(s, "v0.1.1", "v0.1.0")
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseProdPending})
	seedMR(s, 1, "Promote v0.1.0 to production", "alcove-v0.1.0-production", "opened")
	s.p.Tick()
	if s.gl.mrByTitle("Promote v0.1.1 to staging") == nil {
		t.Fatalf("the staging write never happened: v0.1.0 %+v v0.1.1 %+v",
			s.state.Get("v0.1.0"), s.state.Get("v0.1.1"))
	}
	if st := s.state.Get("v0.1.0"); st.Phase != PhaseProdPending {
		t.Fatalf("a staging write superseded an older release past staging: %+v", st)
	}
	if mr := s.gl.mrByTitle("Promote v0.1.0 to production"); mr == nil || mr.State != "opened" {
		t.Fatalf("v0.1.0's production merge request must stay open: %+v", mr)
	}
}

// --- Brian's Claude round 8 follow-ups (BC8) ---

// A merge lands on the upstream branch between the pinned sha and the
// commit: the deploy file is read at the pinned sha and the branch is cut
// from the same one, so the edit starts from the content that sha holds.
// The merge request may conflict with the newer merge; it can never undo it.
func TestBC8_WriteBranchStartsFromThePinnedSHA(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	s.staging.set("0.0.9")
	s.gl.mu.Lock()
	s.gl.RawFiles = map[string]string{
		// The branch has moved on: someone merged a promotion to 0.1.1.
		"master": strings.ReplaceAll(deployFileSample, "0.0.9", "0.1.1"),
		// The pinned sha still holds what the promoter read to edit.
		"upsha": deployFileSample,
	}
	s.gl.mu.Unlock()
	s.p.Tick()
	want, err := BumpDeployFile(deployFileSample, "pulp-stage.a.yml", "v0.1.1", fakeCommitSha)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.gl.FileContents["alcove-v0.1.1-staging"]; got != want {
		t.Fatalf("the edit did not start from the pinned sha's content:\n got: %s\nwant: %s", got, want)
	}
}

// Health never answered at all after the merge: the staging_never_up wake
// says so instead of hinting staging sat on some version.
func TestBC8_StagingNeverUpWakeNeverAnswered(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	mergeAll(s, "v0.1.1")
	s.staging.mu.Lock()
	s.staging.Code = 503
	s.staging.mu.Unlock()
	s.p.Tick()
	found := false
	for _, st := range s.gh.Statuses {
		if strings.Contains(st, "staging_never_up: health never answered") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the wake does not say health never answered: %q", s.gh.Statuses)
	}
}

// Health answered the whole time, but with a different version: the
// staging_never_up wake names the version it saw.
func TestBC8_StagingNeverUpWakeNamesTheVersion(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	mergeAll(s, "v0.1.1")
	s.staging.set("0.0.9")
	s.p.Tick()
	found := false
	for _, st := range s.gh.Statuses {
		if strings.Contains(st, "staging_never_up: staging stayed on 0.0.9") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the wake does not name the version it saw: %q", s.gh.Statuses)
	}
}

// The older merge request merges just as the takeover closes it: the pin
// is fetched after the close, so the sha the edit starts from — and the
// branch is cut from — already contains that merge.
func TestBC8_MergeDuringTakeoverIsInThePin(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	s.staging.set("0.0.9")
	both(s, "v0.1.1", "v0.1.0")
	seedMR(s, 1, "Promote v0.1.0 to staging", "alcove-v0.1.0-staging", "opened")
	s.gl.mu.Lock()
	s.gl.RawFiles = map[string]string{"master": deployFileSample}
	s.gl.OnClose = func(f *fakeGL, iid int) {
		// The merge of the older merge request lands right as it is
		// closed: the upstream head moves and the file at the new sha
		// carries it.
		f.HeadSha = "sha2"
		f.RawFiles["sha2"] = deployFileStagingBumped
	}
	s.gl.mu.Unlock()
	s.p.Tick()
	want, err := BumpDeployFile(deployFileStagingBumped, "pulp-stage.a.yml", "v0.1.1", fakeCommitSha)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.gl.FileContents["alcove-v0.1.1-staging"]; got != want {
		t.Fatalf("the edit did not start from the sha that contains the merge:\n got: %s\nwant: %s", got, want)
	}
	if st := s.state.Get("v0.1.0"); st.Phase != PhaseSuperseded {
		t.Fatalf("v0.1.0 not superseded: %+v", st)
	}
}

// Staging reports the right version but is not healthy: the wake says so
// instead of claiming staging "stayed on" the version it reached.
func TestBC8_StagingNeverUpWakeUnhealthy(t *testing.T) {
	s := newStack(t, "v0.1.1", nil)
	mergeAll(s, "v0.1.1")
	s.staging.setUnhealthy()
	s.p.Tick()
	found := false
	for _, st := range s.gh.Statuses {
		if strings.Contains(st, "staging_never_up: staging is unhealthy on 0.1.1") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the wake does not say staging is unhealthy on the version: %q", s.gh.Statuses)
	}
}

// --- the fork-lag fix: branch and commit in one call ---

// The fork lags months behind upstream, so the branch is cut from the
// upstream head the pin read, never from anything the fork holds. A
// leftover branch of an earlier try must not block the write: with no
// merge request open from it, the commit forces the branch onto the
// pinned sha and goes through.
func TestLeftoverBranchDoesNotBlockPromotion(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	branch := "alcove-v0.1.0-staging"
	s.gl.Branches[branch] = "stalesha"
	s.gl.FileContents[branch] = "stale content from an earlier try"
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.gl.Branches[branch] != s.gl.HeadSha {
		t.Fatalf("branch must be forced onto the pinned sha %s, got %q", s.gl.HeadSha, s.gl.Branches[branch])
	}
	if s.gl.FileContents[branch] == "stale content from an earlier try" {
		t.Fatal("the stale commit content must be replaced")
	}
	if len(s.gl.Forces) != 1 || !s.gl.Forces[0] {
		t.Fatalf("the write must force the leftover branch, got %v", s.gl.Forces)
	}
	if titles := s.gl.titles(); len(titles) != 1 || titles[0] != "Promote v0.1.0 to staging" {
		t.Fatalf("the merge request must be opened, got %v", titles)
	}
}

// A merge request that is open from the branch blocks the force, and real
// GitLab (checked with a live call) refuses a start on a branch that
// already exists when force is off: the commit does not silently land on
// top. The tick fails with GitLab's own message in the error, and the
// release stops with it after ten ticks instead of moving a live review's
// source.
func TestOpenMergeRequestBlocksForce(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	branch := "alcove-v0.1.0-staging"
	s.gl.MRs = []*glMR{{IID: 5, Title: "some other change", State: "opened",
		SourceBranch: branch, Author: "bot"}}
	s.gl.Branches[branch] = s.gl.HeadSha // an open MR means the branch exists
	err := s.p.Tick()
	if err == nil {
		t.Fatal("the unforced commit on the open merge request's branch must fail the tick")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("the tick error must carry GitLab's refusal, got %q", err.Error())
	}
	if len(s.gl.Forces) != 1 || s.gl.Forces[0] {
		t.Fatalf("the write must not force a branch with an open merge request, got %v", s.gl.Forces)
	}
	if titles := s.gl.titles(); len(titles) != 1 {
		t.Fatalf("no new merge request must be opened, got %v", titles)
	}
}

// The branch check asks GitLab to filter by source_branch, so it works
// however many other merge requests are open: an unfiltered first page of
// a hundred missed the one that mattered (121 open on the real upstream
// the day this was written).
func TestOpenMergeRequestCheckSurvivesManyOpenMRs(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	branch := "alcove-v0.1.0-staging"
	mrs := []*glMR{{IID: 1, Title: "some other change", State: "opened",
		SourceBranch: branch, Author: "bot"}}
	for i := 0; i < 120; i++ {
		mrs = append(mrs, &glMR{IID: 10 + i, Title: fmt.Sprintf("unrelated MR %d", i),
			State: "opened", SourceBranch: fmt.Sprintf("other-branch-%d", i), Author: "someone"})
	}
	s.gl.MRs = mrs
	s.gl.Branches[branch] = s.gl.HeadSha // an open MR means the branch exists
	err := s.p.Tick()
	if err == nil {
		t.Fatal("the unforced commit on the open merge request's branch must fail the tick")
	}
	if len(s.gl.Forces) != 1 || s.gl.Forces[0] {
		t.Fatalf("the branch check must find its merge request among 121 open ones, got forces %v", s.gl.Forces)
	}
}

// A commit error carries GitLab's own message, shortened, for the pod log:
// the 400 that names the refused ref is how the fork-lag bug was found.
func TestCommitErrorCarriesGitLabMessage(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	err := s.gl.client().commitBranch("some-branch", "data/deploy.yml", "x", "msg", "bogus", true)
	if err == nil {
		t.Fatal("a start sha the upstream does not have must be refused")
	}
	if !strings.Contains(err.Error(), "Invalid ref start_sha") {
		t.Fatalf("the error must carry GitLab's message, got %q", err.Error())
	}
}

// The fake GitLab refuses what the real one refuses: a branch cut from a
// ref the fork does not have, and a commit on a branch that does not exist
// without a start. Before this, the fake accepted both and hid the very
// failure that stopped v0.63.6.
func TestFakeGitLabRefusesWhatRealGitLabRefuses(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	post := func(path, body string) int {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(http.MethodPost, s.gl.srv.URL+path, rdr)
		req.Header.Set("PRIVATE-TOKEN", "t")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := s.gl.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// Branch from the upstream head: the fork does not have that commit.
	if code := post("/projects/7/repository/branches?branch=x&ref="+s.gl.HeadSha, ""); code != 400 {
		t.Fatalf("a ref the fork does not have must be refused, got HTTP %d", code)
	}
	// Commit on a branch that does not exist, with no start named.
	if code := post("/projects/7/repository/commits",
		`{"branch":"missing","actions":[{"action":"update","file_path":"x","content":"y"}]}`); code != 400 {
		t.Fatalf("a commit on a missing branch without a start must be refused, got HTTP %d", code)
	}
}

// --- the wake fix: owed by tag, resolved at the post ---

// Ten failed ticks before process gets anywhere: the wake that stops the
// release lands on the real commit, never on target_commitish ("main"),
// which GitHub refuses and which would be retried for ever.
func TestWakeLandsOnRealCommitAfterTickFailures(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.FailCommits = 99 // every fork commit fails; the tick cannot get past it
	for i := 0; i < 10; i++ {
		_ = s.p.Tick() // the failing tick returns its error; the streak is the point
	}
	if ph := s.phase("v0.1.0"); ph != PhaseStopped {
		t.Fatalf("want stopped after ten failed ticks, got %q", ph)
	}
	if shas := s.gh.wakeSHAs(); len(shas) == 0 || shas[0] != fakeCommitSha {
		t.Fatalf("the wake must land on the real commit %s, got %v", fakeCommitSha, shas)
	}
	found := false
	for _, st := range s.gh.statuses() {
		if strings.HasPrefix(st, "alcove-promoter/wake failure PROMOTER stopped: tick_failures") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no tick_failures wake posted; got %v", s.gh.statuses())
	}
}

// A tag that cannot be read when the release stops leaves the wake owed by
// tag; the commit is resolved at the post, so the wake goes out the moment
// the tag resolves and never carries a placeholder.
func TestWakeOwedByTagWhenTagCannotBeRead(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.FailCommits = 99
	s.gh.FailTagCommit = 21 // unresolvable through ten failing ticks and the first post
	for i := 0; i < 10; i++ {
		_ = s.p.Tick() // the failing tick returns its error; the streak is the point
	}
	if ph := s.phase("v0.1.0"); ph != PhaseStopped {
		t.Fatalf("want stopped, got %q", ph)
	}
	if shas := s.gh.wakeSHAs(); len(shas) != 0 {
		t.Fatalf("no wake can post while the tag is unreadable, got %v", shas)
	}
	// The tag resolves again: the next tick posts the owed wake on the
	// real commit.
	s.gh.FailTagCommit = 0
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if shas := s.gh.wakeSHAs(); len(shas) != 1 || shas[0] != fakeCommitSha {
		t.Fatalf("the owed wake must post on %s once the tag resolves, got %v", fakeCommitSha, shas)
	}
	if s.state.WakeOwed != nil {
		t.Fatal("the posted wake must leave no debt")
	}
}

// A wake recorded before tags were part of the signal carries "main" as
// its sha. With exactly one stopped or held release in the state it is
// mapped to that release and posted on its commit.
func TestLegacyMainWakeMappedToStoppedRelease(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseStopped, Note: "tick_failures"})
	s.state.WakeOwed = []WakeSignal{{
		Sha:         "main",
		Context:     "alcove-promoter/wake",
		State:       "failure",
		Description: "PROMOTER stopped: tick_failures",
	}}
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	s.reload()
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if shas := s.gh.wakeSHAs(); len(shas) != 1 || shas[0] != fakeCommitSha {
		t.Fatalf("the legacy wake must post on the stopped release's commit, got %v", shas)
	}
	if s.state.WakeOwed != nil {
		t.Fatal("the posted legacy wake must leave no debt")
	}
}

// A legacy wake that cannot be attributed to any release — none stopped,
// none held — is dropped with a log line, not retried for ever.
func TestLegacyMainWakeDroppedWhenUnattributable(t *testing.T) {
	s := newStack(t, "v0.1.0", func(c *Config) { c.StartAfter = "v0.1.0" })
	s.state.WakeOwed = []WakeSignal{{
		Sha:         "main",
		Context:     "alcove-promoter/wake",
		State:       "failure",
		Description: "PROMOTER stopped: tick_failures",
	}}
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	s.reload()
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.state.WakeOwed != nil {
		t.Fatal("an unattributable legacy wake must be dropped")
	}
	if got := s.gh.statuses(); len(got) != 0 {
		t.Fatalf("nothing must be posted for an unattributable wake, got %v", got)
	}
}

// --- the v0.63.7 refusal round: commit refs, checks-failed wakes ---

// The ref the promoter writes is the release's commit, not its tag: the
// app-interface schema allows only a 40-hex commit or master, main,
// internal, stable. A tag in ref made the AppSRE merge check fail the
// promotion merge request.
func TestBC9_BumpWritesCommitRefNotTag(t *testing.T) {
	out, err := BumpDeployFile(deployFileSample, "pulp-stage.a.yml", "v0.2.3", fakeCommitSha)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ref: "+fakeCommitSha) {
		t.Fatalf("the ref must be the release's commit %s, got:\n%s", fakeCommitSha, out)
	}
	if strings.Contains(out, "ref: v0.2.3") {
		t.Fatalf("the ref must never be the tag:\n%s", out)
	}
	if !strings.Contains(out, `BRIDGE_IMAGE_TAG: "0.2.3"`) {
		t.Fatalf("the image tags keep the version:\n%s", out)
	}
	// Anything that is not forty hex characters is refused before a write:
	// the tag, the placeholder target_commitish, empty.
	for _, bad := range []string{"v0.2.3", "main", "", "0123456789abcdef"} {
		if _, err := BumpDeployFile(deployFileSample, "pulp-stage.a.yml", "v0.2.3", bad); err == nil {
			t.Fatalf("sha %q must be refused", bad)
		}
	}
}

// A commit in ref is the normal pinned state and says nothing about the
// version: deployedVersion reads it without complaint and takes the version
// from BRIDGE_IMAGE_TAG, and the downgrade refusal still fires on it.
func TestBC9_DowngradeRefusalWithCommitRef(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	// Staging already runs v0.1.1: ref is its commit, image tag its version.
	s.gl.RawFile = strings.Replace(deployFileStagingBumped, "0.1.0", "0.1.1", -1)
	var logs []string
	s.p.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseSuperseded {
		t.Fatalf("a downgrade must supersede, got %q", ph)
	}
	for _, l := range logs {
		if strings.Contains(l, "not a vX.Y.Z tag") {
			t.Fatalf("a commit ref is normal, not a warning: %q", l)
		}
	}
	if s.gl.mrByTitle("Promote v0.1.0 to staging") != nil {
		t.Fatalf("a downgrade must write nothing")
	}
}

// Failed checks on a staging merge request are not slow: alcove-dev is
// woken at once with the staging_mr_checks_failed code, the wake goes out
// once, and the release keeps its place with a clean failure streak.
func TestBC9_StagingMRChecksFailedWakes(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.CheckFailTitles = []string{"Promote v0.1.0 to staging"}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if st := s.state.Get("v0.1.0"); st.Phase == PhaseStopped || st.Phase == PhaseSuperseded {
		t.Fatalf("the release must keep its place, got %q", st.Phase)
	}
	if st := s.state.Get("v0.1.0"); st.FailCount != 0 {
		t.Fatalf("failed checks are not a failure streak, got %d", st.FailCount)
	}
	count := 0
	for _, st := range s.gh.statuses() {
		if strings.Contains(st, "staging_mr_checks_failed") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("want one checks-failed wake, got %d: %v", count, s.gh.statuses())
	}
	for _, st := range s.gh.statuses() {
		if strings.Contains(st, "merge request") {
			t.Fatalf("the wake carries no detail: %q", st)
		}
	}
	// The wake must not repeat on the next tick.
	s.p.Tick()
	count = 0
	for _, st := range s.gh.statuses() {
		if strings.Contains(st, "staging_mr_checks_failed") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("the checks-failed wake must not repeat, got %d", count)
	}
}

// The same on production: production_mr_checks_failed, and no hold — the
// release keeps its place, because the check can fail for reasons outside
// this change.
func TestBC9_ProductionMRChecksFailedWakes(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	s.gl.CheckFailTitles = []string{"Promote v0.1.0 to production"}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseProdPending {
		t.Fatalf("production keeps its place past staging, got %q", ph)
	}
	if s.state.ProductionHold {
		t.Fatal("failed production checks must not hold production")
	}
	count := 0
	for _, st := range s.gh.statuses() {
		if strings.Contains(st, "production_mr_checks_failed") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("want one production checks-failed wake, got %d: %v", count, s.gh.statuses())
	}
}

// The fake refuses what the AppSRE merge check refuses: a commit whose
// content pins a ref the saas target schema does not allow.
func TestBC9_FakeRefusesTagInRef(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	body := `{"branch":"b","start_project":11,"start_sha":"` + s.gl.HeadSha + `","actions":[{"action":"update","file_path":"d","content":"ref: v0.63.7\n"}]}`
	req, _ := http.NewRequest(http.MethodPost, s.gl.srv.URL+"/projects/7/repository/commits", strings.NewReader(body))
	req.Header.Set("PRIVATE-TOKEN", "t")
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.gl.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("a tag in ref must be refused like the real check, got HTTP %d", resp.StatusCode)
	}
}

// The start_after no-op, the promised dedicated test: when the only
// release is the start_after one and nothing newer exists, a tick opens no
// merge request, writes no state file, and runs no suite.
func TestBC9_StartAfterOnlyReleaseIsANoOp(t *testing.T) {
	s := newStack(t, "v0.1.0", func(c *Config) { c.StartAfter = "v0.1.0" })
	before, _ := os.ReadFile(s.cfg.StateFile)
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(s.cfg.StateFile)
	if string(before) != string(after) {
		t.Fatalf("the state file must be untouched\nbefore: %q\nafter: %q", before, after)
	}
	if titles := s.gl.titles(); len(titles) != 0 {
		t.Fatalf("no merge request must be opened, got %v", titles)
	}
	if s.suite.Calls != 0 {
		t.Fatalf("the suite must not run, ran %d times", s.suite.Calls)
	}
	if got := s.gh.statuses(); len(got) != 0 {
		t.Fatalf("nothing must be posted, got %v", got)
	}
}

// The shared-flag sequence from the goal ticket: a staging check fails
// (the staging wake fires), the rerun merges and staging turns green, then
// the production merge request's checks fail — the production wake must
// fire too. One flag per release shared by both targets must not silence
// the second wake.
func TestBC10_ProdWakeAfterStagingChecksWake(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.CheckFailTitles = []string{"Promote v0.1.0 to staging"}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(s.gh.statuses(), "\n"), "staging_mr_checks_failed") {
		t.Fatalf("the staging checks-failed wake must fire first, got %v", s.gh.statuses())
	}
	// The rerun merges; production's checks then fail.
	s.gl.CheckFailTitles = []string{"Promote v0.1.0 to production"}
	s.gl.MergeOnPollTitles = []string{"Promote v0.1.0 to staging"}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseProdPending {
		t.Fatalf("production keeps its place, got %q", ph)
	}
	if !strings.Contains(strings.Join(s.gh.statuses(), "\n"), "production_mr_checks_failed") {
		t.Fatalf("the production checks-failed wake must fire too, got %v", s.gh.statuses())
	}
}

// WaitReleaseRun reads every run of the release workflow for the tag, not
// just the newest: a cancelled duplicate (a hand dispatch next to the tag
// push) must neither stop the release nor end the wait while a real run is
// still going, and must not hide a success either.

// The live case: the cancelled dispatch is the newest run, the tag push's
// run is still in progress and succeeds a poll later.
func TestBC11_CancelledNewestOlderRunStillGoingThenSucceeds(t *testing.T) {
	f := newFakeGH(t, "v0.1.0", fakeCommitSha)
	f.ReleaseRuns = map[string][]ghRun{"v0.1.0": {
		{Status: "completed", Conclusion: "cancelled"},
		{Status: "in_progress", Conclusion: ""},
	}}
	polls := 0
	f.OnRunsRequest = func(f *fakeGH) {
		polls++
		if polls >= 2 {
			f.ReleaseRuns["v0.1.0"][1] = ghRun{Status: "completed", Conclusion: "success"}
		}
	}
	if err := f.client().WaitReleaseRun("v0.1.0", 2*time.Second, 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if polls < 2 {
		t.Fatalf("the wait must survive the cancelled run and poll on, polls=%d", polls)
	}
}

// The cancelled dispatch sits on top of an already-successful run: any
// success means the images exist, so the wait ends at once.
func TestBC11_CancelledNewestWithOlderSuccess(t *testing.T) {
	f := newFakeGH(t, "v0.1.0", fakeCommitSha)
	f.ReleaseRuns = map[string][]ghRun{"v0.1.0": {
		{Status: "completed", Conclusion: "cancelled"},
		{Status: "completed", Conclusion: "success"},
	}}
	if err := f.client().WaitReleaseRun("v0.1.0", 2*time.Second, 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
}

// Every run is completed and none succeeded: definitive, not slow.
func TestBC11_AllRunsFinishedNoneSucceeded(t *testing.T) {
	f := newFakeGH(t, "v0.1.0", fakeCommitSha)
	f.ReleaseRuns = map[string][]ghRun{"v0.1.0": {
		{Status: "completed", Conclusion: "cancelled"},
		{Status: "completed", Conclusion: "failure"},
	}}
	err := f.client().WaitReleaseRun("v0.1.0", 2*time.Second, 10*time.Millisecond)
	if err == nil || errors.Is(err, errSlow) {
		t.Fatalf("all runs finished unsuccessful must be definitive, got %v", err)
	}
	if !strings.Contains(err.Error(), "failure") {
		t.Fatalf("the error names the conclusions, got %q", err.Error())
	}
}

// WaitChecksGreen: a cancelled re-run decides nothing, so it neither reads
// as red nor hides an older success of the same check.
func TestBC11_CancelledCheckRunDoesNotDecide(t *testing.T) {
	f := newFakeGH(t, "v0.1.0", fakeCommitSha)
	// Newest run of the first required check cancelled, older one green.
	name := RequiredChecks[0]
	green := checkRun{ID: 100, Name: name, Status: "completed", Conclusion: "success"}
	green.App.ID = gitHubActionsAppID
	cancelled := checkRun{ID: 200, Name: name, Status: "completed", Conclusion: "cancelled"}
	cancelled.App.ID = gitHubActionsAppID
	var rest []checkRun
	for _, c := range f.Checks {
		if c.Name != name {
			rest = append(rest, c)
		}
	}
	f.Checks = append(rest, green, cancelled)
	if err := f.client().WaitChecksGreen(fakeCommitSha, time.Second, 10*time.Millisecond); err != nil {
		t.Fatalf("a cancelled re-run must not hide the older success: %v", err)
	}
	// Only cancelled runs of the check: it never went green, so the wait
	// runs to the deadline like a missing check, never reading as red.
	f.Checks = append(rest, cancelled)
	err := f.client().WaitChecksGreen(fakeCommitSha, 100*time.Millisecond, 10*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("only cancelled runs must wait out the deadline, got %v", err)
	}
}

func TestLineStatusOpenAndCurrent(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	mergeAll(s, "v0.1.0")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	got := s.gh.statuses()
	for _, want := range []string{
		"alcove-line success open",
		"alcove-production success production at v0.1.0",
	} {
		if !namesContain(got, want) {
			t.Fatalf("statuses %v missing %q", got, want)
		}
	}
	s.gh.mu.Lock()
	shas := append([]string(nil), s.gh.PostSHAs...)
	s.gh.mu.Unlock()
	if !namesContain(shas, fakeCommitSha) {
		t.Fatalf("line statuses must post on main's head, posted on %v", shas)
	}
}

func TestLineStatusStopped(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	when := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseStopped, StoppedAt: when})
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	s.reload()
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	got := s.gh.statuses()
	want := "alcove-line failure stopped at v0.1.0 on " + shortSha(fakeCommitSha) + " since 2026-12-25T12:00:00Z"
	if !namesContain(got, want) {
		t.Fatalf("statuses %v missing %q", got, want)
	}
	if !namesContain(got, "alcove-production failure behind: production none, newest v0.1.0") {
		t.Fatalf("statuses %v missing the behind production state", got)
	}
}

func TestLineStaysStoppedUntilNewerPassesStaging(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseStopped,
		StoppedAt: time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)})
	// v0.1.1 exists but has only opened its staging merge request.
	s.state.Set("v0.1.1", ReleaseState{Phase: PhaseStagingMR})
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	s.reload()
	both(s, "v0.1.0", "v0.1.1")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	got := s.gh.statuses()
	if !namesContain(got, "alcove-line failure stopped at v0.1.0 on "+shortSha(fakeCommitSha)+" since 2026-12-25T12:00:00Z") {
		t.Fatalf("a newer release that has not passed staging must not reopen the line: %v", got)
	}
	// v0.1.1 passes staging: the line reopens.
	s.state.Set("v0.1.1", ReleaseState{Phase: PhaseStagingGreen})
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	s.reload()
	both(s, "v0.1.0", "v0.1.1")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	got = s.gh.statuses()
	if !namesContain(got, "alcove-line success open") {
		t.Fatalf("a newer release that passed staging must reopen the line: %v", got)
	}
}

func TestLineStatusNotRepostedUnchanged(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	mergeAll(s, "v0.1.0")
	for i := 0; i < 2; i++ {
		if err := s.p.Tick(); err != nil {
			t.Fatal(err)
		}
	}
	count := 0
	for _, st := range s.gh.statuses() {
		if strings.HasPrefix(st, "alcove-line ") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("alcove-line posted %d times in two unchanged ticks, want 1", count)
	}
}

func TestLineStatusProductionBehind(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	mergeAll(s, "v0.1.0")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	s.gh.SlowRunTags = []string{"v0.1.1"}
	both(s, "v0.1.0", "v0.1.1")
	mergeAll(s, "v0.1.1")
	for i := 0; i < 3; i++ {
		if err := s.p.Tick(); err != nil {
			t.Fatal(err)
		}
	}
	if ph := s.phase("v0.1.1"); ph == PhaseDone {
		t.Fatal("precondition: v0.1.1 must still be unfinished")
	}
	got := s.gh.statuses()
	for _, want := range []string{
		"alcove-line success open",
		"alcove-production failure behind: production v0.1.0, newest v0.1.1",
	} {
		if !namesContain(got, want) {
			t.Fatalf("statuses %v missing %q", got, want)
		}
	}
}

func TestStartAfterIsNewestNoOp(t *testing.T) {
	s := newStack(t, "v0.1.0", func(c *Config) { c.StartAfter = "v0.1.0" })
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.suite.Calls != 0 {
		t.Fatalf("suite ran %d times", s.suite.Calls)
	}
	if _, err := os.Stat(s.cfg.StateFile); !os.IsNotExist(err) {
		t.Fatalf("state file must not be written, got err %v", err)
	}
	if titles := s.gl.titles(); len(titles) != 0 {
		t.Fatalf("opened merge requests %v", titles)
	}
	if got := s.gh.statuses(); len(got) != 0 {
		t.Fatalf("posted statuses %v", got)
	}
}

func TestQueueCancelledWhenLineStops(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gh.Queue = []QueueEntry{
		{State: "QUEUED", EnqueuedAt: "2026-01-01T00:00:00Z", Position: 2,
			PRNumber: 42, PRNodeID: "PR_42", HeadOID: "head-42"},
		{State: "AWAITING_CHECKS", EnqueuedAt: "2026-01-01T00:00:00Z", Position: 1,
			PRNumber: 41, PRNodeID: "PR_41", HeadOID: "head-41"},
	}
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	s.suite.Err = errors.New("health check failed")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseStopped {
		t.Fatalf("want stopped, got %q", ph)
	}
	// In queue order, and by pull request id: the mutation takes the
	// pull request's id, never the entry's.
	if len(s.gh.Dequeues) != 2 || s.gh.Dequeues[0] != "PR_41" || s.gh.Dequeues[1] != "PR_42" {
		t.Fatalf("both entries must be dequeued in queue order, got %v", s.gh.Dequeues)
	}
	if len(s.state.Dequeued) != 2 || s.state.Dequeued[0].Number != 41 ||
		s.state.Dequeued[1].Number != 42 || s.state.Dequeued[1].HeadOID != "head-42" {
		t.Fatalf("cancelled entries must be remembered with their heads, got %+v", s.state.Dequeued)
	}
	// A restart keeps the memory: the state file is what survives.
	s.reload()
	if len(s.state.Dequeued) != 2 {
		t.Fatalf("dequeued list must survive a restart, got %+v", s.state.Dequeued)
	}
}

func TestQueueSaveFailureCancelsNothing(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	s.suite.Err = errors.New("health check failed")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseStopped {
		t.Fatalf("want stopped, got %q", ph)
	}
	// The entry queues while the line is already stopped, and every save
	// fails: a directory as the state file makes the rename fail.
	s.gh.Queue = []QueueEntry{
		{State: "QUEUED", EnqueuedAt: "2026-01-01T00:00:00Z", Position: 1,
			PRNumber: 41, PRNodeID: "PR_41", HeadOID: "head-41"},
	}
	s.p.StatePath = t.TempDir()
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(s.gh.Dequeues) != 0 {
		t.Fatalf("nothing must be dequeued while the save fails, got %v", s.gh.Dequeues)
	}
	if len(s.p.State.Dequeued) != 0 {
		t.Fatalf("unsaved remembers must be rolled back, got %+v", s.p.State.Dequeued)
	}
	// The save working again cancels the still-listed entry.
	s.p.StatePath = s.cfg.StateFile
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(s.gh.Dequeues) != 1 || s.gh.Dequeues[0] != "PR_41" {
		t.Fatalf("the cancel must be retried once the save works, got %v", s.gh.Dequeues)
	}
	s.reload()
	if len(s.state.Dequeued) != 1 || s.state.Dequeued[0].Number != 41 {
		t.Fatalf("the retried cancel must be remembered, got %+v", s.state.Dequeued)
	}
}

func TestQueueFixQueuedAfterStopSurvives(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	s.suite.Err = errors.New("health check failed")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseStopped {
		t.Fatalf("want stopped, got %q", ph)
	}
	// The fix, queued well after the stop, and an entry that predates it.
	s.gh.Queue = []QueueEntry{
		{State: "QUEUED", EnqueuedAt: "2099-01-01T00:00:00Z", Position: 1,
			PRNumber: 50, PRNodeID: "PR_50", HeadOID: "head-50"},
		{State: "QUEUED", EnqueuedAt: "2026-01-01T00:00:00Z", Position: 2,
			PRNumber: 42, PRNodeID: "PR_42", HeadOID: "head-42"},
	}
	for i := 0; i < 3; i++ {
		s.gh.Queue = append(s.gh.Queue[:0],
			QueueEntry{State: "QUEUED", EnqueuedAt: "2099-01-01T00:00:00Z", Position: 1,
				PRNumber: 50, PRNodeID: "PR_50", HeadOID: "head-50"},
			QueueEntry{State: "QUEUED", EnqueuedAt: "2026-01-01T00:00:00Z", Position: 2,
				PRNumber: 42, PRNodeID: "PR_42", HeadOID: "head-42"})
		s.gh.Dequeues = nil
		s.reload()
		if err := s.p.Tick(); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.gh.Dequeues) != 1 || s.gh.Dequeues[0] != "PR_42" {
		t.Fatalf("only the pre-stop entry may be cancelled, got %v", s.gh.Dequeues)
	}
	// The fix is still queued; only the pre-stop entry is remembered.
	kept := false
	for _, e := range s.gh.Queue {
		if e.PRNumber == 50 {
			kept = true
		}
	}
	if !kept {
		t.Fatal("the fix queued after the stop must still be in the queue")
	}
	if len(s.state.Dequeued) != 1 || s.state.Dequeued[0].Number != 42 {
		t.Fatalf("only the cancelled entry is remembered, got %+v", s.state.Dequeued)
	}
}

func TestQueueReentryWhenLineReopens(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	when := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseStopped, StoppedAt: when})
	// A newer release that passed staging reopens the line.
	s.state.Set("v0.1.1", ReleaseState{Phase: PhaseDone})
	s.state.Dequeued = []DequeuedPR{
		{Number: 42, PRNodeID: "PR_42", HeadOID: "head-42"},
		{Number: 41, PRNodeID: "PR_41", HeadOID: "head-41"},
	}
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	s.reload()
	both(s, "v0.1.0", "v0.1.1")
	// Pull request 41 made it back on its own; only 42 is ours to add.
	s.gh.Queue = []QueueEntry{{State: "QUEUED", EnqueuedAt: "2026-01-01T00:00:00Z",
		Position: 1, PRNumber: 41, PRNodeID: "PR_41", HeadOID: "head-41"}}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(s.gh.Enqueues) != 1 || s.gh.Enqueues[0] != "PR_42" {
		t.Fatalf("only the missing pull request must be re-enqueued, got %v", s.gh.Enqueues)
	}
	if len(s.gh.EnqueueHeads) != 1 || s.gh.EnqueueHeads[0] != "head-42" {
		t.Fatalf("re-entry must pass the remembered head, got %v", s.gh.EnqueueHeads)
	}
	if len(s.state.Dequeued) != 0 {
		t.Fatalf("re-added pull requests must be forgotten, got %+v", s.state.Dequeued)
	}
}

func TestQueueDropsChangedOrClosedOnReentry(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	when := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	s.state.Set("v0.1.0", ReleaseState{Phase: PhaseStopped, StoppedAt: when})
	s.state.Set("v0.1.1", ReleaseState{Phase: PhaseDone})
	s.state.Dequeued = []DequeuedPR{
		{Number: 42, PRNodeID: "PR_42", HeadOID: "old-42"},  // merged meanwhile
		{Number: 43, PRNodeID: "PR_43", HeadOID: "old-43"},  // head moved
		{Number: 44, PRNodeID: "PR_44", HeadOID: "head-44"}, // unchanged: goes back
	}
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	s.reload()
	both(s, "v0.1.0", "v0.1.1")
	s.gh.PullRequests = map[int]PRState{
		42: {State: "MERGED", HeadOid: "old-42"},
		43: {State: "OPEN", HeadOid: "new-43"},
		44: {State: "OPEN", HeadOid: "head-44"},
	}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(s.gh.Enqueues) != 1 || s.gh.Enqueues[0] != "PR_44" {
		t.Fatalf("only the unchanged pull request goes back, got %v", s.gh.Enqueues)
	}
	if len(s.state.Dequeued) != 0 {
		t.Fatalf("closed, merged and moved pull requests must be dropped, got %+v", s.state.Dequeued)
	}
	// And they stay dropped on the next tick.
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(s.gh.Enqueues) != 1 {
		t.Fatalf("dropped pull requests must not be retried, got %v", s.gh.Enqueues)
	}
}

func TestQueueFailureRetriedNextTick(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging"}
	s.suite.Err = errors.New("health check failed")
	s.gh.FailQueue = 99 // every queue call fails while the release stops
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseStopped {
		t.Fatalf("want stopped, got %q", ph)
	}
	if len(s.gh.Dequeues) != 0 || len(s.state.Dequeued) != 0 {
		t.Fatal("a failed queue call must not count as cancelled")
	}
	// GitHub healthy again: the cancel lands on the next tick.
	s.gh.FailQueue = 0
	s.gh.Queue = []QueueEntry{{State: "QUEUED", EnqueuedAt: "2026-01-01T00:00:00Z",
		Position: 1, PRNumber: 42, PRNodeID: "PR_42", HeadOID: "head-42"}}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(s.gh.Dequeues) != 1 || s.gh.Dequeues[0] != "PR_42" {
		t.Fatalf("the cancel must be retried next tick, got %v", s.gh.Dequeues)
	}
	if len(s.state.Dequeued) != 1 || s.state.Dequeued[0].Number != 42 {
		t.Fatalf("the cancelled entry must be remembered, got %+v", s.state.Dequeued)
	}
}

// The line statuses must not wait out a long wait. A tick can sit in the
// staging version wait for an hour while main moves, and a new head with
// no alcove-line status fails the queue's required check closed long
// before the wait ends. The health poller's poll hook refreshes them, so
// the status lands on the new head while the wait is still running.
func TestLineStatusRefreshedDuringStagingWait(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	mergeAll(s, "v0.1.0")
	s.staging.set("0.0.9") // staging reports the old version: the tick waits
	newHead := "abcdef0123456789abcdef0123456789abcdef01"
	posted := make(chan struct{})
	go func() {
		// Wait until the tick is a few polls into the staging version
		// wait, not merely on its way there.
		for i := 0; i < 1000; i++ {
			if s.staging.requestCount() >= 5 {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		s.gh.setMainSha(newHead)
		// The hook must post on the new head while the wait still runs;
		// only then does staging come up on the right version. Bounded so
		// the wait itself times out first when the hook is broken.
		for i := 0; i < 30; i++ {
			s.gh.mu.Lock()
			shas := append([]string(nil), s.gh.PostSHAs...)
			s.gh.mu.Unlock()
			for _, sha := range shas {
				if sha == newHead {
					close(posted)
					s.staging.set("0.1.0")
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		s.staging.set("0.1.0")
	}()
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-posted:
	default:
		t.Fatal("no line status was posted on the new head during the staging wait")
	}
	s.gh.mu.Lock()
	statuses, shas := append([]string(nil), s.gh.Statuses...), append([]string(nil), s.gh.PostSHAs...)
	s.gh.mu.Unlock()
	found := false
	for i, sha := range shas {
		if sha == newHead && i < len(statuses) &&
			strings.HasPrefix(statuses[i], "alcove-line success open") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the new head must carry the open line status, got %v on %v", statuses, shas)
	}
}

// The suite receives its mode and its own login, and nothing else from the
// promoter's environment: the promoter's tokens must never reach the suite.
func TestSuiteRunnerPassesOnlySuiteEnv(t *testing.T) {
	repo := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "-q", ".")
	run("config", "user.email", "t@example.com")
	run("config", "user.name", "t")
	if err := os.MkdirAll(repo+"/staging-tests", 0755); err != nil {
		t.Fatal(err)
	}
	// The suite script prints its environment; the test asserts on it.
	script := "#!/bin/sh\nenv\n"
	if err := os.WriteFile(repo+"/staging-tests/run.sh", []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	run("add", "staging-tests")
	run("commit", "-qm", "suite")
	run("tag", "v0.1.0")

	t.Setenv("GITLAB_TOKEN", "promoter-gitlab-token")
	t.Setenv("GH_TOKEN", "promoter-github-token")
	t.Setenv("PROMOTER_INTERNAL", "promoter-internal-config")
	s := SuiteRunner{
		RepoURL:  "file://" + repo,
		Command:  "./staging-tests/run.sh",
		Timeout:  time.Minute,
		Mode:     "report",
		TestUser: "suite",
		TestPass: "s3cret",
	}
	out, err := s.Run("v0.1.0", "https://stage.example", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ALCOVE_TARGET_URL=https://stage.example",
		"ALCOVE_EXPECTED_VERSION=0.1.0",
		"ALCOVE_SUITE_MODE=report",
		"ALCOVE_STAGING_TEST_USERNAME=suite",
		"ALCOVE_STAGING_TEST_PASSWORD=s3cret",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("suite env must contain %s; output:\n%s", want, out)
		}
	}
	for _, banned := range []string{"GITLAB_TOKEN", "GH_TOKEN", "PROMOTER_INTERNAL", "promoter-gitlab-token"} {
		if strings.Contains(out, banned) {
			t.Fatalf("suite env must not contain %s; output:\n%s", banned, out)
		}
	}
	// With no fixture settings the schedule checks' variables never reach
	// the suite, so it skips them (the state before the wiring reaches the
	// deployment manifest).
	for _, absent := range []string{
		"ALCOVE_SUITE_FIXTURE_REPO_URL",
		"ALCOVE_SUITE_STATE_FILE",
		"ALCOVE_SUITE_DEPLOYED_AT",
		"ALCOVE_SUITE_GITLAB_URL",
		"ALCOVE_SUITE_GITLAB_PROJECT",
		"ALCOVE_SUITE_GITLAB_TOKEN",
	} {
		if strings.Contains(out, absent+"=") {
			t.Fatalf("unset fixture settings must not pass %s; output:\n%s", absent, out)
		}
	}
}

func TestSuiteRunnerPassesFixtureEnv(t *testing.T) {
	// The schedule checks' settings pass exactly when configured, the
	// optional ones only when set, and the deploy epoch only when the
	// caller has one. The suite script prints its environment; the test
	// asserts on it. Same repo-with-tag shape as the test above.
	repo := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "-q", ".")
	run("config", "user.email", "t@example.com")
	run("config", "user.name", "t")
	if err := os.MkdirAll(repo+"/staging-tests", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(repo+"/staging-tests/run.sh", []byte("#!/bin/sh\nenv\n"), 0755); err != nil {
		t.Fatal(err)
	}
	run("add", "staging-tests")
	run("commit", "-qm", "suite")
	run("tag", "v0.1.0")

	deployedAt := time.Unix(1798450000, 0)
	s := SuiteRunner{
		RepoURL:        "file://" + repo,
		Command:        "./staging-tests/run.sh",
		Timeout:        time.Minute,
		Mode:           "decide",
		FixtureRepoURL: "https://github.com/alcove-ai/alcove",
		FixtureSlot:    300,
		FixtureTimeout: 480,
		JudgeWindow:    7200,
		StateFile:      "/var/lib/promoter/suite-state.json",
	}
	out, err := s.Run("v0.1.0", "https://stage.example", deployedAt)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ALCOVE_SUITE_FIXTURE_REPO_URL=https://github.com/alcove-ai/alcove",
		"ALCOVE_SUITE_FIXTURE_SLOT=300",
		"ALCOVE_SUITE_FIXTURE_TIMEOUT=480",
		"ALCOVE_SUITE_JUDGE_WINDOW=7200",
		"ALCOVE_SUITE_STATE_FILE=/var/lib/promoter/suite-state.json",
		"ALCOVE_SUITE_DEPLOYED_AT=1798450000",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("suite env must contain %s; output:\n%s", want, out)
		}
	}
	// The ref is unset in the runner above on purpose: the suite's own
	// default branch name applies, so the variable must not appear.
	if strings.Contains(out, "ALCOVE_SUITE_FIXTURE_REPO_REF=") {
		t.Fatalf("an unset fixture ref must not pass a default; output:\n%s", out)
	}
	// A zero deploy time passes nothing: the rehearsal branch, where no
	// deploy happened and the schedule-survival check must skip.
	out, err = s.Run("v0.1.0", "https://stage.example", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "ALCOVE_SUITE_DEPLOYED_AT=") {
		t.Fatalf("a zero deploy time must not pass ALCOVE_SUITE_DEPLOYED_AT; output:\n%s", out)
	}
}

// The GitLab test-project settings pass exactly when configured, each on
// its own, so the suite skips the two GitLab checks on any missing key and
// runs them on all three. Same env-printing suite script as above.
func TestSuiteRunnerPassesGitlabEnv(t *testing.T) {
	repo := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "-q", ".")
	run("config", "user.email", "t@example.com")
	run("config", "user.name", "t")
	if err := os.MkdirAll(repo+"/staging-tests", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(repo+"/staging-tests/run.sh", []byte("#!/bin/sh\nenv\n"), 0755); err != nil {
		t.Fatal(err)
	}
	run("add", "staging-tests")
	run("commit", "-qm", "suite")
	run("tag", "v0.1.0")

	s := SuiteRunner{
		RepoURL:            "file://" + repo,
		Command:            "./staging-tests/run.sh",
		Timeout:            time.Minute,
		Mode:               "decide",
		SuiteGitlabURL:     "https://gitlab.example.com",
		SuiteGitlabProject: "group/throwaway",
		SuiteGitlabToken:   "suite-test-token-fixture",
	}
	out, err := s.Run("v0.1.0", "https://stage.example", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ALCOVE_SUITE_GITLAB_URL=https://gitlab.example.com",
		"ALCOVE_SUITE_GITLAB_PROJECT=group/throwaway",
		"ALCOVE_SUITE_GITLAB_TOKEN=suite-test-token-fixture",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("suite env must contain %s; output:\n%s", want, out)
		}
	}

	// One key removed: its variable must not appear at all, so the suite
	// skips the GitLab checks instead of running against a half config.
	s2 := SuiteRunner{
		RepoURL:          "file://" + repo,
		Command:          "./staging-tests/run.sh",
		Timeout:          time.Minute,
		Mode:             "decide",
		SuiteGitlabURL:   "https://gitlab.example.com",
		SuiteGitlabToken: "suite-test-token-fixture",
	}
	out2, err := s2.Run("v0.1.0", "https://stage.example", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out2, "ALCOVE_SUITE_GITLAB_PROJECT=") {
		t.Fatalf("an unset GitLab project must not pass a variable; output:\n%s", out2)
	}
}

// The suite runs in both secret states, and each reports its own result:
// with only the four old internal keys the login is empty, the suite skips
// its work checks and its REPORT summary says so (readable in the staging
// status text), while the release still goes green on health alone; with the
// six keys the login is passed and the work checks run (the seventh,
// suite_gitlab_token, follows the same pattern and is covered by its own
// test). The script mimics
// the real run.sh skip branch so the promoter side of the contract is held:
// the two states differ only in what the Secret mount provides.
func TestSuiteRunnerBothSecretStates(t *testing.T) {
	repo := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "-q", ".")
	run("config", "user.email", "t@example.com")
	run("config", "user.name", "t")
	if err := os.MkdirAll(repo+"/staging-tests", 0755); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
[ -n "$ALCOVE_TARGET_URL" ] || exit 1
echo "PASS: healthy on $ALCOVE_EXPECTED_VERSION"
if [ -z "$ALCOVE_STAGING_TEST_USERNAME" ] || [ -z "$ALCOVE_STAGING_TEST_PASSWORD" ]; then
  echo "REPORT: SKIP work-checks: no test login configured; only health and version ran"
  echo "REPORT: staging-work checks: 0 passed, 0 failed, 1 skipped"
  exit 0
fi
echo "REPORT: PASS sign-in: signed in as $ALCOVE_STAGING_TEST_USERNAME"
echo "REPORT: staging-work checks: 6 passed, 0 failed, 0 skipped"
`
	if err := os.WriteFile(repo+"/staging-tests/run.sh", []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	run("add", "staging-tests")
	run("commit", "-qm", "suite")
	run("tag", "v0.1.0")

	runner := SuiteRunner{RepoURL: "file://" + repo, Command: "./staging-tests/run.sh", Timeout: time.Minute, Mode: "report"}

	// Four old keys: empty login, work checks reported as not run, release green.
	out, err := runner.Run("v0.1.0", "https://stage.example", time.Time{})
	if err != nil {
		t.Fatalf("with the four old keys the suite must pass: %v", err)
	}
	if !strings.Contains(out, "staging-work checks: 0 passed, 0 failed, 1 skipped") {
		t.Fatalf("the four-key state must report the work checks as skipped, output:\n%s", out)
	}
	desc := stagingGreenDescription("0.1.0", out)
	if !strings.Contains(desc, "1 skipped") {
		t.Fatalf("the skip must ride the staging status text, got %q", desc)
	}

	// Six keys: the login is passed and the work checks run.
	runner.TestUser, runner.TestPass = "suite", "s3cret"
	out, err = runner.Run("v0.1.0", "https://stage.example", time.Time{})
	if err != nil {
		t.Fatalf("with the six login keys the suite must pass: %v", err)
	}
	if !strings.Contains(out, "sign-in: signed in as suite") ||
		!strings.Contains(out, "staging-work checks: 6 passed, 0 failed, 0 skipped") {
		t.Fatalf("the six-login-key state must run the work checks, output:\n%s", out)
	}
}

// The whole path on exactly the four old internal keys and a public config
// with no suite_mode line: the config loads, the suite gets an empty login
// (and fails if it gets anything else), its output says the work checks are
// skipped, and that skip rides the staging status text. This is the state
// the pod is in from the moment this promoter is live until the Vault
// version bump lands.
func TestFourOldKeysWholePathSkipsWorkChecks(t *testing.T) {
	t.Setenv("PROMOTER_CONFIG", envConfigPublic)
	t.Setenv("PROMOTER_INTERNAL", envConfigInternal)
	cfg, err := LoadEnvConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SuiteMode != "report" {
		t.Fatalf("no suite_mode line must mean report, got %q", cfg.SuiteMode)
	}

	repo := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "-q", ".")
	run("config", "user.email", "t@example.com")
	run("config", "user.name", "t")
	if err := os.MkdirAll(repo+"/staging-tests", 0755); err != nil {
		t.Fatal(err)
	}
	// The script fails if it receives any login: the point is that the
	// four-key state passes an empty one, not that the script tolerates
	// both states like the one above.
	script := `#!/bin/sh
[ -z "$ALCOVE_STAGING_TEST_USERNAME" ] || { echo "GOT USER: $ALCOVE_STAGING_TEST_USERNAME"; exit 1; }
[ -z "$ALCOVE_STAGING_TEST_PASSWORD" ] || { echo "GOT PASS"; exit 1; }
echo "PASS: healthy on $ALCOVE_EXPECTED_VERSION"
echo "REPORT: SKIP work-checks: no test login configured; only health and version ran"
echo "REPORT: staging-work checks: 0 passed, 0 failed, 1 skipped"
`
	if err := os.WriteFile(repo+"/staging-tests/run.sh", []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	run("add", "staging-tests")
	run("commit", "-qm", "suite")
	run("tag", "v0.1.0")

	runner := SuiteRunner{
		RepoURL:  "file://" + repo,
		Command:  cfg.SuiteCommand,
		Timeout:  time.Minute,
		Mode:     cfg.SuiteMode,
		TestUser: cfg.SuiteTestUser,
		TestPass: cfg.SuiteTestPass,
	}
	out, err := runner.Run("v0.1.0", "https://stage.example", time.Time{})
	if err != nil {
		t.Fatalf("the four-key path must run green: %v; output:\n%s", err, out)
	}
	if !strings.Contains(out, "staging-work checks: 0 passed, 0 failed, 1 skipped") {
		t.Fatalf("the suite must report the work checks as skipped; output:\n%s", out)
	}
	desc := stagingGreenDescription("0.1.0", out)
	if !strings.Contains(desc, "1 skipped") {
		t.Fatalf("the skip must ride the staging status text, got %q", desc)
	}
}

// The suite's REPORT summary line rides the staging status text, so the
// work checks' results are readable beside the decision while they still
// decide nothing; without it the status is the old plain text.
func TestStagingGreenDescription(t *testing.T) {
	out := "PASS: healthy on 9.9.9\nREPORT: PASS sign-in: ok\nREPORT: staging-work checks: 6 passed, 0 failed, 0 skipped\n"
	got := stagingGreenDescription("9.9.9", out)
	want := "staging green on 9.9.9; REPORT: staging-work checks: 6 passed, 0 failed, 0 skipped"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// The four-key state's summary (work checks not run) rides the same way.
	skipOut := "PASS: healthy on 9.9.9\nREPORT: SKIP work-checks: no test login configured\nREPORT: staging-work checks: 0 passed, 0 failed, 1 skipped\n"
	if got := stagingGreenDescription("9.9.9", skipOut); !strings.Contains(got, "1 skipped") {
		t.Fatalf("the skipped summary must ride the status text, got %q", got)
	}
	if got := stagingGreenDescription("9.9.9", "PASS: healthy on 9.9.9"); got != "staging green on 9.9.9" {
		t.Fatalf("output without a REPORT line must give the plain text, got %q", got)
	}
}
