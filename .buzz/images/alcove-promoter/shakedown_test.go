package main

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// shakedownFake is a fake Suite with one output per call, in order: the
// two shakedown runs answer differently (the first records the baseline,
// the second judges the slots between them).
type shakedownFake struct {
	mu          sync.Mutex
	outs        []string
	errs        []error
	calls       int
	tags        []string
	targetURLs  []string
	deployedAts []time.Time
}

func (s *shakedownFake) Run(tag, targetURL string, deployedAt time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out string
	var err error
	if s.calls < len(s.outs) {
		out = s.outs[s.calls]
	}
	if s.calls < len(s.errs) {
		err = s.errs[s.calls]
	}
	s.calls++
	s.tags = append(s.tags, tag)
	s.targetURLs = append(s.targetURLs, targetURL)
	s.deployedAts = append(s.deployedAts, deployedAt)
	return out, err
}

// newShakedownStack builds a promoter around a healthy staging fake on
// 0.63.24 and stubs the sleep, returning the fake suite, the recorded
// sleeps, the captured log and the fake GitHub the verdict statuses post
// to.
func newShakedownStack(t *testing.T, slots int) (*Promoter, *shakedownFake, *[]time.Duration, *strings.Builder, *fakeGH) {
	t.Helper()
	staging := newFakeHealth(t, "0.63.24")
	gh := newFakeGH(t, "v0.63.24", fakeCommitSha)
	cfg := Config{
		GitHubRepo:          "o/r",
		SuiteCommand:        "./staging-tests/run.sh",
		StagingHealthURL:    staging.srv.URL + "/api/v1/health",
		StateFile:           t.TempDir() + "/state.json",
		SuiteStateFile:      t.TempDir() + "/suite-state.json",
		SuiteFixtureRepoURL: "https://github.com/alcove-ai/alcove",
		SuiteFixtureSlot:    300,
		SuiteFixtureTimeout: 480,
		SuiteShakedownSlots: slots,
		SuiteTimeout:        45 * time.Minute,
		PollInterval:        10 * time.Millisecond,
	}
	st, err := LoadState(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	// A release record on disk, so the untouched assertion has something
	// to compare in every test.
	st.Set("v0.63.23", ReleaseState{Phase: PhaseDone, Note: "seed"})
	if err := st.Save(cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	fake := &shakedownFake{}
	slept := &[]time.Duration{}
	log := &strings.Builder{}
	oldSleep := shakedownSleep
	shakedownSleep = func(d time.Duration) { *slept = append(*slept, d) }
	t.Cleanup(func() { shakedownSleep = oldSleep })
	p := &Promoter{
		Cfg: cfg,
		GH:  gh.client(),
		Staging: &HealthPoller{URL: cfg.StagingHealthURL, HTTP: staging.srv.Client(),
			Logf: func(string, ...any) {}},
		State:     &st,
		StatePath: cfg.StateFile,
		Logf: func(format string, args ...any) {
			log.WriteString(fmt.Sprintf(format, args...) + "\n")
		},
		ShakedownSuite: fake,
	}
	return p, fake, slept, log, gh
}

// shakedownOut assembles a suite output: the schedule-survives line and
// the REPORT summary line, the two the shakedown reads.
func shakedownOut(survives, summary string) string {
	return "REPORT: " + survives + "\nREPORT: staging-work checks: " + summary
}

func TestShakedownJudgesTwentyGoodSlots(t *testing.T) {
	// The fake bridge's twenty slots between the two runs all fired once
	// and finished: the second run's walk verifies twenty slots and the
	// shakedown says green with the count it really judged.
	p, fake, slept, log, gh := newShakedownStack(t, 20)
	fake.outs = []string{
		shakedownOut("PASS schedule-survives: first observation: counting from slot 1798450100 (0 old run(s) pruned in bulk)",
			"8 passed, 0 failed, 0 skipped"),
		shakedownOut("PASS schedule-survives: 20 slot(s) verified, 0 run(s) pruned in bulk (verified through slot 1798456100;no release crossed)",
			"8 passed, 0 failed, 0 skipped"),
	}
	p.Shakedown()
	if fake.calls != 2 {
		t.Fatalf("the shakedown must run the suite twice, ran %d", fake.calls)
	}
	if fake.tags[0] != "v0.63.24" || fake.tags[1] != "v0.63.24" {
		t.Fatalf("both runs must target staging's own version, got %q and %q", fake.tags[0], fake.tags[1])
	}
	for i, url := range fake.targetURLs {
		if strings.Contains(url, "/api/v1/health") {
			t.Fatalf("run %d got a health URL %q, not an install base URL", i, url)
		}
	}
	// The deploy time of both runs is the first run's, so the second run
	// judges the slots between the two from the walk's own baseline.
	if fake.deployedAts[0].IsZero() {
		t.Fatal("the shakedown must pass a deploy time")
	}
	if !fake.deployedAts[0].Equal(fake.deployedAts[1]) {
		t.Fatalf("both runs must judge against the first run's time, got %v and %v",
			fake.deployedAts[0], fake.deployedAts[1])
	}
	// The wait is exactly the slots plus the slack, once, between the runs.
	want := time.Duration(shakedownWaitSec(20, 300)) * time.Second
	if len(*slept) != 1 || (*slept)[0] != want {
		t.Fatalf("the shakedown must wait %s between the runs, slept %v", want, *slept)
	}
	// Green is logged with the count the suite really verified, and the
	// verdict goes up as a status on the tag's commit: pending first, the
	// green with the real count last.
	if !strings.Contains(log.String(), "SHAKEDOWN GREEN: 20 slots judged on v0.63.24") {
		t.Fatalf("green must be logged with the verified slot count; log:\n%s", log.String())
	}
	assertShakedownStatuses(t, gh, []string{
		"pending shakedown started against staging's own v0.63.24",
		"success shakedown green: 20 slots verified on v0.63.24",
	})
	assertReleaseStateUntouched(t, p)
}

func TestShakedownMissedSlotInTheMiddleIsNotGreen(t *testing.T) {
	// One of the twenty slots never fired: the second run's walk reports
	// it, and the shakedown says not green. Report mode means the suite's
	// exit code stays zero, so the REPORT summary line is the verdict.
	p, fake, _, log, gh := newShakedownStack(t, 20)
	fake.outs = []string{
		shakedownOut("PASS schedule-survives: first observation: counting from slot 1798450100 (0 old run(s) pruned in bulk)",
			"8 passed, 0 failed, 0 skipped"),
		"REPORT: FAIL schedule-survives: slot 1798450100 has no run (missed)\n" +
			"REPORT: staging-work checks: 7 passed, 1 failed, 0 skipped",
	}
	p.Shakedown()
	if fake.calls != 2 {
		t.Fatalf("a failed slot must still have both runs on record, ran %d", fake.calls)
	}
	if !strings.Contains(log.String(), "SHAKEDOWN NOT GREEN") {
		t.Fatalf("a missed slot must say not green; log:\n%s", log.String())
	}
	if strings.Contains(log.String(), "SHAKEDOWN GREEN") {
		t.Fatal("a missed slot must never say green")
	}
	assertShakedownStatusLast(t, gh, "failure")
	assertReleaseStateUntouched(t, p)
}

func TestShakedownSkippedCheckIsNotGreen(t *testing.T) {
	// A schedule check that skipped itself leaves the failed count at
	// zero, but a shakedown that skipped what it set out to prove has
	// proven nothing: a skip is not green either.
	p, fake, _, log, gh := newShakedownStack(t, 20)
	fake.outs = []string{
		shakedownOut("PASS schedule-survives: first observation: counting from slot 1798450100 (0 old run(s) pruned in bulk)",
			"6 passed, 0 failed, 2 skipped"),
		shakedownOut("PASS schedule-survives: first observation: counting from slot 1798450100 (0 old run(s) pruned in bulk)",
			"6 passed, 0 failed, 2 skipped"),
	}
	p.Shakedown()
	if strings.Contains(log.String(), "SHAKEDOWN GREEN") {
		t.Fatalf("a skipped schedule check must not say green; log:\n%s", log.String())
	}
	if !strings.Contains(log.String(), "SHAKEDOWN NOT GREEN") {
		t.Fatal("a skipped schedule check must say not green")
	}
	assertShakedownStatusLast(t, gh, "failure")
}

func TestShakedownTwelveOfTwentySlotsIsNotGreen(t *testing.T) {
	// The suite can pass with fewer slots judged than the config asked
	// for. The count comes from the schedule-survives line, not the
	// config: twelve verified against twenty configured is not green,
	// whatever the summary line says.
	p, fake, _, log, gh := newShakedownStack(t, 20)
	fake.outs = []string{
		shakedownOut("PASS schedule-survives: first observation: counting from slot 1798450100 (0 old run(s) pruned in bulk)",
			"8 passed, 0 failed, 0 skipped"),
		shakedownOut("PASS schedule-survives: 12 slot(s) verified, 0 run(s) pruned in bulk (verified through slot 1798453700;no release crossed)",
			"8 passed, 0 failed, 0 skipped"),
	}
	p.Shakedown()
	if strings.Contains(log.String(), "SHAKEDOWN GREEN") {
		t.Fatalf("twelve of twenty slots must not say green; log:\n%s", log.String())
	}
	if !strings.Contains(log.String(), "SHAKEDOWN NOT GREEN: 12 of 20 slots verified on v0.63.24") {
		t.Fatalf("the verdict must name the real count against the configured one; log:\n%s", log.String())
	}
	assertShakedownStatusLast(t, gh, "failure")
}

func TestShakedownFirstObservationIsNotGreen(t *testing.T) {
	// "first observation" is a PASS line that verified nothing: a second
	// run that still says it (a state file lost, a walk reset) has not
	// proven the slots.
	p, fake, _, log, gh := newShakedownStack(t, 20)
	fake.outs = []string{
		shakedownOut("PASS schedule-survives: first observation: counting from slot 1798450100 (0 old run(s) pruned in bulk)",
			"8 passed, 0 failed, 0 skipped"),
		shakedownOut("PASS schedule-survives: first observation: counting from slot 1798450100 (0 old run(s) pruned in bulk)",
			"8 passed, 0 failed, 0 skipped"),
	}
	p.Shakedown()
	if strings.Contains(log.String(), "SHAKEDOWN GREEN") {
		t.Fatalf("a first-observation second run must not say green; log:\n%s", log.String())
	}
	if !strings.Contains(log.String(), "SHAKEDOWN NOT GREEN") {
		t.Fatal("a first-observation second run must say not green")
	}
	assertShakedownStatusLast(t, gh, "failure")
}

func TestShakedownNoSlotsToJudgeYetIsNotGreen(t *testing.T) {
	// "no slots to judge yet" is likewise a PASS line with nothing
	// verified: not green.
	p, fake, _, log, gh := newShakedownStack(t, 20)
	fake.outs = []string{
		shakedownOut("PASS schedule-survives: first observation: counting from slot 1798450100 (0 old run(s) pruned in bulk)",
			"8 passed, 0 failed, 0 skipped"),
		shakedownOut("PASS schedule-survives: no slots to judge yet for this version (forgiven through slot 1798450100;no release crossed)",
			"8 passed, 0 failed, 0 skipped"),
	}
	p.Shakedown()
	if strings.Contains(log.String(), "SHAKEDOWN GREEN") {
		t.Fatalf("a no-slots second run must not say green; log:\n%s", log.String())
	}
	if !strings.Contains(log.String(), "SHAKEDOWN NOT GREEN") {
		t.Fatal("a no-slots second run must say not green")
	}
	assertShakedownStatusLast(t, gh, "failure")
}

func TestShakedownFirstRunFailureStopsThere(t *testing.T) {
	// A first run that fails before any slot was judged is logged and the
	// shakedown ends: waiting an hour to fail on the same problem would
	// prove nothing and hide the log.
	p, fake, slept, log, gh := newShakedownStack(t, 20)
	fake.errs = []error{errors.New("staging suite failed: exit 1")}
	p.Shakedown()
	if fake.calls != 1 {
		t.Fatalf("a failed first run must not run a second, ran %d", fake.calls)
	}
	if len(*slept) != 0 {
		t.Fatalf("a failed first run must not wait, slept %v", *slept)
	}
	if !strings.Contains(log.String(), "SHAKEDOWN FAILED") {
		t.Fatalf("the failure must be logged; log:\n%s", log.String())
	}
	assertShakedownStatusLast(t, gh, "failure")
}

func TestShakedownSecondRunFailureIsLogged(t *testing.T) {
	p, fake, _, log, gh := newShakedownStack(t, 20)
	fake.outs = []string{shakedownOut("PASS schedule-survives: first observation: counting from slot 1798450100 (0 old run(s) pruned in bulk)",
		"8 passed, 0 failed, 0 skipped")}
	fake.errs = []error{nil, errors.New("staging suite failed: exit 1")}
	p.Shakedown()
	if fake.calls != 2 {
		t.Fatalf("the second run must have run, ran %d", fake.calls)
	}
	if !strings.Contains(log.String(), "SHAKEDOWN FAILED") {
		t.Fatalf("the failure must be logged; log:\n%s", log.String())
	}
	assertShakedownStatusLast(t, gh, "failure")
	assertReleaseStateUntouched(t, p)
}

func TestShakedownWithoutTheKeyDoesNothing(t *testing.T) {
	p, fake, slept, log, gh := newShakedownStack(t, 0)
	p.Shakedown()
	if fake.calls != 0 || len(*slept) != 0 || log.Len() != 0 {
		t.Fatal("without the shakedown key the shakedown must do nothing")
	}
	if len(gh.Statuses) != 0 {
		t.Fatalf("without the key no status may be posted, got %v", gh.Statuses)
	}
}

func TestRedShakedownStatusStopsNoRelease(t *testing.T) {
	// The shakedown's verdict is a report, never an input: a red
	// alcove-promoter/shakedown status on the release commit must not stop
	// the release, and the promoter must never read statuses back at all.
	s := newStack(t, "v0.1.0", nil)
	s.gl.MergeTitles = []string{"Promote v0.1.0 to staging", "Promote v0.1.0 to production"}
	// A shakedown that went red on exactly the commit being released.
	s.gh.ServedStatuses = []map[string]string{{
		"state":       "failure",
		"context":     shakedownContext,
		"description": "shakedown not green on v0.1.0: 12 of 20 slots verified",
	}}
	if err := s.p.GH.PostStatus(fakeCommitSha, shakedownContext, "failure",
		"shakedown not green on v0.1.0: 12 of 20 slots verified"); err != nil {
		t.Fatal(err)
	}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("a red shakedown status must not stop a release, phase %q (note %q)",
			ph, s.state.Get("v0.1.0").Note)
	}
	if s.gh.StatusReads != 0 {
		t.Fatalf("the promoter must never read statuses as input, read them %d times", s.gh.StatusReads)
	}
}

func TestShakedownRunnerFields(t *testing.T) {
	// Report mode whatever the config says, the shakedown's own state
	// file, a judge window that covers the whole wait, and the fixture
	// settings from the config.
	p, _, _, _, _ := newShakedownStack(t, 20)
	r := p.shakedownRunner()
	if r.Mode != "report" {
		t.Fatalf("the shakedown runs in report mode, got %q", r.Mode)
	}
	if got, want := r.StateFile, shakedownStateFile(p.Cfg.SuiteStateFile); got != want {
		t.Fatalf("state file %q, want the shakedown's own %q", got, want)
	}
	if got, want := r.JudgeWindow,
		shakedownJudgeWindowSec(20, 300, int(p.Cfg.SuiteTimeout/time.Second)); got != want {
		t.Fatalf("judge window %d, want %d", got, want)
	}
	if r.FixtureRepoURL != p.Cfg.SuiteFixtureRepoURL || r.FixtureSlot != p.Cfg.SuiteFixtureSlot {
		t.Fatalf("fixture settings must come from the config: %+v", r)
	}
}

func TestBuildSuiteRunnerGatesFixtureSettingsOnTheShakedownKey(t *testing.T) {
	// While the shakedown key is set, release runs get no fixture
	// settings, so the schedule checks keep skipping and releases keep
	// flowing; the pin pull request after a green shakedown removes the
	// key and the same builder turns the real settings on.
	cfg := Config{
		GitHubRepo:          "o/r",
		SuiteCommand:        "./staging-tests/run.sh",
		SuiteMode:           "decide",
		SuiteFixtureRepoURL: "https://github.com/alcove-ai/alcove",
		SuiteFixtureSlot:    300,
		SuiteJudgeWindow:    3600,
		SuiteStateFile:      "/var/lib/promoter/suite-state.json",
		SuiteShakedownSlots: 20,
	}
	r := buildSuiteRunner(cfg)
	if r.FixtureRepoURL != "" || r.FixtureSlot != 0 || r.JudgeWindow != 0 || r.StateFile != "" {
		t.Fatalf("release runs must get no fixture settings while the shakedown key is set: %+v", r)
	}
	if r.Mode != "decide" {
		t.Fatalf("the release mode is the config's own, got %q", r.Mode)
	}
	cfg.SuiteShakedownSlots = 0
	r = buildSuiteRunner(cfg)
	if r.FixtureRepoURL == "" || r.FixtureSlot != 300 || r.JudgeWindow != 3600 || r.StateFile == "" {
		t.Fatalf("without the key the real settings must reach release runs: %+v", r)
	}
}

func TestShakedownMath(t *testing.T) {
	// The wait is the slots plus the slack; the judge window covers the
	// wait, the first run's own settling and the newest slot's finality.
	if got, want := shakedownWaitSec(20, 300), 20*300+shakedownSlackSec; got != want {
		t.Fatalf("wait %d, want %d", got, want)
	}
	if got, want := shakedownStateFile("/var/lib/promoter/suite-state.json"),
		"/var/lib/promoter/suite-state.json.shakedown"; got != want {
		t.Fatalf("state file %q, want %q", got, want)
	}
	w := shakedownJudgeWindowSec(20, 300, 2700)
	if w <= shakedownWaitSec(20, 300) {
		t.Fatalf("the judge window %d must cover the wait %d", w, shakedownWaitSec(20, 300))
	}
}

func TestSurvivesVerifiedSlots(t *testing.T) {
	// The count comes from the schedule-survives line: the config's
	// number is never trusted.
	for _, tc := range []struct {
		out string
		n   int
		ok  bool
	}{
		{shakedownOut("PASS schedule-survives: 20 slot(s) verified, 0 run(s) pruned in bulk (verified through slot 1;no release crossed)", "8 passed, 0 failed, 0 skipped"), 20, true},
		{shakedownOut("PASS schedule-survives: 1 slot(s) verified, 0 run(s) pruned in bulk; newer slots pending (verified through slot 1;no release crossed)", "8 passed, 0 failed, 0 skipped"), 1, true},
		{shakedownOut("PASS schedule-survives: first observation: counting from slot 1798450100 (0 old run(s) pruned in bulk)", "8 passed, 0 failed, 0 skipped"), 0, false},
		{shakedownOut("PASS schedule-survives: no slots to judge yet for this version (forgiven through slot 1798450100;no release crossed)", "8 passed, 0 failed, 0 skipped"), 0, false},
		{"REPORT: FAIL schedule-survives: slot 1798450100 has no run (missed)\nREPORT: staging-work checks: 7 passed, 1 failed, 0 skipped", 0, false},
		{"", 0, false},
	} {
		n, ok := survivesVerifiedSlots(tc.out)
		if n != tc.n || ok != tc.ok {
			t.Errorf("survivesVerifiedSlots(%q) = (%d, %v), want (%d, %v)", tc.out, n, ok, tc.n, tc.ok)
		}
	}
}

// assertShakedownStatuses checks every status the shakedown posted: on the
// tag's commit, under its own context, in the given order. The fake stores
// each post as "context state description".
func assertShakedownStatuses(t *testing.T, gh *fakeGH, want []string) {
	t.Helper()
	var got []string
	for _, st := range gh.Statuses {
		parts := strings.SplitN(st, " ", 3)
		if parts[0] != shakedownContext {
			continue
		}
		got = append(got, parts[1]+" "+parts[2])
	}
	if len(got) != len(want) {
		t.Fatalf("shakedown statuses %v, want %v (all statuses: %v)", got, want, gh.Statuses)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("shakedown status %d: %q, want %q", i, got[i], want[i])
		}
	}
	for _, sha := range gh.PostSHAs {
		if sha != fakeCommitSha {
			t.Fatalf("the shakedown verdict must post on the tag's commit %s, saw %s", fakeCommitSha, sha)
		}
	}
}

// assertShakedownStatusLast checks only the last shakedown status: the
// verdict at the end of the run.
func assertShakedownStatusLast(t *testing.T, gh *fakeGH, state string) {
	t.Helper()
	var last string
	for _, st := range gh.Statuses {
		parts := strings.SplitN(st, " ", 3)
		if parts[0] == shakedownContext {
			last = parts[1]
		}
	}
	if last != state {
		t.Fatalf("the last shakedown status state is %q, want %q (statuses: %v)", last, state, gh.Statuses)
	}
}

// assertReleaseStateUntouched is the shakedown's core promise: no release
// state, on disk or in memory, moves while it runs.
func assertReleaseStateUntouched(t *testing.T, p *Promoter) {
	t.Helper()
	st, err := LoadState(p.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Get("v0.63.23"); got.Phase != PhaseDone || got.Note != "seed" {
		t.Fatalf("release state must be untouched, got %+v", got)
	}
	if len(st.Releases) != 1 {
		t.Fatalf("the shakedown must not add release records: %+v", st.Releases)
	}
}
