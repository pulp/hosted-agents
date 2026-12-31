package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// canaryByTag is a canary fake with a verdict per tag, so one test can
// break one release and pass the rest. Calls counts every run.
type canaryByTag struct {
	mu         sync.Mutex
	Calls      int
	Verdicts   map[string]canaryVerdict
	TargetURLs []string
}

type canaryVerdict struct {
	Out string
	Err error
}

const canaryGreenOut = "PASS: healthy on 0.1.0\n" +
	"REPORT: PASS sign-in: signed in\n" +
	"REPORT: canary checks: 3 passed, 0 failed, 0 skipped\n"

const canaryRedOut = "PASS: healthy on 0.1.0\n" +
	"REPORT: FAIL sign-in: login refused\n" +
	"REPORT: canary checks: 0 passed, 1 failed, 0 skipped\n"

var errCanaryRed = errors.New("canary failed: exit status 1")

func (c *canaryByTag) Run(tag, targetURL string, deployedAt time.Time) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if strings.Contains(targetURL, "/api/v1/health") {
		return "", fmt.Errorf("canary got a health URL %q, not an install base URL", targetURL)
	}
	c.Calls++
	c.TargetURLs = append(c.TargetURLs, targetURL)
	v, ok := c.Verdicts[tag]
	if !ok {
		return "", fmt.Errorf("no canary verdict seeded for %s", tag)
	}
	return v.Out, v.Err
}

func newCanaryStack(t *testing.T, tag string, cfgOver func(*Config)) (*stack, *canaryByTag) {
	t.Helper()
	s := newStack(t, tag, cfgOver)
	c := &canaryByTag{Verdicts: map[string]canaryVerdict{}}
	s.canary = c
	s.reload()
	return s, c
}

func (c *canaryByTag) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Calls
}

// --- the green path ---

// A green canary completes the release, its REPORT summary rides the
// production status text, and the release record carries the verdict.
func TestCanaryGreenRidesTheProductionStatus(t *testing.T) {
	s, canary := newCanaryStack(t, "v0.1.0", nil)
	canary.Verdicts["v0.1.0"] = canaryVerdict{Out: canaryGreenOut}
	mergeAll(s, "v0.1.0")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("a green canary must complete the release, got %q (note %q)",
			ph, s.state.Get("v0.1.0").Note)
	}
	if canary.calls() != 1 {
		t.Fatalf("canary ran %d times, want 1", canary.calls())
	}
	// The canary runs against the production install's base URL.
	if got, want := canary.TargetURLs[0], strings.TrimSuffix(s.cfg.ProductionHealthURL, "/api/v1/health"); got != want {
		t.Fatalf("canary got %q, want the production base URL %q", got, want)
	}
	var found bool
	for _, st := range s.gh.statuses() {
		if strings.HasPrefix(st, "alcove-promoter/production success ") {
			found = true
			if !strings.Contains(st, "production green on 0.1.0; REPORT: canary checks: 3 passed, 0 failed, 0 skipped") {
				t.Fatalf("the canary summary must ride the production status, got %q", st)
			}
		}
	}
	if !found {
		t.Fatalf("no production success status posted: %v", s.gh.statuses())
	}
	if got := s.state.Get("v0.1.0").Canary; !strings.HasPrefix(got, "passed: REPORT: canary checks:") {
		t.Fatalf("the release record must carry the canary verdict, got %q", got)
	}
}

// A tag older than canary.sh skips the canary, logged, and the release is
// still done: canary_required is flipped on only after the first passing
// canary, by which time every release tag carries the script.
func TestCanarySkipsTagPredatingTheScript(t *testing.T) {
	s, canary := newCanaryStack(t, "v0.1.0", nil)
	canary.Verdicts["v0.1.0"] = canaryVerdict{Err: fmt.Errorf("%w: v0.1.0 has no ./staging-tests/canary.sh", errSuiteMissing)}
	mergeAll(s, "v0.1.0")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("an old tag must still complete, got %q (note %q)",
			ph, s.state.Get("v0.1.0").Note)
	}
	if got := s.state.Get("v0.1.0").Canary; got != "skipped" {
		t.Fatalf("the record must say skipped, got %q", got)
	}
	for _, st := range s.gh.statuses() {
		if strings.HasPrefix(st, "alcove-promoter/production success ") &&
			strings.Contains(st, "canary checks") {
			t.Fatalf("a skipped canary must not ride the status text: %q", st)
		}
	}
}

// Without a canary configured at all (a config from before this change),
// releases flow exactly as before and the record stays empty.
func TestNoCanaryConfiguredFlowsAsBefore(t *testing.T) {
	s := newStack(t, "v0.1.0", nil)
	// s.canary is nil and the raw test config has no canary_command.
	mergeAll(s, "v0.1.0")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("release must complete on health alone, got %q", ph)
	}
	if got := s.state.Get("v0.1.0").Canary; got != "" {
		t.Fatalf("no canary ran; the record must stay empty, got %q", got)
	}
}

// --- the failure path ---

// A first canary failure is retried after the pause; a second holds
// production with the canary_failed code, the broken release stays done
// (it is live), and the wake names the failed check.
func TestCanaryFailureHoldsAfterRetry(t *testing.T) {
	s, canary := newCanaryStack(t, "v0.1.0", func(c *Config) { c.CanaryRetryAfter = 30 * time.Millisecond })
	canary.Verdicts["v0.1.0"] = canaryVerdict{Out: canaryRedOut, Err: errCanaryRed}
	mergeAll(s, "v0.1.0")

	// First failure: slow, nothing recorded, no hold.
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.state.ProductionHold {
		t.Fatal("the first canary failure must not hold production")
	}
	if ph := s.phase("v0.1.0"); ph != PhaseProdPending {
		t.Fatalf("the release must keep its place after the first failure, got %q", ph)
	}
	if got := s.state.Get("v0.1.0").Canary; got != "" {
		t.Fatalf("a run that did not finish must record nothing, got %q", got)
	}

	time.Sleep(50 * time.Millisecond)
	// Second failure: the hold.
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if !s.state.ProductionHold || s.state.HoldTag != "v0.1.0" || s.state.HoldCode != "canary_failed" {
		t.Fatalf("the second failure must hold with the canary code: hold=%v tag=%q code=%q",
			s.state.ProductionHold, s.state.HoldTag, s.state.HoldCode)
	}
	// The broken release is live: done, with the failure on its record.
	st := s.state.Get("v0.1.0")
	if st.Phase != PhaseDone {
		t.Fatalf("the broken release is live and must stay done, got %q (note %q)", st.Phase, st.Note)
	}
	if !strings.HasPrefix(st.Canary, "failed: REPORT: canary checks:") {
		t.Fatalf("the record must carry the failure, got %q", st.Canary)
	}
	// The wake names the failed check.
	var wake string
	for _, st := range s.gh.statuses() {
		if strings.HasPrefix(st, "alcove-promoter/wake failure ") {
			wake = st
		}
	}
	if wake != "alcove-promoter/wake failure PROMOTER production hold: canary_failed: sign-in" {
		t.Fatalf("the wake must name the failed check, got %q", wake)
	}
	if len(s.gh.wakeSHAs()) == 0 || s.gh.wakeSHAs()[0] != fakeCommitSha {
		t.Fatalf("the wake must sit on the release commit, got %v", s.gh.wakeSHAs())
	}
}

// BC's full sequence: the broken release holds production, an unrelated
// release waits behind the hold, the reviewed unhold line names the fix,
// the fix goes through with a green canary, the hold is gone, and the
// waiting one follows.
func TestCanaryHoldFullSequence(t *testing.T) {
	s, canary := newCanaryStack(t, "v0.1.0", func(c *Config) { c.CanaryRetryAfter = 10 * time.Millisecond })
	canary.Verdicts["v0.1.0"] = canaryVerdict{Out: canaryRedOut, Err: errCanaryRed}
	canary.Verdicts["v0.1.1"] = canaryVerdict{Out: canaryGreenOut}
	canary.Verdicts["v0.1.2"] = canaryVerdict{Out: canaryGreenOut}
	both(s, "v0.1.0")
	mergeAll(s, "v0.1.0", "v0.1.1", "v0.1.2")

	// v0.1.0 ships and its canary fails twice: production holds.
	s.p.Tick()
	time.Sleep(20 * time.Millisecond)
	s.p.Tick()
	if !s.state.ProductionHold || s.state.HoldCode != "canary_failed" {
		t.Fatalf("the broken release must hold production: hold=%v code=%q",
			s.state.ProductionHold, s.state.HoldCode)
	}

	// During the hold, staging keeps running: the fix v0.1.1 goes green on
	// staging and parks at the hold.
	both(s, "v0.1.0", "v0.1.1")
	s.staging.set("0.1.1")
	s.p.Tick()
	if ph := s.phase("v0.1.1"); ph != PhaseProdHold {
		t.Fatalf("the fix must wait behind the hold, got %q", ph)
	}
	// The unrelated v0.1.2 lands later and parks behind the hold too.
	both(s, "v0.1.0", "v0.1.1", "v0.1.2")
	s.staging.set("0.1.2")
	s.p.Tick()
	if ph := s.phase("v0.1.2"); ph != PhaseProdHold {
		t.Fatalf("the unrelated release must wait behind the hold, got %q", ph)
	}

	// The reviewed unhold line names the fix, which is NOT the newest one
	// parked: it must still go through.
	s.cfg.UnholdProduction = "v0.1.1"
	s.p.Cfg.UnholdProduction = "v0.1.1"
	s.prod.set("0.1.1")
	s.p.Tick()
	if s.state.ProductionHold || s.state.HoldTag != "" || s.state.HoldCode != "" {
		t.Fatalf("the hold must be gone: hold=%v tag=%q code=%q",
			s.state.ProductionHold, s.state.HoldTag, s.state.HoldCode)
	}
	if ph := s.phase("v0.1.1"); ph != PhaseDone {
		t.Fatalf("the fix must be done, got %q (note %q)", ph, s.state.Get("v0.1.1").Note)
	}
	if got := s.state.Get("v0.1.1").Canary; !strings.HasPrefix(got, "passed:") {
		t.Fatalf("the fix's canary must be green on its record, got %q", got)
	}

	// The waiting one follows: the line is open again.
	s.prod.set("0.1.2")
	s.p.Tick()
	if ph := s.phase("v0.1.2"); ph != PhaseDone {
		t.Fatalf("the waiting release must follow, got %q (note %q)", ph, s.state.Get("v0.1.2").Note)
	}
}

// A restart in the middle of the canary starts it again: the result is
// written only when a run finishes, so the restart records neither a pass
// nor a fail, and the fresh promoter counts the next failure as the first.
func TestRestartMidCanaryStartsItAgain(t *testing.T) {
	s, canary := newCanaryStack(t, "v0.1.0", func(c *Config) { c.CanaryRetryAfter = 10 * time.Millisecond })
	canary.Verdicts["v0.1.0"] = canaryVerdict{Out: canaryRedOut, Err: errCanaryRed}
	mergeAll(s, "v0.1.0")

	// First failure: slow, nothing decided.
	s.p.Tick()
	if s.state.ProductionHold {
		t.Fatal("the first failure must not hold")
	}
	// The restart, before the retry lands.
	s.reload()
	time.Sleep(20 * time.Millisecond)
	s.p.Tick()
	// The canary ran again from scratch: this was the new promoter's
	// FIRST failure, so still no hold, still nothing recorded.
	if s.state.ProductionHold {
		t.Fatal("a restart must start the canary over: one failure after it must not hold")
	}
	if ph := s.phase("v0.1.0"); ph != PhaseProdPending {
		t.Fatalf("the release keeps its place, got %q", ph)
	}
	if got := s.state.Get("v0.1.0").Canary; got != "" {
		t.Fatalf("a run that never finished must record nothing, got %q", got)
	}
	if canary.calls() != 2 {
		t.Fatalf("the canary must have run once per promoter, got %d runs", canary.calls())
	}
	// And the fresh promoter still needs a second failure to hold.
	time.Sleep(20 * time.Millisecond)
	s.p.Tick()
	if !s.state.ProductionHold || s.state.HoldCode != "canary_failed" {
		t.Fatalf("the second failure after the restart must hold: hold=%v code=%q",
			s.state.ProductionHold, s.state.HoldCode)
	}
}

// --- canary_rerun ---

func seedCanaryHold(t *testing.T, s *stack, tag string) {
	t.Helper()
	s.state.ProductionHold = true
	s.state.HoldTag = tag
	s.state.HoldCode = "canary_failed"
	s.state.Set(tag, ReleaseState{Phase: PhaseDone, Canary: "failed: REPORT: canary checks: 0 passed, 1 failed, 0 skipped"})
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	s.reload()
}

// A green re-run lifts the hold, consumes the line, posts the production
// success status with the canary summary, and records the pass.
func TestCanaryRerunGreenLiftsHold(t *testing.T) {
	s, canary := newCanaryStack(t, "v0.1.0", func(c *Config) { c.CanaryRerun = "v0.1.0" })
	canary.Verdicts["v0.1.0"] = canaryVerdict{Out: canaryGreenOut}
	seedCanaryHold(t, s, "v0.1.0")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.state.ProductionHold || s.state.HoldTag != "" || s.state.HoldCode != "" {
		t.Fatalf("a green re-run must lift the canary hold: hold=%v tag=%q code=%q",
			s.state.ProductionHold, s.state.HoldTag, s.state.HoldCode)
	}
	if s.state.CanaryRerunConsumed != "v0.1.0" {
		t.Fatalf("the line must be consumed, got %q", s.state.CanaryRerunConsumed)
	}
	if got := s.state.Get("v0.1.0").Canary; !strings.HasPrefix(got, "passed on rerun") {
		t.Fatalf("the record must say passed on rerun, got %q", got)
	}
	var prodStatus string
	for _, st := range s.gh.statuses() {
		if strings.HasPrefix(st, "alcove-promoter/production success ") {
			prodStatus = st
		}
	}
	if !strings.Contains(prodStatus, "REPORT: canary checks: 3 passed, 0 failed, 0 skipped") {
		t.Fatalf("the re-run's summary must ride the production status, got %q", prodStatus)
	}
	// The line works once: a second tick runs nothing.
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if canary.calls() != 1 {
		t.Fatalf("a consumed line must not re-run the canary, got %d runs", canary.calls())
	}
}

// A red re-run keeps the hold and spends the line: it decided, so it must
// not re-run every tick.
func TestCanaryRerunRedKeepsHold(t *testing.T) {
	s, canary := newCanaryStack(t, "v0.1.0", func(c *Config) { c.CanaryRerun = "v0.1.0" })
	canary.Verdicts["v0.1.0"] = canaryVerdict{Out: canaryRedOut, Err: errCanaryRed}
	seedCanaryHold(t, s, "v0.1.0")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if !s.state.ProductionHold || s.state.HoldCode != "canary_failed" {
		t.Fatalf("a red re-run must keep the hold: hold=%v code=%q",
			s.state.ProductionHold, s.state.HoldCode)
	}
	if s.state.CanaryRerunConsumed != "v0.1.0" {
		t.Fatalf("a re-run that decided red must spend the line, got %q", s.state.CanaryRerunConsumed)
	}
	if got := s.state.Get("v0.1.0").Canary; !strings.HasPrefix(got, "rerun failed:") {
		t.Fatalf("the record must carry the red re-run, got %q", got)
	}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if canary.calls() != 1 {
		t.Fatalf("a spent line must not re-run the canary, got %d runs", canary.calls())
	}
}

// Removing the line re-arms it: a red re-run spends the line, an empty line
// at a tick clears the spent record, and naming the same release again then
// runs the canary once more — so an outage that ends for real is clearable
// without cutting a new release or editing the state by hand.
func TestCanaryRerunLineRemovalRearmsIt(t *testing.T) {
	s, canary := newCanaryStack(t, "v0.1.0", func(c *Config) { c.CanaryRerun = "v0.1.0" })
	canary.Verdicts["v0.1.0"] = canaryVerdict{Out: canaryRedOut, Err: errCanaryRed}
	seedCanaryHold(t, s, "v0.1.0")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.state.CanaryRerunConsumed != "v0.1.0" {
		t.Fatalf("a red re-run must spend the line, got %q", s.state.CanaryRerunConsumed)
	}
	if !s.state.ProductionHold || s.state.HoldCode != "canary_failed" {
		t.Fatal("the hold must stay after the red re-run")
	}
	// The line is removed from the config: the next tick clears the spent
	// record, so the same release can be named again.
	s.cfg.CanaryRerun = ""
	s.p.Cfg.CanaryRerun = ""
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.state.CanaryRerunConsumed != "" {
		t.Fatalf("an empty line must re-arm the rerun, got %q", s.state.CanaryRerunConsumed)
	}
	// The line comes back with the outage over: the same tag runs again and
	// green lifts the hold.
	s.cfg.CanaryRerun = "v0.1.0"
	s.p.Cfg.CanaryRerun = "v0.1.0"
	canary.Verdicts["v0.1.0"] = canaryVerdict{Out: canaryGreenOut}
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.state.ProductionHold || s.state.HoldTag != "" || s.state.HoldCode != "" {
		t.Fatalf("the green re-run after re-arming must lift the hold: hold=%v tag=%q code=%q",
			s.state.ProductionHold, s.state.HoldTag, s.state.HoldCode)
	}
	if canary.calls() != 2 {
		t.Fatalf("the canary must have run once per line, got %d runs", canary.calls())
	}
}

// Production not running the named tag leaves the line armed: the whole
// point is judging the live install, and a re-run against anything else
// would decide nothing.
func TestCanaryRerunNotLiveLeavesLineArmed(t *testing.T) {
	s, canary := newCanaryStack(t, "v0.1.0", func(c *Config) { c.CanaryRerun = "v0.1.0" })
	canary.Verdicts["v0.1.0"] = canaryVerdict{Out: canaryGreenOut}
	seedCanaryHold(t, s, "v0.1.0")
	s.prod.set("0.0.9") // production moved off the named release
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.state.CanaryRerunConsumed != "" {
		t.Fatalf("the line must stay armed, got %q", s.state.CanaryRerunConsumed)
	}
	if !s.state.ProductionHold {
		t.Fatal("the hold must stay")
	}
	if canary.calls() != 0 {
		t.Fatalf("the canary must not run against a version production does not run, got %d runs", canary.calls())
	}
	// Production coming back on the named release arms the run again, and
	// the green re-run then lifts the hold.
	s.prod.set("0.1.0")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if s.state.ProductionHold || canary.calls() != 1 {
		t.Fatalf("green re-run after production came back must lift: hold=%v runs=%d",
			s.state.ProductionHold, canary.calls())
	}
}

// A re-run never lifts a hold that is not a canary hold: a green canary
// says nothing about a release that never came up at all.
func TestCanaryRerunGreenDoesNotLiftOtherHold(t *testing.T) {
	s, canary := newCanaryStack(t, "v0.1.0", func(c *Config) { c.CanaryRerun = "v0.1.0" })
	canary.Verdicts["v0.1.0"] = canaryVerdict{Out: canaryGreenOut}
	seedCanaryHold(t, s, "v0.1.0")
	s.state.HoldCode = "prod_unhealthy"
	if err := s.state.Save(s.cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	s.reload()
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if !s.state.ProductionHold || s.state.HoldCode != "prod_unhealthy" {
		t.Fatalf("a prod_unhealthy hold must survive a green re-run: hold=%v code=%q",
			s.state.ProductionHold, s.state.HoldCode)
	}
	if s.state.CanaryRerunConsumed != "v0.1.0" {
		t.Fatal("the line is still spent: the re-run decided")
	}
}

// --- the config keys ---

// The new internal keys are refused in the public part, one each from the
// canary login and the two suite secrets.
func TestLoadEnvConfigRefusesNewInternalKeysInPublic(t *testing.T) {
	for _, key := range []string{
		"canary_test_username: canary\n",
		"canary_test_password: canary\n",
		"suite_model_credential_json: {}\n",
		"suite_k8s_credential_value: dummy\n",
	} {
		t.Setenv("PROMOTER_CONFIG", envConfigPublic+key)
		t.Setenv("PROMOTER_INTERNAL", envConfigInternal)
		_, err := LoadEnvConfig()
		if err == nil || !strings.Contains(err.Error(), strings.Split(key, ":")[0]) {
			t.Fatalf("the public part must refuse %q: %v", key, err)
		}
	}
}

// The new public keys are refused in the internal part: canary_rerun moves
// production, and canary_required is a reviewed flip, so neither may ever
// ride an unreviewed Vault write.
func TestLoadEnvConfigRefusesNewPublicKeysInInternal(t *testing.T) {
	for _, key := range []string{
		"canary_command: ./staging-tests/canary.sh\n",
		"canary_required: false\n",
		"canary_rerun: v0.1.0\n",
		"suite_model_credential: name\n",
		"suite_k8s_secret_ref: secret/key\n",
	} {
		t.Setenv("PROMOTER_CONFIG", envConfigPublic)
		t.Setenv("PROMOTER_INTERNAL", envConfigInternal+key)
		_, err := LoadEnvConfig()
		if err == nil || !strings.Contains(err.Error(), strings.Split(key, ":")[0]) {
			t.Fatalf("the internal part must refuse %q: %v", key, err)
		}
	}
}

// canary_rerun must be a full tag, like start_after: a typo in a line that
// moves production must never silently do nothing.
func TestCanaryRerunMustBeFullTag(t *testing.T) {
	t.Setenv("PROMOTER_CONFIG", envConfigPublic+"canary_rerun: 0.1.0\n")
	t.Setenv("PROMOTER_INTERNAL", envConfigInternal)
	_, err := LoadEnvConfig()
	if err == nil || !strings.Contains(err.Error(), "canary_rerun") {
		t.Fatalf("a version without the v must be refused: %v", err)
	}
}

// The canary defaults: the same command as the suite's canary script, a
// run bounded like a suite run, and a short retry pause.
func TestCanaryDefaults(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/config"
	if err := os.WriteFile(path, []byte(strings.Join([]string{
		"github_repo: alcove-ai/alcove",
		"gitlab_api: https://gitlab.example/api/v4",
		"upstream_project: service/app-interface",
		"fork_project: hosted-pulp/app-interface",
		"deploy_file: data/deploy.yml",
		"staging_namespace: pulp-stage.example-a.yml",
		"production_namespace: pulp-stage.example-b.yml",
		"staging_health_url: https://stage.example/api/v1/health",
		"production_health_url: https://prod.example/api/v1/health",
		"suite_command: ./staging-tests/run.sh",
		"state_file: " + dir + "/state.json",
		"start_after: v0.63.5",
	}, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CanaryCommand != "./staging-tests/canary.sh" {
		t.Fatalf("canary_command default wrong: %q", cfg.CanaryCommand)
	}
	if cfg.CanaryTimeout != 15*time.Minute {
		t.Fatalf("canary_timeout default wrong: %s", cfg.CanaryTimeout)
	}
	if cfg.CanaryRetryAfter != 10*time.Minute {
		t.Fatalf("canary_retry_after default wrong: %s", cfg.CanaryRetryAfter)
	}
}

// A half-set model or k8s group must load, not fail: the Vault entry and
// the deployment manifest never change in the same moment, so whichever
// half arrives first would crash-loop a refusing pod until the other
// follows. Instead the half-set group logs one clear line naming the
// missing key and is left off (its check skips visibly), and a whole group
// works exactly as before with nothing logged.
func TestModelAndK8sKeysHalfSetLoadWithAWarning(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	base := func(pubExtra, intExtra string) Config {
		t.Helper()
		t.Setenv("PROMOTER_CONFIG", envConfigPublic+pubExtra)
		t.Setenv("PROMOTER_INTERNAL", envConfigInternal+intExtra)
		cfg, err := LoadEnvConfig()
		if err != nil {
			t.Fatalf("a half-set group must load: %v", err)
		}
		return cfg
	}
	// The manifest half of the model group first: the JSON is still missing.
	cfg := base("suite_model_credential: test-model\nsuite_model_project: proj\nsuite_model_region: us-east1\n", "")
	if cfg.SuiteModelCredential != "" || cfg.SuiteModelProject != "" || cfg.SuiteModelRegion != "" || cfg.SuiteModelCredentialJSON != "" {
		t.Fatalf("the half-set model group must be left off, got %+v", cfg)
	}
	if !strings.Contains(buf.String(), "suite_model_credential_json") {
		t.Fatalf("the line must name the missing key, got %q", buf.String())
	}
	// The Vault half of the model group first: the JSON without its public
	// keys.
	buf.Reset()
	cfg = base("", "suite_model_credential_json: {\"type\":\"service_account\"}\n")
	if cfg.SuiteModelCredentialJSON != "" {
		t.Fatalf("the half-set model group must be left off, got %+v", cfg)
	}
	if !strings.Contains(buf.String(), "suite_model_credential is unset") {
		t.Fatalf("the line must name the missing key, got %q", buf.String())
	}
	// The k8s pair, each half.
	buf.Reset()
	cfg = base("suite_k8s_secret_ref: secret/key\n", "")
	if cfg.SuiteK8sSecretRef != "" || cfg.SuiteK8sCredentialValue != "" {
		t.Fatalf("the half-set k8s pair must be left off, got %+v", cfg)
	}
	if !strings.Contains(buf.String(), "suite_k8s_credential_value") {
		t.Fatalf("the line must name the missing key, got %q", buf.String())
	}
	buf.Reset()
	cfg = base("", "suite_k8s_credential_value: dummy\n")
	if cfg.SuiteK8sSecretRef != "" || cfg.SuiteK8sCredentialValue != "" {
		t.Fatalf("the half-set k8s pair must be left off, got %+v", cfg)
	}
	if !strings.Contains(buf.String(), "suite_k8s_secret_ref") {
		t.Fatalf("the line must name the missing key, got %q", buf.String())
	}
	// Whole: loads clean with no warning, and every key lands where it
	// belongs. The JSON and the dummy value are internal keys, so they ride
	// the Secret part.
	buf.Reset()
	cfg = base(
		"suite_model_credential: test-model\nsuite_model_project: proj\nsuite_model_region: us-east1\nsuite_k8s_secret_ref: secret/key\n",
		"suite_model_credential_json: {\"type\":\"service_account\"}\nsuite_k8s_credential_value: dummy\n")
	if cfg.SuiteModelCredential != "test-model" || cfg.SuiteModelProject != "proj" || cfg.SuiteModelRegion != "us-east1" {
		t.Fatalf("model keys wrong: %+v", cfg)
	}
	if cfg.SuiteModelCredentialJSON == "" || cfg.SuiteK8sSecretRef != "secret/key" || cfg.SuiteK8sCredentialValue != "dummy" {
		t.Fatalf("k8s and json keys wrong: %+v", cfg)
	}
	if buf.String() != "" {
		t.Fatalf("a whole group must log nothing, got %q", buf.String())
	}
}

// A realistic one-line service-account JSON survives PROMOTER_INTERNAL
// unchanged: escaped newlines inside the private key, colons in the value
// (the parser cuts at the first one only), and '#' characters that are not
// comments (only a whole line starting with '#' is one).
func TestServiceAccountJSONPassesThroughInternalUnchanged(t *testing.T) {
	sa := `{"type":"service_account","project_id":"proj-123","private_key_id":"a1#b2","private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvQ#IvB\n-----END PRIVATE KEY-----\n","client_email":"svc#acc@proj-123.iam.gserviceaccount.com","client_id":"123","auth_uri":"https://accounts.google.com/o/oauth2/auth","token_uri":"https://oauth2.googleapis.com/token"}`
	t.Setenv("PROMOTER_CONFIG", envConfigPublic+
		"suite_model_credential: test-model\nsuite_model_project: proj-123\nsuite_model_region: us-east5\n")
	t.Setenv("PROMOTER_INTERNAL", envConfigInternal+"suite_model_credential_json: "+sa+"\n")
	cfg, err := LoadEnvConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SuiteModelCredentialJSON != sa {
		t.Fatalf("the JSON must pass through unchanged:\n got %q\nwant %q", cfg.SuiteModelCredentialJSON, sa)
	}
}

// --- the suite runner's new environment ---

// The suite gets the model credential NAME, the k8s pair, and the canary's
// required flag — and never the service-account JSON or the promoter's own
// environment. Same repo-with-tag shape as the suite env tests.
func TestSuiteRunnerPassesModelAndK8sEnv(t *testing.T) {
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
	script := "#!/bin/sh\nenv\n"
	if err := os.WriteFile(repo+"/staging-tests/run.sh", []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	run("add", "staging-tests")
	run("commit", "-qm", "suite")
	run("tag", "v0.1.0")

	// The JSON sits in the promoter's own environment; the runner is
	// handed only the name.
	t.Setenv("PROMOTER_INTERNAL", "sa-json-secret-value")
	s := SuiteRunner{
		RepoURL:            "file://" + repo,
		Command:            "./staging-tests/run.sh",
		Timeout:            time.Minute,
		Mode:               "report",
		ModelCredential:    "test-model",
		K8sSecretRef:       "test-secret/test-key",
		K8sCredentialValue: "dummy-value",
		CanaryRequired:     true,
	}
	out, err := s.Run("v0.1.0", "https://stage.example", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ALCOVE_SUITE_MODEL_CREDENTIAL=test-model",
		"ALCOVE_SUITE_K8S_SECRET_REF=test-secret/test-key",
		"ALCOVE_SUITE_K8S_CREDENTIAL_VALUE=dummy-value",
		"ALCOVE_CANARY_REQUIRED=1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("suite env must contain %s; output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "sa-json-secret-value") {
		t.Fatalf("the service-account JSON must never reach the suite; output:\n%s", out)
	}
	// Without the settings the variables never reach the suite.
	s.ModelCredential, s.K8sSecretRef, s.K8sCredentialValue, s.CanaryRequired = "", "", "", false
	out, err = s.Run("v0.1.0", "https://stage.example", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{
		"ALCOVE_SUITE_MODEL_CREDENTIAL=",
		"ALCOVE_SUITE_K8S_SECRET_REF=",
		"ALCOVE_SUITE_K8S_CREDENTIAL_VALUE=",
		"ALCOVE_CANARY_REQUIRED=",
	} {
		if strings.Contains(out, absent) {
			t.Fatalf("unset settings must not pass %s; output:\n%s", absent, out)
		}
	}
}

// --- provisioning failures ---

// failBridge refuses every provisioning, the way a 409, a bad service
// account or an unexpected Bridge answer would.
type failBridge struct{}

func (failBridge) EnsureModelCredential(name, projectID, region, credentialJSON string) error {
	return errors.New("provisioning refused: the team already has an LLM credential")
}

// A failed provisioning must not stop the release: the model-call check is
// report-only, so it fails by itself in the suite's report while the
// release goes green on staging. Ten bad provisioning ticks must never end
// in tick_failures over a check that decides nothing.
func TestProvisioningFailureDoesNotStopTheRelease(t *testing.T) {
	var logs []string
	s := newStack(t, "v0.1.0", func(c *Config) {
		c.SuiteModelCredential = "test-model"
		c.SuiteModelProject = "proj"
		c.SuiteModelRegion = "us-east1"
	})
	s.p.Logf = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	s.p.Bridge = failBridge{}
	mergeAll(s, "v0.1.0")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph == PhaseStopped || ph == PhaseProdHold {
		t.Fatalf("the release must not stop on a provisioning failure, got %q (note %q)",
			ph, s.state.Get("v0.1.0").Note)
	}
	st := s.state.Get("v0.1.0")
	if st.FailCount != 0 || st.LastError != "" {
		t.Fatalf("a provisioning failure must not count as a tick failure: %+v", st)
	}
	var warned bool
	for _, l := range logs {
		if strings.Contains(l, "running the suite anyway") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("the log must say the suite ran anyway, got %v", logs)
	}
}

// The runner's error names the run it judged: the same Run serves the
// staging suite and the production canary, and a hold's wake must say
// which one was red.
func TestRunnerErrorNamesTheRun(t *testing.T) {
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
	// The script fails, so Run returns its "failed" error with the label.
	if err := os.WriteFile(repo+"/staging-tests/run.sh", []byte("#!/bin/sh\nexit 3\n"), 0755); err != nil {
		t.Fatal(err)
	}
	run("add", "staging-tests")
	run("commit", "-qm", "suite")
	run("tag", "v0.1.0")

	s := SuiteRunner{
		RepoURL: "file://" + repo,
		Command: "./staging-tests/run.sh",
		Timeout: time.Minute,
		Mode:    "report",
		Label:   "canary",
	}
	_, err := s.Run("v0.1.0", "https://prod.example", time.Time{})
	if err == nil || !strings.HasPrefix(err.Error(), "canary failed:") {
		t.Fatalf("the canary's error must say canary, got %v", err)
	}
	s.Label = ""
	_, err = s.Run("v0.1.0", "https://stage.example", time.Time{})
	if err == nil || !strings.HasPrefix(err.Error(), "staging suite failed:") {
		t.Fatalf("the default error must say staging suite, got %v", err)
	}
}

// --- the Bridge client ---

// fakeBridge serves the login and credentials endpoints with the shapes
// recorded from the live Bridge.
type fakeBridge struct {
	mu          sync.Mutex
	srv         *httptest.Server
	Creds       []bridgeCredential
	FailNext409 bool
	// Bodies of the credential creates, decoded, in order.
	Creates []map[string]string
	// Deletes, by id, in order.
	Deletes []string
}

func newFakeBridge(t *testing.T) *fakeBridge {
	f := &fakeBridge{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/api/v1/auth/login"):
			var req struct{ Username, Password string }
			json.NewDecoder(r.Body).Decode(&req)
			if req.Username != "suite" || req.Password != "s3cret" {
				w.WriteHeader(401)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"token": "btok", "username": req.Username})
		case strings.HasSuffix(r.URL.Path, "/api/v1/credentials") && r.Method == http.MethodGet:
			if r.Header.Get("Authorization") != "Bearer btok" {
				w.WriteHeader(401)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"credentials": f.Creds, "count": len(f.Creds)})
		case strings.HasSuffix(r.URL.Path, "/api/v1/credentials") && r.Method == http.MethodPost:
			if r.Header.Get("Authorization") != "Bearer btok" {
				w.WriteHeader(401)
				return
			}
			var req map[string]string
			json.NewDecoder(r.Body).Decode(&req)
			f.Creates = append(f.Creates, req)
			if f.FailNext409 {
				f.FailNext409 = false
				w.WriteHeader(409)
				json.NewEncoder(w).Encode(map[string]any{
					"error":               "you already have an LLM credential configured",
					"existing_credential": "someone-elses",
				})
				return
			}
			f.Creds = append(f.Creds, bridgeCredential{ID: "new-1", Name: req["name"], Provider: req["provider"]})
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(map[string]any{"id": "new-1", "name": req["name"]})
		case strings.Contains(r.URL.Path, "/api/v1/credentials/") && r.Method == http.MethodDelete:
			if r.Header.Get("Authorization") != "Bearer btok" {
				w.WriteHeader(401)
				return
			}
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/credentials/"), "/")
			f.Deletes = append(f.Deletes, id)
			var kept []bridgeCredential
			for _, c := range f.Creds {
				if c.ID != id {
					kept = append(kept, c)
				}
			}
			f.Creds = kept
			json.NewEncoder(w).Encode(map[string]bool{"deleted": true})
		default:
			w.WriteHeader(404)
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func TestBridgeClientProvisionsModelCredential(t *testing.T) {
	f := newFakeBridge(t)
	var logs []string
	c := &BridgeClient{
		BaseURL: f.srv.URL, Username: "suite", Password: "s3cret",
		Logf: func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) },
	}
	if err := c.EnsureModelCredential("test-model", "proj", "us-east1", `{"type":"service_account"}`); err != nil {
		t.Fatal(err)
	}
	if len(f.Creates) != 1 {
		t.Fatalf("want one create, got %d", len(f.Creates))
	}
	create := f.Creates[0]
	for k, want := range map[string]string{
		"name": "test-model", "provider": "google-vertex", "auth_type": "service_account",
		"project_id": "proj", "region": "us-east1", "credential": `{"type":"service_account"}`,
	} {
		if create[k] != want {
			t.Fatalf("create %q = %q, want %q", k, create[k], want)
		}
	}
	// The service-account JSON reached the Bridge, but no log line carries
	// it: the log is the pod log, and the JSON is a real credential.
	for _, line := range logs {
		if strings.Contains(line, "service_account") && strings.Contains(line, "credential") {
			t.Fatalf("a log line leaks the credential JSON: %q", line)
		}
	}
	// A leftover credential of the same name is deleted and recreated, so
	// a rotated service account replaces its own older version instead of
	// failing on the one-LLM-per-team rule.
	f.mu.Lock()
	f.Creds = []bridgeCredential{{ID: "old-1", Name: "test-model", Provider: "google-vertex"}}
	f.mu.Unlock()
	if err := c.EnsureModelCredential("test-model", "proj", "us-east1", `{"type":"service_account","rotated":true}`); err != nil {
		t.Fatal(err)
	}
	if len(f.Deletes) != 1 || f.Deletes[0] != "old-1" {
		t.Fatalf("the same-name credential must be deleted first, got %v", f.Deletes)
	}
	// A DIFFERENT existing LLM credential is the 409: a real conflict for a
	// person, never something the promoter deletes around.
	f.mu.Lock()
	f.Creds = []bridgeCredential{{ID: "other-1", Name: "someone-elses", Provider: "anthropic"}}
	f.FailNext409 = true
	f.mu.Unlock()
	err := c.EnsureModelCredential("test-model", "proj", "us-east1", `{"type":"service_account"}`)
	if err == nil || !strings.Contains(err.Error(), "someone-elses") {
		t.Fatalf("the 409 must name the existing credential: %v", err)
	}
	if len(f.Deletes) != 1 {
		t.Fatalf("the promoter must not delete a credential it does not own, deletes=%v", f.Deletes)
	}
}

// --- the runner must carry every setting canary.sh needs ---

// canaryManifestConfig is the deployment manifest's config shape (public
// keys plus the internal keys LoadConfig accepts from one file), carrying
// every key the canary's three checks read.
const canaryManifestConfig = `
github_repo: alcove-ai/alcove
gitlab_api: https://gitlab.example.com/api/v4
upstream_project: service/app-interface
fork_project: hosted-pulp/app-interface
upstream_branch: master
deploy_file: data/services/pulp/deploy-alcove.yml
staging_namespace: crcs02ue1
production_namespace: crcp01ue1
staging_health_url: https://staging.example.com/api/v1/health
production_health_url: https://production.example.com/api/v1/health
suite_command: ./staging-tests/run.sh
state_file: /var/lib/promoter/state.json
start_after: v0.63.5
suite_fixture_repo_url: https://github.com/alcove-ai/alcove
suite_fixture_repo_ref: staging-suite-fixture
suite_fixture_slot: 300
suite_gitlab_url: https://gitlab.example.com
suite_gitlab_project: hosted-pulp/alcove-suite-fixture
suite_gitlab_token: glpat-test
canary_command: ./staging-tests/canary.sh
canary_timeout: 15m
canary_retry_after: 10m
canary_test_username: canary-user
canary_test_password: canary-pass
`

// A config loaded with the same keys as the deployment manifest must put
// every setting canary.sh needs for its three checks into the runner's
// environment. The first automatic canary run skipped gitlab-publish and
// workflow-run on every release because buildCanaryRunner dropped the
// fixture repo URL while the config had it; this test fails on that code.
func TestCanaryRunnerCarriesEverySettingCanaryShNeeds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "promoter.yaml")
	if err := os.WriteFile(path, []byte(canaryManifestConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	r := buildCanaryRunner(cfg)
	env := r.buildEnv("https://production.example.com", "v0.63.34", time.Now())

	has := func(want string) bool {
		for _, e := range env {
			if e == want {
				return true
			}
		}
		return false
	}
	for _, want := range []string{
		// health and version
		"ALCOVE_TARGET_URL=https://production.example.com",
		"ALCOVE_EXPECTED_VERSION=0.63.34",
		// the sign-in check
		"ALCOVE_STAGING_TEST_USERNAME=canary-user",
		"ALCOVE_STAGING_TEST_PASSWORD=canary-pass",
		// gitlab-publish
		"ALCOVE_SUITE_GITLAB_URL=https://gitlab.example.com",
		"ALCOVE_SUITE_GITLAB_PROJECT=hosted-pulp/alcove-suite-fixture",
		"ALCOVE_SUITE_GITLAB_TOKEN=glpat-test",
		// gitlab-publish's and workflow-run's fixture agents
		"ALCOVE_SUITE_FIXTURE_REPO_URL=https://github.com/alcove-ai/alcove",
	} {
		if !has(want) {
			t.Errorf("the canary environment is missing %q; env:\n%s", want, strings.Join(env, "\n"))
		}
	}
	// canary.sh reads none of these; passing them would couple the canary
	// to the staging schedule checks' settings.
	for _, unwanted := range []string{
		"ALCOVE_SUITE_FIXTURE_REPO_REF=",
		"ALCOVE_SUITE_FIXTURE_SLOT=",
		"ALCOVE_SUITE_FIXTURE_TIMEOUT=",
		"ALCOVE_SUITE_JUDGE_WINDOW=",
		"ALCOVE_SUITE_STATE_FILE=",
		"ALCOVE_CANARY_REQUIRED=",
		"ALCOVE_SUITE_MODEL_CREDENTIAL=",
		"ALCOVE_SUITE_K8S_SECRET_REF=",
	} {
		for _, e := range env {
			if strings.HasPrefix(e, unwanted) {
				t.Errorf("the canary environment must not carry %q (canary.sh does not read it)", e)
			}
		}
	}
}

// --- skipped checks must be named ---

// A canary run with skips names the skipped checks in the promoter log and
// in the release record, so a run like the first automatic one (1 passed,
// 2 skipped) cannot be read as a full pass.
func TestCanarySkipsAreNamedInTheLogAndRecord(t *testing.T) {
	s, canary := newCanaryStack(t, "v0.1.0", nil)
	var logs []string
	s.p.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	canary.Verdicts["v0.1.0"] = canaryVerdict{Out: "PASS: healthy on 0.1.0\n" +
		"REPORT: SKIP gitlab-publish: ALCOVE_SUITE_FIXTURE_REPO_URL unset\n" +
		"REPORT: SKIP workflow-run: ALCOVE_SUITE_FIXTURE_REPO_URL unset\n" +
		"REPORT: canary checks: 1 passed, 0 failed, 2 skipped\n"}
	mergeAll(s, "v0.1.0")
	if err := s.p.Tick(); err != nil {
		t.Fatal(err)
	}
	if ph := s.phase("v0.1.0"); ph != PhaseDone {
		t.Fatalf("a passing-with-skips canary must complete the release, got %q", ph)
	}
	want := "(skipped: gitlab-publish, workflow-run)"
	if got := s.state.Get("v0.1.0").Canary; !strings.Contains(got, want) {
		t.Fatalf("the record must name the skipped checks, got %q", got)
	}
	var statusSeen string
	for _, st := range s.gh.statuses() {
		if strings.HasPrefix(st, "alcove-promoter/production success ") {
			statusSeen = st
		}
	}
	if !strings.Contains(statusSeen, want) {
		t.Fatalf("the production status must name the skipped checks, got %q", statusSeen)
	}
	var logSeen bool
	for _, l := range logs {
		if strings.Contains(l, "passed with skipped checks: gitlab-publish, workflow-run") {
			logSeen = true
		}
	}
	if !logSeen {
		t.Fatalf("the log must name the skipped checks; logs:\n%s", strings.Join(logs, "\n"))
	}
}
