package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// shakedownContext is the commit-status context the shakedown posts its
// verdict under, on the tag's commit — the same commit the staging status
// goes on, so the two read side by side. It is a report for people, never
// an input: the line and the promote logic never read it, and neither does
// anything that wakes a person on it.
const shakedownContext = "alcove-promoter/shakedown"

// The shakedown: while suite_shakedown_slots is set, the promoter runs the
// suite's schedule checks on its own, outside any release, against the
// version staging already has. Two runs in report mode with the shakedown's
// own state file: the first records the walk's baseline, the promoter then
// waits the configured slots plus the slack, and the second judges every
// slot between the two with the deploy time set to the first run. The
// result is logged and posted as a commit status on the tag's commit
// (pending while it runs, success or failure with the verified count at
// the end), and no release state is touched: a red shakedown is a
// finding for the pin decision, never a stopped release. While the key is
// set, release runs get no fixture settings, so the schedule checks keep
// skipping and releases keep flowing.

// shakedownSlackSec is the suite's dispatch slack: a healthy run is
// dispatched inside it, and a slot's count is final once its start plus the
// slack has passed (the suite's walk uses the same number as its default).
// The shakedown waits it beside the slots so every slot between the two
// runs has a final count when the second one starts.
const shakedownSlackSec = 150

// shakedownSleep is time.Sleep; the tests stub it, because the real wait
// is the whole shakedown long.
var shakedownSleep = time.Sleep

// shakedownStateFile keeps the shakedown's walk state apart from the
// release walk's own file: the shakedown must touch no release state, the
// suite's included.
func shakedownStateFile(suiteStateFile string) string {
	return suiteStateFile + ".shakedown"
}

// shakedownWaitSec is how long the promoter waits between the two runs:
// the slots to judge plus the slack.
func shakedownWaitSec(slots, slotSec int) int {
	return slots*slotSec + shakedownSlackSec
}

// shakedownJudgeWindowSec is the judge window the shakedown runs with: the
// whole wait plus room for the first run's own settling (its schedule
// checks take up to a slot plus a run timeout) and the second run's
// newest-slot finality, so the second run's window surely contains every
// slot between the two runs whatever else the config says.
func shakedownJudgeWindowSec(slots, slotSec, timeoutSec int) int {
	return shakedownWaitSec(slots, slotSec) + 2*(shakedownSlackSec+slotSec) + timeoutSec
}

// buildSuiteRunner assembles the release suite runner. While the shakedown
// key is set, release runs get no fixture settings — the schedule checks
// keep skipping and releases keep flowing — so the settings reach release
// runs only in the pin pull request that removes the key after a green
// shakedown.
func buildSuiteRunner(cfg Config) SuiteRunner {
	r := SuiteRunner{
		RepoURL:            fmt.Sprintf("https://github.com/%s.git", cfg.GitHubRepo),
		Command:            cfg.SuiteCommand,
		Timeout:            cfg.SuiteTimeout,
		Mode:               cfg.SuiteMode,
		TestUser:           cfg.SuiteTestUser,
		TestPass:           cfg.SuiteTestPass,
		SuiteGitlabURL:     cfg.SuiteGitlabURL,
		SuiteGitlabProject: cfg.SuiteGitlabProject,
		SuiteGitlabToken:   cfg.SuiteGitlabToken,
		ModelCredential:    cfg.SuiteModelCredential,
		K8sSecretRef:       cfg.SuiteK8sSecretRef,
		K8sCredentialValue: cfg.SuiteK8sCredentialValue,
	}
	if cfg.SuiteShakedownSlots == 0 {
		r.FixtureRepoURL = cfg.SuiteFixtureRepoURL
		r.FixtureRepoRef = cfg.SuiteFixtureRepoRef
		r.FixtureSlot = cfg.SuiteFixtureSlot
		r.FixtureTimeout = cfg.SuiteFixtureTimeout
		r.JudgeWindow = cfg.SuiteJudgeWindow
		r.StateFile = cfg.SuiteStateFile
	}
	return r
}

// shakedownRunner builds the suite runner the shakedown runs with: report
// mode (a red check is logged, never a decision), the fixture settings
// from the config, the shakedown's own state file, and a judge window that
// covers its whole wait.
func (p *Promoter) shakedownRunner() SuiteRunner {
	return SuiteRunner{
		RepoURL:            fmt.Sprintf("https://github.com/%s.git", p.Cfg.GitHubRepo),
		Command:            p.Cfg.SuiteCommand,
		Timeout:            p.Cfg.SuiteTimeout,
		Mode:               "report",
		TestUser:           p.Cfg.SuiteTestUser,
		TestPass:           p.Cfg.SuiteTestPass,
		SuiteGitlabURL:     p.Cfg.SuiteGitlabURL,
		SuiteGitlabProject: p.Cfg.SuiteGitlabProject,
		SuiteGitlabToken:   p.Cfg.SuiteGitlabToken,
		FixtureRepoURL:     p.Cfg.SuiteFixtureRepoURL,
		FixtureRepoRef:     p.Cfg.SuiteFixtureRepoRef,
		FixtureSlot:        p.Cfg.SuiteFixtureSlot,
		FixtureTimeout:     p.Cfg.SuiteFixtureTimeout,
		StateFile:          shakedownStateFile(p.Cfg.SuiteStateFile),
		JudgeWindow: shakedownJudgeWindowSec(p.Cfg.SuiteShakedownSlots,
			p.Cfg.SuiteFixtureSlot, int(p.Cfg.SuiteTimeout/time.Second)),
	}
}

// survivesVerifiedSlots reads the real number of verified slots from the
// suite's schedule-survives line ("REPORT: PASS schedule-survives: N
// slot(s) verified, ..."). The suite can pass with a smaller number, or
// with none at all ("first observation", "no slots to judge yet" are PASS
// lines with nothing verified), so the REPORT summary line alone cannot
// decide: ok is false unless a verified count is there at all.
func survivesVerifiedSlots(suiteOut string) (n int, ok bool) {
	for _, line := range strings.Split(suiteOut, "\n") {
		line = strings.TrimSpace(line)
		const prefix = "REPORT: PASS schedule-survives: "
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, prefix))
		if len(fields) >= 3 && fields[1] == "slot(s)" &&
			strings.TrimSuffix(fields[2], ",") == "verified" {
			if v, err := strconv.Atoi(fields[0]); err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

// postShakedownStatus posts the shakedown's state on the tag's commit, on
// its own context. Descriptions are short fixed verdicts, never error
// detail (that goes in the pod log); a post that fails is logged and the
// shakedown carries on — the log is the record of last resort, the status
// a convenience for people reading the commit.
func (p *Promoter) postShakedownStatus(sha, state, description string) {
	if sha == "" || p.GH == nil {
		return
	}
	if err := p.GH.PostStatus(sha, shakedownContext, state, description); err != nil {
		p.logf("shakedown: posting the %s status failed: %v", state, err)
	}
}

// Shakedown runs the two suite runs. It is started in its own goroutine by
// main when suite_shakedown_slots is set, once per process, and runs
// beside the release loop. A restart mid-shakedown starts it over; the
// shakedown's state file persists, so the restarted first run continues
// the walk instead of resetting it.
func (p *Promoter) Shakedown() {
	slots := p.Cfg.SuiteShakedownSlots
	if slots <= 0 {
		return
	}
	// The version staging already has; the suite's own first check pins
	// it, so a release landing mid-shakedown fails the second run
	// honestly and the shakedown is simply run again against the new
	// version.
	var tag string
	for tag == "" {
		h, err := p.Staging.fetch()
		if err == nil && h.Status == "healthy" && h.DB && h.Version != "" {
			tag = "v" + strings.TrimPrefix(h.Version, "v")
			break
		}
		p.logf("shakedown: staging not healthy yet (%+v, %v); trying again in %s",
			h, err, p.Cfg.PollInterval)
		shakedownSleep(p.Cfg.PollInterval)
	}
	// The commit the verdict status goes on: the tag's own commit, the
	// same one the staging status is posted to. Without it (or without a
	// GitHub client) the shakedown still runs and the log is the verdict.
	sha := ""
	if p.GH != nil {
		s, err := p.GH.TagCommit(tag)
		if err != nil {
			p.logf("shakedown: cannot resolve the commit for %s; the verdict will live in the log only: %v", tag, err)
		} else {
			sha = s
		}
	}
	p.postShakedownStatus(sha, "pending", "shakedown started against staging's own "+tag)
	suite := p.ShakedownSuite
	if suite == nil {
		suite = p.shakedownRunner()
	}
	p.logf("shakedown: schedule checks against staging's own %s, report mode, state file %s",
		tag, shakedownStateFile(p.Cfg.SuiteStateFile))
	// The deploy time both runs judge against: the first run's start.
	deployedAt := time.Now()
	out, err := suite.Run(tag, baseURL(p.Cfg.StagingHealthURL), deployedAt)
	if strings.TrimSpace(out) != "" {
		p.logf("shakedown: first run output:\n%s", out)
	}
	if err != nil {
		p.logf("SHAKEDOWN FAILED: the first run against %s failed before any slot was judged: %v; no release was touched", tag, err)
		p.postShakedownStatus(sha, "failure", "shakedown failed on "+tag+": first suite run failed")
		return
	}
	if line := reportLine(out); line != "" {
		p.logf("shakedown: first run: %s", line)
	}
	wait := time.Duration(shakedownWaitSec(slots, p.Cfg.SuiteFixtureSlot)) * time.Second
	p.logf("shakedown: waiting %s (%d slots plus the slack) before the second run", wait, slots)
	shakedownSleep(wait)
	out, err = suite.Run(tag, baseURL(p.Cfg.StagingHealthURL), deployedAt)
	if strings.TrimSpace(out) != "" {
		p.logf("shakedown: second run output:\n%s", out)
	}
	if err != nil {
		p.logf("SHAKEDOWN FAILED: the second run against %s failed: %v; no release was touched", tag, err)
		p.postShakedownStatus(sha, "failure", "shakedown failed on "+tag+": second suite run failed")
		return
	}
	line := reportLine(out)
	if line == "" {
		p.logf("SHAKEDOWN FAILED: the second run against %s reported no summary line; no release was touched", tag)
		p.postShakedownStatus(sha, "failure", "shakedown failed on "+tag+": no summary line")
		return
	}
	// Green is the configured number of slots actually verified, with
	// nothing failed and nothing skipped. The count comes from the
	// schedule-survives line, not the config: the suite can pass with
	// fewer slots judged ("first observation", "no slots to judge yet",
	// "newer slots pending" are all PASS lines with nothing or little
	// verified), and a shakedown that judged less than it set out to
	// prove has not proven anything.
	verified, haveCount := survivesVerifiedSlots(out)
	switch {
	case !strings.Contains(line, " 0 failed, 0 skipped"):
		p.logf("SHAKEDOWN NOT GREEN: %s on %s; no release was touched", line, tag)
		p.postShakedownStatus(sha, "failure", "shakedown not green on "+tag+": "+shortVerdict(line))
	case !haveCount:
		p.logf("SHAKEDOWN NOT GREEN: the second run against %s verified no slot count (%s); no release was touched", tag, line)
		p.postShakedownStatus(sha, "failure", "shakedown not green on "+tag+": no verified slot count")
	case verified < slots:
		p.logf("SHAKEDOWN NOT GREEN: %d of %d slots verified on %s (%s); no release was touched", verified, slots, tag, line)
		p.postShakedownStatus(sha, "failure", fmt.Sprintf("shakedown not green on %s: %d of %d slots verified", tag, verified, slots))
	default:
		p.logf("SHAKEDOWN GREEN: %d slots judged on %s: %s; the pin pull request may remove suite_shakedown_slots and turn the real settings on",
			verified, tag, line)
		p.postShakedownStatus(sha, "success", fmt.Sprintf("shakedown green: %d slots verified on %s", verified, tag))
	}
}

// shortVerdict squeezes a REPORT summary line into a status description:
// fixed shape, no error detail, under the 140-character cap.
func shortVerdict(line string) string {
	if i := strings.Index(line, ";"); i >= 0 {
		line = line[:i]
	}
	if len(line) > 100 {
		line = line[:100]
	}
	return line
}
