package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// errSuiteMissing reports that the release tag predates the staging suite:
// the clone at that tag has no suite file to run. Only a rehearsal may
// assume its result; a real promotion still fails on it.
var errSuiteMissing = errors.New("tag predates the staging suite")

// SuiteRunner clones the product repo at the release tag and runs the
// staging suite from it. The suite decides pass or fail; the promoter never
// second-guesses it, and after a restart it runs the suite again.
type SuiteRunner struct {
	// RepoURL is the public clone URL of the product repo.
	RepoURL string
	// Command runs with cwd = the cloned repo, e.g. "./staging-tests/run.sh".
	Command string
	// TargetURL is passed to the suite as ALCOVE_TARGET_URL.
	TargetURL string
	// Timeout bounds one suite run.
	Timeout time.Duration
	// SuiteMode is passed as ALCOVE_SUITE_MODE: report (work checks only
	// report) or decide (they fail the suite). Flipping it is a reviewed
	// config change, not a secret write.
	Mode string
	// TestUser and TestPass are the ordinary staging test login, passed as
	// ALCOVE_STAGING_TEST_USERNAME/PASSWORD. The suite gets only these two
	// values: the runner's own tokens stay out of its environment below.
	TestUser string
	TestPass string
	// SuiteGitlabURL, SuiteGitlabProject and SuiteGitlabToken point at the
	// throwaway GitLab test project the suite's gitlab-publish and
	// workflow-run checks (goal 11 lines 6 and 7) publish to and read back
	// from, passed as ALCOVE_SUITE_GITLAB_URL/PROJECT/TOKEN. The URL and
	// the project come from the reviewed public part of the config; the
	// token is a seventh internal key, a project access token on that one
	// empty project. All three are optional and all-or-nothing in effect:
	// while any is empty the suite skips both checks with a visible line
	// naming the missing keys, so releases keep flowing in the window
	// before the token lands in the Vault entry (only after this promoter
	// version is live, like the test login before it).
	SuiteGitlabURL     string
	SuiteGitlabProject string
	SuiteGitlabToken   string
	// Fixture settings for the suite's schedule checks (the fixture agent
	// the staging Bridge must schedule on its own). While FixtureRepoURL is
	// empty the suite skips both schedule checks (a visible SKIP beside the
	// other results), so releases keep flowing in the window before the
	// keys reach the deployment manifest. Like suite_mode, the keys ride in
	// the same pull request as the image pin that reads them: the promoter
	// version running before this one refuses any key it does not know.
	// FixtureRepoURL is passed as ALCOVE_SUITE_FIXTURE_REPO_URL; the rest
	// only pass when set, and the suite's own defaults apply otherwise.
	FixtureRepoURL string
	FixtureRepoRef string
	FixtureSlot    int // seconds
	FixtureTimeout int // seconds
	JudgeWindow    int // seconds
	StateFile      string
	// ModelCredential is the NAME of the model provider credential the
	// promoter provisions into the staging Bridge for the suite's
	// model-call check (goal 11 line 4), passed as
	// ALCOVE_SUITE_MODEL_CREDENTIAL. Only the name passes: the
	// service-account JSON stays in the promoter's own environment and
	// never reaches the suite. While empty the check skips visibly.
	ModelCredential string
	// K8sSecretRef and K8sCredentialValue are the k8s-secret test pair for
	// the suite's k8s-cred-run check: the "<secret>/<key>" reference and
	// the dummy value that key must carry. The reference is public config
	// naming a dummy; the value is a Secret value, passed only as the
	// comparison variable ALCOVE_SUITE_K8S_CREDENTIAL_VALUE. While either
	// is empty the check skips visibly.
	K8sSecretRef       string
	K8sCredentialValue string
	// CanaryRequired adds ALCOVE_CANARY_REQUIRED=1 to the environment: a
	// canary SKIP (no test login, no GitLab keys) then counts as a
	// failure instead of a pass. Only the canary runner sets it.
	CanaryRequired bool
	// Label names the runner in its error text ("staging suite failed",
	// "canary failed"): the same Run serves the staging suite and the
	// production canary, and a hold's wake must say which one was red.
	// Empty means the staging suite.
	Label string
}

// Run clones the tag and runs the suite. Exit 0 is pass; anything else,
// including a clone failure, is a failed suite. It returns the suite's whole
// output (the suite masks its own credentials before printing) so the caller
// can log it and carry its REPORT summary into the staging status text.
//
// deployedAt is the epoch the caller saw the target install come up on this
// tag (the moment health went green); it passes as
// ALCOVE_SUITE_DEPLOYED_AT, which the suite's schedule-survival check needs
// to judge only slots from the one before this deploy onward. A zero time
// (the rehearsal branch, where nothing is deployed) passes nothing and the
// check skips itself.
func (s SuiteRunner) Run(tag, targetURL string, deployedAt time.Time) (string, error) {
	dir, err := os.MkdirTemp("", "alcove-suite-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)

	clone := exec.Command("git", "clone", "--quiet", "--depth", "1", "--branch", tag, s.RepoURL, dir)
	if out, err := clone.CombinedOutput(); err != nil {
		return "", fmt.Errorf("clone %s at %s: %v: %s", s.RepoURL, tag, err, out)
	}

	// A tag older than the suite directory has no file to run: report that
	// as errSuiteMissing instead of a bare exec failure, so the caller can
	// tell an old release from a broken suite.
	cmdPath := strings.Fields(s.Command)
	if len(cmdPath) == 0 {
		return "", fmt.Errorf("empty suite command")
	}
	if _, err := os.Stat(filepath.Join(dir, cmdPath[0])); err != nil {
		return "", fmt.Errorf("%w: %s has no %s", errSuiteMissing, tag, s.Command)
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.Command)
	cmd.Dir = dir
	cmd.Env = s.buildEnv(targetURL, tag, deployedAt)
	out, err := cmd.CombinedOutput()
	if err != nil {
		label := s.Label
		if label == "" {
			label = "staging suite"
		}
		return string(out), fmt.Errorf("%s failed: %v: %s", label, err, out)
	}
	return string(out), nil
}

// buildEnv assembles the suite script's environment. It is a method of its
// own so a test can assert, from a config exactly like the deployment
// manifest's, that every setting the script needs reaches it — the canary
// once skipped both GitLab checks on every run because the runner silently
// dropped one.
func (s SuiteRunner) buildEnv(targetURL, tag string, deployedAt time.Time) []string {
	// The suite gets a minimal environment on purpose: this pod's tokens
	// (GITLAB_TOKEN, GH_TOKEN, the internal config) must never reach the
	// suite script. Only the path, the home the tools need, the suite's
	// own variables and the test login pass. The test login is an ordinary
	// non-admin staging user, and it is all the suite holds: the promoter
	// keeps its own identities to itself.
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"ALCOVE_TARGET_URL=" + targetURL,
		"ALCOVE_EXPECTED_VERSION=" + trimV(tag),
		"ALCOVE_SUITE_MODE=" + s.Mode,
		"ALCOVE_STAGING_TEST_USERNAME=" + s.TestUser,
		"ALCOVE_STAGING_TEST_PASSWORD=" + s.TestPass,
	}
	// The schedule checks' settings, only when configured: unset means the
	// suite skips them, exactly like the test login before them. The state
	// file and the deploy epoch pass independently of the fixture settings
	// so a partial configuration skips only what it cannot run.
	if s.FixtureRepoURL != "" {
		env = append(env, "ALCOVE_SUITE_FIXTURE_REPO_URL="+s.FixtureRepoURL)
		if s.FixtureRepoRef != "" {
			env = append(env, "ALCOVE_SUITE_FIXTURE_REPO_REF="+s.FixtureRepoRef)
		}
		if s.FixtureSlot > 0 {
			env = append(env, "ALCOVE_SUITE_FIXTURE_SLOT="+strconv.Itoa(s.FixtureSlot))
		}
		if s.FixtureTimeout > 0 {
			env = append(env, "ALCOVE_SUITE_FIXTURE_TIMEOUT="+strconv.Itoa(s.FixtureTimeout))
		}
	}
	if s.SuiteGitlabURL != "" {
		env = append(env, "ALCOVE_SUITE_GITLAB_URL="+s.SuiteGitlabURL)
	}
	if s.SuiteGitlabProject != "" {
		env = append(env, "ALCOVE_SUITE_GITLAB_PROJECT="+s.SuiteGitlabProject)
	}
	if s.SuiteGitlabToken != "" {
		env = append(env, "ALCOVE_SUITE_GITLAB_TOKEN="+s.SuiteGitlabToken)
	}
	if s.JudgeWindow > 0 {
		env = append(env, "ALCOVE_SUITE_JUDGE_WINDOW="+strconv.Itoa(s.JudgeWindow))
	}
	if s.StateFile != "" {
		env = append(env, "ALCOVE_SUITE_STATE_FILE="+s.StateFile)
	}
	// The model credential passes as a name only: the service-account JSON
	// lives in the promoter's own environment (a Vault-backed internal key)
	// and must never reach the suite, which runs as the same user.
	if s.ModelCredential != "" {
		env = append(env, "ALCOVE_SUITE_MODEL_CREDENTIAL="+s.ModelCredential)
	}
	if s.K8sSecretRef != "" {
		env = append(env, "ALCOVE_SUITE_K8S_SECRET_REF="+s.K8sSecretRef)
		env = append(env, "ALCOVE_SUITE_K8S_CREDENTIAL_VALUE="+s.K8sCredentialValue)
	}
	if s.CanaryRequired {
		env = append(env, "ALCOVE_CANARY_REQUIRED=1")
	}
	if !deployedAt.IsZero() {
		env = append(env, "ALCOVE_SUITE_DEPLOYED_AT="+strconv.FormatInt(deployedAt.Unix(), 10))
	}
	return env
}

func trimV(tag string) string {
	if len(tag) > 0 && tag[0] == 'v' {
		return tag[1:]
	}
	return tag
}

// Suite is one run of the staging suite against a target. The returned
// string is the suite's output; the error decides the release.
type Suite interface {
	// Run(tag, targetURL, deployedAt): deployedAt is zero when nothing
	// was deployed (rehearsal).
	Run(tag, targetURL string, deployedAt time.Time) (string, error)
}
