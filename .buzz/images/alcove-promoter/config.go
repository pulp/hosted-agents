package main

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is a flat key: value file. Deliberately no YAML dependency: the
// whole point of the format is that one line (hold_production) is the only
// approval the flow needs, and it must read as plain text in a diff.
type Config struct {
	// GitHub
	GitHubRepo string // e.g. "alcove-ai/alcove"
	GitHubAPI  string // e.g. "https://api.github.com"

	// GitLab (app-interface fork path)
	GitLabAPI       string // e.g. "https://gitlab.example/api/v4"
	UpstreamProject string // e.g. "service/app-interface"
	ForkProject     string // e.g. "fork/app-interface"
	UpstreamBranch  string // default master
	DeployFile      string // data/services/pulp/deploy-alcove.yml

	// Targets: the two alcove resourceTemplate targets in the deploy file,
	// identified by their namespace file basename (e.g. "pulp-stage.example.yml").
	StagingNamespace    string
	ProductionNamespace string
	StagingHealthURL    string
	ProductionHealthURL string

	// Suite
	SuiteCommand string // run with ALCOVE_TARGET_URL, ALCOVE_EXPECTED_VERSION, cwd = cloned repo at the tag
	// SuiteMode is report or decide: whether the suite's work checks
	// (sign-in, task, cleanup) decide a release or only report beside the
	// health decision. It lives in the public part on purpose: flipping it
	// to decide is a reviewed pull request, not a Vault write.
	SuiteMode string
	// SuiteTestUser and SuiteTestPass are the ordinary staging test user
	// the suite signs in as. Optional: while they are empty the suite
	// skips its work checks (a visible SKIP in the suite output and the
	// staging status text), so releases keep flowing in the window before
	// the credential lands. Order matters: the promoter version running
	// before this one refuses any internal key it does not know, so the
	// two keys go into the Vault entry only after this version is live;
	// until then the pod runs on the four old keys and reports the work
	// checks as not run. They point at the staging install only and can
	// move nothing on production.
	SuiteTestUser string
	SuiteTestPass string
	// The throwaway GitLab test project for the suite's gitlab-publish and
	// workflow-run checks (goal 11 lines 6 and 7). URL and project are
	// public (they name an empty test project, nothing credentialed, like
	// the fixture keys); the token is a project access token on that one
	// project, so it is a seventh internal key and reaches the Vault entry
	// only after this promoter version is live — the version before
	// refuses unknown internal keys. All three optional: while any is
	// empty the suite skips both checks, so releases keep flowing.
	SuiteGitlabURL     string
	SuiteGitlabProject string
	SuiteGitlabToken   string
	// Suite fixture settings: passed to the suite so its schedule checks
	// stop skipping. All optional and all in the public part: they point at
	// public repositories and paths, nothing credentialed. While
	// suite_fixture_repo_url is absent the suite keeps skipping the
	// schedule checks, so releases keep flowing; the keys reach the
	// deployment manifest only in the same pull request as the image pin
	// that reads them, because the version running before this one refuses
	// any key it does not know.
	SuiteFixtureRepoURL string
	SuiteFixtureRepoRef string
	SuiteFixtureSlot    int // seconds
	SuiteFixtureTimeout int // seconds
	SuiteJudgeWindow    int // seconds
	SuiteStateFile      string
	// SuiteShakedownSlots, when above zero, gives the promoter a shakedown
	// of its own, outside any release: two suite runs against the version
	// staging already has, in report mode, with the suite's own state file
	// kept apart, so the schedule checks are proven on a version nobody is
	// shipping before they are allowed to decide anything. While it is set,
	// release runs get no fixture settings and the schedule checks keep
	// skipping; the pin PR after a green shakedown removes the key and
	// turns the real settings on. Public like the rest of the suite keys.
	SuiteShakedownSlots int
	// SuiteTimeout bounds one suite run. The schedule checks add roughly a
	// slot of waiting (sync plus one firing slot plus the run itself), so
	// the default has room for them.
	SuiteTimeout time.Duration

	// The model provider credential for the suite's model-call check (goal
	// 11 line 4). The name and the Vertex project and region are public
	// (they name nothing secret); the service-account JSON is an internal
	// key. The promoter provisions the credential into the staging
	// Bridge for the test team under this name, so the JSON never reaches
	// the suite's environment: the suite gets only the name. While any of
	// the three is unset the suite's model-call check skips with a visible
	// line, so releases keep flowing. The internal key reaches the Vault
	// entry only after this promoter version is live, like the login
	// before it.
	SuiteModelCredential     string
	SuiteModelProject        string
	SuiteModelRegion         string
	SuiteModelCredentialJSON string
	// The k8s-secret test key for the suite's k8s-cred-run check (goal 11
	// line 4). The "<secret>/<key>" reference is public (it names a
	// dummy); the dummy value it must carry is internal, and it reaches
	// the suite only as a comparison variable. While either is unset the
	// check skips visibly.
	SuiteK8sSecretRef       string
	SuiteK8sCredentialValue string

	// --- the production canary (goal 11 criterion 8) ---
	// CanaryCommand runs right after a production release is live: the
	// same runner as the staging suite, cloned at the release tag, with
	// the production install as its target and the canary's own test
	// login. Defaults to ./staging-tests/canary.sh; a tag older than that
	// file skips the canary (logged), because canary_required is flipped
	// on only after the first passing canary, by which time every release
	// tag carries it.
	CanaryCommand string
	// CanaryTimeout bounds one canary run.
	CanaryTimeout time.Duration
	// CanaryRetryAfter is the pause between the canary's first and second
	// run, so an internal-GitLab blip holds nothing. A second failure
	// holds production.
	CanaryRetryAfter time.Duration
	// CanaryRequired, once true, makes a canary SKIP a failure: by then
	// the test user and the GitLab keys exist, and a missing one must
	// never look like a fine release. Off at first; flipped on in the
	// reviewed change that follows the first passing canary. Public on
	// purpose, like suite_mode: flipping it is a pull request, not a
	// Vault write. Passed to the canary as ALCOVE_CANARY_REQUIRED.
	CanaryRequired bool
	// CanaryRerun names a release that is already live on production: the
	// promoter re-runs its canary, and a green re-run lifts a hold set by
	// a canary failure (an outage clears without cutting a new release).
	// The line is consumed on use and must be removed to arm a new one,
	// exactly like unhold_production. Public: it moves production, so it
	// needs a reviewed pull request.
	CanaryRerun string
	// CanaryTestUser and CanaryTestPass are the canary's own plain test
	// login on the production install (never an admin). Internal keys,
	// optional like the staging login: while empty the canary skips
	// visibly and nothing is held, so the promoter can go live before the
	// test user exists.
	CanaryTestUser string
	CanaryTestPass string

	// Behavior
	StateFile          string
	PollInterval       time.Duration
	HealthTimeout      time.Duration
	MRTimeout          time.Duration
	HealthPollInterval time.Duration
	MRPollInterval     time.Duration
	// How long to wait for the release workflow run on the tag to finish
	// building the images before giving up on this release.
	ReleaseRunTimeout time.Duration
	// The one-line hold: when true, no release is promoted to production.
	// The first real release removes this line for good.
	HoldProduction bool
	// The one-line unhold: names the release (tag) that may lift a hold set
	// by a production failure, once that release is green on staging. A hold
	// never lifts by itself.
	UnholdProduction string
	// start_after: releases at or below this tag are ignored completely.
	// A first start must not grind through dozens of old releases — half an
	// hour of check-waiting each — that predate the functional checks; the
	// promoter starts its history here.
	StartAfter string
}

func defaultConfig() Config {
	return Config{
		GitHubAPI:      "https://api.github.com",
		UpstreamBranch: "master",
		StateFile:      "/var/lib/promoter/state.json",
		PollInterval:   2 * time.Minute,
		// Health waits start high on purpose: a merge-to-rollout on the
		// cluster can take far longer than the old 20-minute default, and a
		// timeout here stops the release for good.
		HealthTimeout:      60 * time.Minute,
		MRTimeout:          30 * time.Minute,
		ReleaseRunTimeout:  60 * time.Minute,
		HealthPollInterval: 30 * time.Second,
		MRPollInterval:     30 * time.Second,
	}
}

// internalKeys are the eleven keys that point at the staging and
// production installs or carry a secret. They are the only keys allowed in
// PROMOTER_INTERNAL (a secretKeyRef), and the only keys refused in
// PROMOTER_CONFIG: nobody reviews a Vault write, so hold_production,
// unhold_production, canary_rerun and start_after must always be in the
// reviewed public part, and the internal part must never grow anything
// that moves production. Beyond the seven install and suite keys, the four
// new ones are: the canary's test login on the production install, the
// model provider service-account JSON (a real credential, so it never sits
// in a reviewed pull request), and the dummy value of the k8s-secret test
// key (a Secret value on the staging install, so it stays internal too).
var internalKeys = map[string]bool{
	"staging_namespace":           true,
	"production_namespace":        true,
	"staging_health_url":          true,
	"production_health_url":       true,
	"staging_test_username":       true,
	"staging_test_password":       true,
	"suite_gitlab_token":          true,
	"canary_test_username":        true,
	"canary_test_password":        true,
	"suite_model_credential_json": true,
	"suite_k8s_credential_value":  true,
}

// LoadEnvConfig reads the split configuration: PROMOTER_CONFIG holds the
// public part straight from the deployment manifest (one reviewed pull
// request, one pod restart), PROMOTER_INTERNAL the eleven install and
// secret keys from a single-key Secret mount. The loader refuses the
// eleven in the public part and anything else in the internal part, so
// neither side can quietly grow the other's keys. The eleven are exactly:
// the two namespaces, the two health URLs, the staging test login the
// suite signs in with, the suite's GitLab project access token (it can
// touch only the one empty throwaway test project), the canary's plain
// test login on the production install, the model provider
// service-account JSON, and the dummy value of the k8s-secret test key.
// The logins are ordinary non-admin users; the merge-bot pod mounts the
// same Vault entry and so holds the staging login too, which is inside
// our own trust boundary.
//
// The new keys are optional on purpose: the promoter version running
// before this one refuses any internal key it does not know, so the Vault
// entry keeps exactly the keys the running version knows until this one is
// live, and the loader must start and work with the rest absent. In that
// state the suite and the canary report their work checks as not run and
// releases flow on health alone.
func LoadEnvConfig() (Config, error) {
	cfg := defaultConfig()
	pub, internal := os.Getenv("PROMOTER_CONFIG"), os.Getenv("PROMOTER_INTERNAL")
	if pub == "" && internal == "" {
		return cfg, fmt.Errorf("neither PROMOTER_CONFIG nor PROMOTER_INTERNAL is set")
	}
	if err := parseConfig(&cfg, "PROMOTER_CONFIG", pub, func(key string) bool {
		return !internalKeys[key]
	}); err != nil {
		return cfg, err
	}
	if err := parseConfig(&cfg, "PROMOTER_INTERNAL", internal, func(key string) bool {
		return internalKeys[key]
	}); err != nil {
		return cfg, err
	}
	return validateConfig(cfg, "PROMOTER_CONFIG")
}

// LoadConfig parses the key: value file. Unknown keys are an error: a typo in
// a hold line must never silently do the opposite of what was meant.
func LoadConfig(path string) (Config, error) {
	cfg := defaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := parseConfig(&cfg, path, string(data), func(string) bool { return true }); err != nil {
		return cfg, err
	}
	return validateConfig(cfg, path)
}

// parseConfig reads one key: value text into cfg. allowed decides whether a
// key belongs in this part at all; unknown keys are an error either way: a
// typo in a hold line must never silently do the opposite of what was meant.
func parseConfig(cfg *Config, source, data string, allowed func(string) bool) error {
	seen := map[string]bool{}
	for i, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			return fmt.Errorf("config %s:%d: not a key: value line: %q", source, i+1, line)
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if !allowed(key) {
			return fmt.Errorf("config %s:%d: key %q does not belong in this part", source, i+1, key)
		}
		if seen[key] {
			return fmt.Errorf("config %s:%d: duplicate key %q", source, i+1, key)
		}
		seen[key] = true
		var perr error
		switch key {
		case "github_repo":
			cfg.GitHubRepo = val
		case "github_api":
			cfg.GitHubAPI = strings.TrimSuffix(val, "/")
		case "gitlab_api":
			cfg.GitLabAPI = strings.TrimSuffix(val, "/")
		case "upstream_project":
			cfg.UpstreamProject = val
		case "fork_project":
			cfg.ForkProject = val
		case "upstream_branch":
			cfg.UpstreamBranch = val
		case "deploy_file":
			cfg.DeployFile = val
		case "staging_namespace":
			cfg.StagingNamespace = val
		case "production_namespace":
			cfg.ProductionNamespace = val
		case "staging_health_url":
			cfg.StagingHealthURL = val
		case "production_health_url":
			cfg.ProductionHealthURL = val
		case "suite_command":
			cfg.SuiteCommand = val
		case "suite_mode":
			if val != "report" && val != "decide" {
				return fmt.Errorf("config %s:%d: suite_mode must be report or decide, got %q", source, i+1, val)
			}
			cfg.SuiteMode = val
		case "staging_test_username":
			cfg.SuiteTestUser = val
		case "staging_test_password":
			cfg.SuiteTestPass = val
		case "suite_gitlab_url":
			cfg.SuiteGitlabURL = val
		case "suite_gitlab_project":
			cfg.SuiteGitlabProject = val
		case "suite_gitlab_token":
			cfg.SuiteGitlabToken = val
		case "suite_fixture_repo_url":
			cfg.SuiteFixtureRepoURL = val
		case "suite_fixture_repo_ref":
			cfg.SuiteFixtureRepoRef = val
		case "suite_fixture_slot":
			cfg.SuiteFixtureSlot, perr = strconv.Atoi(val)
		case "suite_fixture_timeout":
			cfg.SuiteFixtureTimeout, perr = strconv.Atoi(val)
		case "suite_judge_window":
			cfg.SuiteJudgeWindow, perr = strconv.Atoi(val)
		case "suite_state_file":
			cfg.SuiteStateFile = val
		case "suite_shakedown_slots":
			cfg.SuiteShakedownSlots, perr = strconv.Atoi(val)
		case "suite_timeout":
			cfg.SuiteTimeout, perr = parseDuration(val)
		case "suite_model_credential":
			cfg.SuiteModelCredential = val
		case "suite_model_project":
			cfg.SuiteModelProject = val
		case "suite_model_region":
			cfg.SuiteModelRegion = val
		case "suite_model_credential_json":
			cfg.SuiteModelCredentialJSON = val
		case "suite_k8s_secret_ref":
			cfg.SuiteK8sSecretRef = val
		case "suite_k8s_credential_value":
			cfg.SuiteK8sCredentialValue = val
		case "canary_command":
			cfg.CanaryCommand = val
		case "canary_timeout":
			cfg.CanaryTimeout, perr = parseDuration(val)
		case "canary_retry_after":
			cfg.CanaryRetryAfter, perr = parseDuration(val)
		case "canary_required":
			cfg.CanaryRequired, perr = strconv.ParseBool(val)
		case "canary_rerun":
			if _, ok := parseTag(val); !ok {
				return fmt.Errorf("config %s:%d: canary_rerun must be a full vX.Y.Z tag, got %q", source, i+1, val)
			}
			cfg.CanaryRerun = val
		case "canary_test_username":
			cfg.CanaryTestUser = val
		case "canary_test_password":
			cfg.CanaryTestPass = val
		case "state_file":
			cfg.StateFile = val
		case "poll_interval":
			cfg.PollInterval, perr = parseDuration(val)
		case "health_timeout":
			cfg.HealthTimeout, perr = parseDuration(val)
		case "mr_timeout":
			cfg.MRTimeout, perr = parseDuration(val)
		case "health_poll_interval":
			cfg.HealthPollInterval, perr = parseDuration(val)
		case "mr_poll_interval":
			cfg.MRPollInterval, perr = parseDuration(val)
		case "release_run_timeout":
			cfg.ReleaseRunTimeout, perr = parseDuration(val)
		case "hold_production":
			cfg.HoldProduction, perr = strconv.ParseBool(val)
		case "unhold_production":
			cfg.UnholdProduction = val
		case "start_after":
			if _, ok := parseTag(val); !ok {
				return fmt.Errorf("config %s:%d: start_after must be a full vX.Y.Z tag, got %q", source, i+1, val)
			}
			cfg.StartAfter = val
		default:
			return fmt.Errorf("config %s:%d: unknown key %q", source, i+1, key)
		}
		if perr != nil {
			return fmt.Errorf("config %s:%d: bad value for %q: %v", source, i+1, key, perr)
		}
	}
	return nil
}

// validateConfig checks the required keys and the health URL shapes on a
// fully parsed config, from whichever part the pieces came.
func validateConfig(cfg Config, source string) (Config, error) {
	for _, req := range []struct {
		key, val string
	}{
		{"github_repo", cfg.GitHubRepo},
		{"gitlab_api", cfg.GitLabAPI},
		{"upstream_project", cfg.UpstreamProject},
		{"fork_project", cfg.ForkProject},
		{"deploy_file", cfg.DeployFile},
		{"staging_namespace", cfg.StagingNamespace},
		{"production_namespace", cfg.ProductionNamespace},
		{"staging_health_url", cfg.StagingHealthURL},
		{"production_health_url", cfg.ProductionHealthURL},
		{"suite_command", cfg.SuiteCommand},
		{"state_file", cfg.StateFile},
		{"start_after", cfg.StartAfter},
	} {
		if req.val == "" {
			return cfg, fmt.Errorf("config %s: missing required key %q", source, req.key)
		}
	}
	// The health URL is the full endpoint; the suite gets the install base
	// URL and appends /api/v1/health itself, so the suffix is what tells the
	// two apart. Without this check the suite would get a health URL and
	// query a path that does not exist.
	for key, val := range map[string]string{
		"staging_health_url":    cfg.StagingHealthURL,
		"production_health_url": cfg.ProductionHealthURL,
	} {
		if !strings.HasSuffix(val, "/api/v1/health") {
			return cfg, fmt.Errorf("config %s: %s must end in /api/v1/health, got %q", source, key, val)
		}
	}
	if cfg.ReleaseRunTimeout == 0 {
		cfg.ReleaseRunTimeout = 60 * time.Minute
	}
	// A zero health timeout would time out on the first poll and stop every
	// release the moment its merge request landed, so it defaults like the
	// release run timeout instead of taking the literal zero.
	if cfg.HealthTimeout == 0 {
		cfg.HealthTimeout = 60 * time.Minute
	}
	if cfg.SuiteMode == "" {
		cfg.SuiteMode = "report"
	}
	if cfg.SuiteTimeout == 0 {
		cfg.SuiteTimeout = 30 * time.Minute
	}
	if cfg.CanaryCommand == "" {
		cfg.CanaryCommand = "./staging-tests/canary.sh"
	}
	if cfg.CanaryTimeout == 0 {
		cfg.CanaryTimeout = 15 * time.Minute
	}
	if cfg.CanaryRetryAfter == 0 {
		cfg.CanaryRetryAfter = 10 * time.Minute
	}
	// The model and k8s groups are all-or-nothing in effect, but a half-set
	// one must not refuse the config: the Vault entry and the deployment
	// manifest never change in the same moment, and whichever half lands
	// first would crash-loop the pod until the other follows. Instead a
	// half-set group logs one clear line at start naming the missing key and
	// is left off entirely, so the suite skips its check visibly (a SKIP in
	// the suite output and the staging status text) until the missing half
	// arrives. A whole group behaves exactly as before.
	if cfg.SuiteModelCredential != "" || cfg.SuiteModelProject != "" || cfg.SuiteModelRegion != "" || cfg.SuiteModelCredentialJSON != "" {
		missing := ""
		switch {
		case cfg.SuiteModelCredential == "":
			missing = "suite_model_credential"
		case cfg.SuiteModelProject == "":
			missing = "suite_model_project"
		case cfg.SuiteModelRegion == "":
			missing = "suite_model_region"
		case cfg.SuiteModelCredentialJSON == "":
			missing = "suite_model_credential_json"
		}
		if missing != "" {
			log.Printf("config %s: %s is unset while the rest of the suite_model_* group is set; the model-call check is left off and skips visibly until the missing key lands", source, missing)
			cfg.SuiteModelCredential, cfg.SuiteModelProject, cfg.SuiteModelRegion, cfg.SuiteModelCredentialJSON = "", "", "", ""
		}
	}
	// Same for the k8s-secret test pair: the reference without its value
	// (or the other way round) can only ever skip.
	if (cfg.SuiteK8sSecretRef == "") != (cfg.SuiteK8sCredentialValue == "") {
		missing := "suite_k8s_secret_ref"
		if cfg.SuiteK8sSecretRef != "" {
			missing = "suite_k8s_credential_value"
		}
		log.Printf("config %s: %s is unset while the other suite_k8s key is set; the k8s-cred-run check is left off and skips visibly until the missing key lands", source, missing)
		cfg.SuiteK8sSecretRef, cfg.SuiteK8sCredentialValue = "", ""
	}
	// The shakedown drives the schedule checks itself, so it needs the
	// settings they run on; a shakedown key without them can only ever
	// skip, which is a configuration error, not a quiet no-op.
	if cfg.SuiteShakedownSlots < 0 {
		return cfg, fmt.Errorf("suite_shakedown_slots must not be negative")
	}
	if cfg.SuiteShakedownSlots > 0 {
		missing := ""
		switch {
		case cfg.SuiteFixtureRepoURL == "":
			missing = "suite_fixture_repo_url"
		case cfg.SuiteFixtureSlot <= 0:
			missing = "suite_fixture_slot"
		case cfg.SuiteStateFile == "":
			missing = "suite_state_file"
		}
		if missing != "" {
			return cfg, fmt.Errorf("%s must be set when suite_shakedown_slots is set", missing)
		}
	}
	return cfg, nil
}

// baseURL turns a full health endpoint into the install base URL the staging
// suite expects as ALCOVE_TARGET_URL (no trailing slash): the suite appends
// /api/v1/health itself.
func baseURL(healthURL string) string {
	return strings.TrimSuffix(healthURL, "/api/v1/health")
}

// parseDuration accepts Go durations ("20m") and plain seconds ("1200").
func parseDuration(s string) (time.Duration, error) {
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	if secs, err := strconv.ParseFloat(s, 64); err == nil {
		return time.Duration(secs * float64(time.Second)), nil
	}
	return 0, fmt.Errorf("not a duration: %q", s)
}
