package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// The promoter: a small ordinary program with no model in it. It watches the
// product repo's releases, promotes each one to staging, runs the staging
// suite, and only on green promotes to production. Failures stop the release
// and post a machine-formatted commit status that wakes alcove-dev; the
// promoter never rolls anything back and never reads statuses as input.
//
// Credentials arrive as environment variables (GITLAB_TOKEN, GH_TOKEN) from
// single-key Secret mounts; nothing else is standing.

// prSetDumpable is the prctl option that marks the process non-dumpable:
// the process environment then denies reads even from the same user, so the
// staging suite the promoter spawns can never reach its tokens.
const prSetDumpable = 4

func makeNonDumpable() error {
	if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return errno
	}
	return nil
}

func main() {
	// Before anything else: the suite runs as the same user, and without
	// this it could read this process's environment, tokens included.
	if err := makeNonDumpable(); err != nil {
		log.Fatalf("non-dumpable: %v", err)
	}
	config := flag.String("config", "", "path to a config file (only when PROMOTER_CONFIG/PROMOTER_INTERNAL are unset)")
	once := flag.Bool("once", false, "process the latest release once and exit (requires -write)")
	write := flag.Bool("write", false, "promote for real: perform the writes")
	rehearse := flag.Bool("rehearse", false,
		"do every read against the real endpoints and print every write (with the deploy file diff) without performing any; prints the verdict and waits for SIGTERM")
	flag.Parse()
	// Writing is the explicit choice, not the default: with neither flag the
	// promoter refuses to start, so a lost or misspelled argument line can
	// never turn it into a writer.
	switch {
	case *rehearse && *write:
		log.Fatal("-rehearse and -write cannot be combined: the rehearsal performs no writes")
	case *rehearse:
	case *write:
	default:
		log.Fatal("refusing to start: pass -write to promote for real, or -rehearse to print every write without performing any")
	}

	// The configuration is split by who reviews it: PROMOTER_CONFIG (the
	// public part, straight from the manifest, one reviewed pull request
	// and one pod restart) and PROMOTER_INTERNAL (the four install keys,
	// from a single-key Secret mount). The -config file is the one-file
	// form for running by hand.
	var cfg Config
	if os.Getenv("PROMOTER_CONFIG") != "" || os.Getenv("PROMOTER_INTERNAL") != "" {
		var err error
		cfg, err = LoadEnvConfig()
		if err != nil {
			log.Fatalf("config: %v", err)
		}
	} else {
		if *config == "" {
			log.Fatal("config: set PROMOTER_CONFIG and PROMOTER_INTERNAL, or pass -config")
		}
		var err error
		cfg, err = LoadConfig(*config)
		if err != nil {
			log.Fatalf("config: %v", err)
		}
	}
	st, err := LoadState(cfg.StateFile)
	if err != nil {
		log.Fatalf("state: %v", err)
	}

	p := &Promoter{
		Cfg: cfg,
		GH: &GitHubClient{
			API:   cfg.GitHubAPI,
			Repo:  cfg.GitHubRepo,
			Token: os.Getenv("GH_TOKEN"),
			Logf:  log.Printf,
		},
		GL: &GitLabClient{
			API:            cfg.GitLabAPI,
			Upstream:       cfg.UpstreamProject,
			Fork:           cfg.ForkProject,
			UpstreamBranch: cfg.UpstreamBranch,
			DeployFile:     cfg.DeployFile,
			Token:          os.Getenv("GITLAB_TOKEN"),
			Logf:           log.Printf,
		},
		Staging:    &HealthPoller{URL: cfg.StagingHealthURL, Logf: log.Printf},
		Production: &HealthPoller{URL: cfg.ProductionHealthURL, Logf: log.Printf},
		// While the shakedown key is set, release runs get no fixture
		// settings, so the schedule checks keep skipping and releases
		// keep flowing; the shakedown proves them on its own.
		Suite:     buildSuiteRunner(cfg),
		State:     &st,
		StatePath: cfg.StateFile,
		Logf:      log.Printf,
	}
	// The model provider credential is provisioned into the staging
	// Bridge as the ordinary staging test user, so the service-account
	// JSON (an internal key) stays in this process and the suite gets
	// only the credential name. While either the model keys or the
	// staging login are unset there is nothing to provision and the
	// suite's model-call check skips visibly.
	if cfg.SuiteModelCredential != "" && cfg.SuiteTestUser != "" {
		p.Bridge = &BridgeClient{
			BaseURL:  baseURL(cfg.StagingHealthURL),
			Username: cfg.SuiteTestUser,
			Password: cfg.SuiteTestPass,
			Logf:     log.Printf,
		}
	}
	// The long waits can outlast main moving; the line statuses stay
	// fresh through every poll loop so the queue's required check never
	// fails on a statusless head.
	p.GH.OnPoll = p.refreshLine
	p.Staging.OnPoll = p.refreshLine
	p.Production.OnPoll = p.refreshLine

	if *rehearse {
		// A Deployment restarts a process that exits, so the rehearsal
		// runs once and then waits: the final line is the verdict, and
		// the pod stays Running (no crash loop) until the cluster stops
		// it. The same on a failure.
		rehearseAndWait(p.Rehearse(), log.Printf)
		return
	}

	// Here only with -write.
	if *once {
		if err := p.Tick(); err != nil {
			log.Fatalf("tick: %v", err)
		}
		return
	}
	// The shakedown runs beside the release loop, in its own goroutine:
	// it takes the whole wait long and must never hold a release back.
	// Once per process; a restart mid-shakedown starts it over, and its
	// state file carries the walk's progress across the restart.
	if cfg.SuiteShakedownSlots > 0 {
		go p.Shakedown()
	}
	for {
		if err := p.Tick(); err != nil {
			log.Printf("tick: %v", err)
		}
		time.Sleep(cfg.PollInterval)
	}
}

// rehearseAndWait prints the rehearsal's verdict as one clear final line
// and then blocks until SIGTERM or SIGINT: the same on a failure, so the
// pod never crash-loops while a person has not read the output yet.
func rehearseAndWait(err error, logf func(format string, args ...any)) {
	if err != nil {
		logf("REHEARSAL FAILED: %v; no write was performed; the promoter stays in rehearsal", err)
	} else {
		logf("REHEARSAL PASSED: every read answered and every write printed above; real writes need their own reviewed pull request")
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, os.Interrupt)
	<-ch
}
