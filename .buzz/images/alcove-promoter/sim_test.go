package main

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type simSuite struct{ bad map[string]bool }

func (s *simSuite) Run(tag, url string) error {
	if s.bad[tag] {
		return fmt.Errorf("suite red on %s", tag)
	}
	return nil
}

type simWorld struct {
	mu      sync.Mutex
	s       *stack
	r       *rand.Rand
	base    map[int]string
	due     map[int]time.Time
	breaks  map[string]string // "staging:v" / "production:v" -> "503" | "old"
	calm    bool
	log     []string
	badness []string
}

var simNS = map[string]string{"staging": "pulp-stage.a.yml", "production": "pulp-stage.b.yml"}

func (w *simWorld) note(f string, a ...any) { w.log = append(w.log, fmt.Sprintf(f, a...)) }

// step is the merge bot plus the cluster: it lands due, unconflicted merge
// requests that carry /lgtm, and rolls the target out.
func (w *simWorld) step() {
	w.mu.Lock()
	defer w.mu.Unlock()
	gl := w.s.gl
	gl.mu.Lock()
	defer gl.mu.Unlock()
	for _, mr := range gl.MRs {
		if _, ok := w.base[mr.IID]; !ok {
			w.base[mr.IID] = gl.RawFile
			delay := []time.Duration{0, 0, 0, 30, 120, 300, 3600000}[w.r.Intn(7)] * time.Millisecond
			if w.calm {
				delay = 0
			}
			w.due[mr.IID] = time.Now().Add(delay)
			w.note("open  !%d %s (delay %s)", mr.IID, mr.Title, delay)
		}
	}
	for _, mr := range gl.MRs {
		lgtm := false
		for _, n := range mr.Notes {
			lgtm = lgtm || strings.Contains(n, "/lgtm")
		}
		if mr.State != "opened" || !lgtm || time.Now().Before(w.due[mr.IID]) {
			continue
		}
		f := strings.Fields(mr.Title)
		tag, target := f[1], f[3]
		ns := simNS[target]
		was, _ := CurrentTargetImageTag(w.base[mr.IID], ns)
		cur, _ := CurrentTargetImageTag(gl.RawFile, ns)
		if was != cur {
			continue // conflict: the merge bot cannot land it
		}
		next, err := BumpDeployFile(gl.RawFile, ns, tag, fakeCommitSha)
		if err != nil {
			w.badness = append(w.badness, err.Error())
			continue
		}
		mr.State = "merged"
		gl.RawFile = next
		w.note("DEPLOY %s %s -> %s", target, cur, tag)
		if !newerVersion(tag, "v"+strings.TrimPrefix(cur, "v")) {
			w.badness = append(w.badness, fmt.Sprintf("DOWNGRADE of %s from %s to %s", target, cur, tag))
		}
		h := w.s.staging
		if target == "production" {
			h = w.s.prod
		}
		h.mu.Lock()
		switch w.breaks[target+":"+tag] {
		case "503":
			h.Code = 503
		case "old":
			h.Code = 200
		default:
			h.Code, h.Ver, h.Status, h.DB = 200, strings.TrimPrefix(tag, "v"), "healthy", true
		}
		h.mu.Unlock()
	}
}

func simulate(t *testing.T, seed int64) {
	r := rand.New(rand.NewSource(seed))
	s := newStack(t, "v0.1.1", func(c *Config) {
		c.StartAfter = "v0.0.9"
		c.HealthTimeout, c.MRTimeout, c.ReleaseRunTimeout = 200*time.Millisecond, 100*time.Millisecond, 40*time.Millisecond
		c.HealthPollInterval, c.MRPollInterval = 8*time.Millisecond, 8*time.Millisecond
	})
	s.staging.set("0.0.9")
	s.prod.set("0.0.9")
	suite := &simSuite{bad: map[string]bool{}}
	w := &simWorld{s: s, r: rand.New(rand.NewSource(seed + 1)), base: map[int]string{}, due: map[int]time.Time{}, breaks: map[string]string{}}
	reload := func() { s.reload(); s.p.Suite = suite }
	reload()
	stop := make(chan bool)
	done := make(chan bool)
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(3 * time.Millisecond):
				w.step()
			}
		}
	}()
	var tags []string
	publish := func(tag string) {
		tags = append(tags, tag)
		s.gh.mu.Lock()
		s.gh.Releases = nil
		for i := len(tags) - 1; i >= 0; i-- {
			s.gh.Releases = append(s.gh.Releases, Release{Tag: tags[i], Sha: fakeCommitSha})
		}
		s.gh.mu.Unlock()
	}
	say := func(f string, a ...any) { w.mu.Lock(); w.note(f, a...); w.mu.Unlock() }
	person := func() {
		// A person names the newest release that waits behind the hold.
		if !s.state.ProductionHold {
			return
		}
		for i := len(tags) - 1; i >= 0; i-- {
			if s.state.Get(tags[i]).Phase == PhaseProdHold && newerTag(tags[i], s.state.HoldTag) {
				if s.cfg.UnholdProduction != tags[i] {
					s.cfg.UnholdProduction = tags[i]
					s.p.Cfg.UnholdProduction = tags[i]
					say("person unholds %s (hold from %s)", tags[i], s.state.HoldTag)
				}
				return
			}
		}
	}
	publish("v0.1.1")
	setup := func(tag string) {
		switch r.Intn(9) {
		case 0:
			w.breaks["staging:"+tag] = "503"
		case 1:
			w.breaks["staging:"+tag] = "old"
		case 2, 3:
			w.breaks["production:"+tag] = "503"
		case 4:
			w.breaks["production:"+tag] = "old"
		case 5:
			suite.bad[tag] = true
		}
		s.gh.mu.Lock()
		if x := r.Intn(8); x == 0 {
			s.gh.SlowRunTags = append(s.gh.SlowRunTags, tag)
		} else if x == 1 {
			s.gh.FailedRunTags = append(s.gh.FailedRunTags, tag)
		}
		s.gh.mu.Unlock()
		say("release %s staging=%q production=%q suiteBad=%v", tag, w.breaks["staging:"+tag], w.breaks["production:"+tag], suite.bad[tag])
	}
	setup("v0.1.1")
	n := 1
	for i := 0; i < 14; i++ {
		if n < 6 && r.Intn(3) == 0 {
			n++
			tag := "v0.1." + strconv.Itoa(n)
			setup(tag)
			publish(tag)
		}
		if r.Intn(5) == 0 {
			s.gl.mu.Lock()
			s.gl.FailCloses = 1 + r.Intn(3)
			s.gl.mu.Unlock()
			say("closes fail for a while")
		}
		if r.Intn(6) == 0 {
			reload()
			say("restart")
		}
		if r.Intn(2) == 0 {
			person()
		}
		err := s.p.Tick()
		say("tick %d err=%v hold=%v/%s", i, err, s.state.ProductionHold, s.state.HoldTag)
	}
	// Calm: faults end and one good release comes. It must reach both.
	w.mu.Lock()
	w.calm = true
	w.mu.Unlock()
	s.gl.mu.Lock()
	s.gl.FailCloses = 0
	s.gl.mu.Unlock()
	last := "v0.1.9"
	publish(last)
	say("CALM, good release %s", last)
	at := func(ns string) string {
		s.gl.mu.Lock()
		defer s.gl.mu.Unlock()
		v, _ := CurrentTargetImageTag(s.gl.RawFile, ns)
		return v
	}
	for i := 0; i < 14 && at(simNS["production"]) != "0.1.9"; i++ {
		person()
		err := s.p.Tick()
		say("calm tick %d err=%v hold=%v/%s last=%+v", i, err, s.state.ProductionHold, s.state.HoldTag, s.state.Get(last))
	}
	close(stop)
	<-done
	if at(simNS["staging"]) != "0.1.9" || at(simNS["production"]) != "0.1.9" {
		w.badness = append(w.badness, fmt.Sprintf("STUCK: staging %s production %s", at(simNS["staging"]), at(simNS["production"])))
	}
	if len(w.badness) > 0 {
		t.Errorf("seed %d: %v\n  %s", seed, w.badness, strings.Join(w.log, "\n  "))
	}
}

func TestSim(t *testing.T) {
	from, _ := strconv.Atoi(os.Getenv("SIM_FROM"))
	n, _ := strconv.Atoi(os.Getenv("SIM_N"))
	if n == 0 {
		n = 40
	}
	for i := from; i < from+n; i++ {
		i := i
		t.Run(strconv.Itoa(i), func(t *testing.T) { t.Parallel(); simulate(t, int64(i)) })
	}
}
