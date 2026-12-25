package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Health is the Bridge's /api/v1/health answer. It is unauthenticated on
// purpose: the promoter needs no Bridge credential.
type Health struct {
	Status  string `json:"status"`
	Runtime string `json:"runtime"`
	DB      bool   `json:"db"`
	Version string `json:"version"`
}

type HealthPoller struct {
	URL  string // full /api/v1/health URL
	HTTP *http.Client
	Logf func(format string, args ...any)
	// OnPoll, when set, runs at the top of every poll iteration of
	// WaitVersion, so the promoter can keep the line statuses fresh
	// during a wait that can outlast main moving.
	OnPoll func()
}

func (p *HealthPoller) client() *http.Client {
	if p.HTTP != nil {
		return p.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// HealthyOn reports whether the install is healthy and runs exactly ver.
func (p *HealthPoller) fetch() (Health, error) {
	var h Health
	req, _ := http.NewRequest(http.MethodGet, p.URL, nil)
	resp, err := p.client().Do(req)
	if err != nil {
		return h, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return h, fmt.Errorf("%s: HTTP %d", p.URL, resp.StatusCode)
	}
	return h, json.NewDecoder(resp.Body).Decode(&h)
}

// CheckVersion fetches the health endpoint once and reports whether the
// install runs exactly ver. The rehearsal uses it to check the live version
// only where the install already runs it, instead of polling for a rollout
// that a dry run never triggered.
func (p *HealthPoller) CheckVersion(ver string) (Health, bool, error) {
	h, err := p.fetch()
	if err != nil {
		return h, false, err
	}
	return h, h.Status == "healthy" && h.DB && h.Version == strings.TrimPrefix(ver, "v"), nil
}

// WaitVersion polls until the install reports exactly the promoted version
// and is healthy, or the timeout runs out. A healthy install on an older
// version is normal during a rollout; anything else is logged.
func (p *HealthPoller) WaitVersion(ver string, timeout time.Duration, every time.Duration) (Health, error) {
	ver = strings.TrimPrefix(ver, "v")
	deadline := time.Now().Add(timeout)
	var last Health
	for {
		if p.OnPoll != nil {
			p.OnPoll()
		}
		h, err := p.fetch()
		if err != nil {
			p.logf("health: %v", err)
		} else {
			last = h
			if h.Status == "healthy" && h.DB && h.Version == ver {
				return h, nil
			}
			p.logf("health: status=%q db=%v version=%s, waiting for %s", h.Status, h.DB, h.Version, ver)
		}
		if time.Now().After(deadline) {
			return last, fmt.Errorf("timed out after %s waiting for version %s (last: %+v)", timeout, ver, last)
		}
		time.Sleep(every)
	}
}

func (p *HealthPoller) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}
