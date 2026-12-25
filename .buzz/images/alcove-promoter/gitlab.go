package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// GitLabClient drives the app-interface fork path: branch on the fork, edit
// the deploy file, open a merge request upstream, /lgtm it, and let the
// self-service merge bot land it.
type GitLabClient struct {
	API            string // https://gitlab.example/api/v4
	Upstream       string // "service/app-interface"
	Fork           string // "fork/app-interface"
	UpstreamBranch string // "master"
	DeployFile     string // "data/services/pulp/deploy-alcove.yml"
	Token          string
	HTTP           *http.Client
	Logf           func(format string, args ...any)
	// DryRun makes every write (branch, commit, MR, note) print instead of
	// perform. Reads stay real: a rehearsal sees exactly what the promoter
	// would act on.
	DryRun bool

	forkID     int
	upstreamID int
}

func (g *GitLabClient) client() *http.Client {
	if g.HTTP != nil {
		return g.HTTP
	}
	return &http.Client{Timeout: 60 * time.Second}
}

func (g *GitLabClient) logf(format string, args ...any) {
	if g.Logf != nil {
		g.Logf(format, args...)
	}
}

func (g *GitLabClient) do(method, path string, body any, out any) (int, error) {
	code, _, err := g.call(method, path, body, out)
	return code, err
}

// call is do, but also returns GitLab's own message from a non-2xx body,
// whitespace-collapsed and capped, for the pod log. Never put it in a
// public status.
func (g *GitLabClient) call(method, path string, body any, out any) (int, string, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, "", err
		}
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, g.API+path, rdr)
	req.Header.Set("PRIVATE-TOKEN", g.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.client().Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, "", fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, glMessage(raw), nil
}

// glMessage reads GitLab's message out of an error response body, the
// thing that says why a commit or branch call was refused. Shortened:
// a pod log line, not a transcript of the body.
func glMessage(raw []byte) string {
	var e struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &e); err != nil || e.Message == "" {
		return ""
	}
	m := strings.Join(strings.Fields(e.Message), " ")
	if len(m) > 200 {
		m = m[:200]
	}
	return m
}

func encPath(p string) string { return url.PathEscape(p) }

type mrInfo struct {
	IID          int    `json:"iid"`
	State        string `json:"state"`
	Title        string `json:"title"`
	SourceBranch string `json:"source_branch"`
	// GitLab nests the author: {"author": {"username": ...}}. There is no
	// author_username field on the MR endpoints.
	Author struct {
		Username string `json:"username"`
	} `json:"author"`
	// detailed_merge_status is GitLab's merge-blocking state (its enum, from
	// the GraphQL DetailedMergeStatus type, also served on the REST MR):
	// "mergeable", "ci_must_pass", "status_checks_must_pass", ... It is what
	// the MR widget's "Checks failed" is made of.
	DetailedMergeStatus string `json:"detailed_merge_status"`
	// head_pipeline is the MR's own pipeline; status "failed" is the other
	// half of "checks failed". It is nil while no pipeline ran.
	HeadPipeline *struct {
		Status string `json:"status"`
	} `json:"head_pipeline"`
}

// mrChecksFailed reports whether the merge request's own checks failed: its
// pipeline, or the external status checks GitLab gates the merge on (the
// AppSRE merge check among them). The two GitLab signals, from the MR
// endpoint: head_pipeline.status "failed" or "canceled", and
// detailed_merge_status "status_checks_must_pass" (external status checks)
// or "ci_must_pass" (pipeline must succeed). A pipeline that has not
// finished, or checks that cannot be read, are not failures: the merge
// bot may still land the merge request.
func mrChecksFailed(mr *mrInfo) bool {
	if mr.HeadPipeline != nil {
		switch mr.HeadPipeline.Status {
		case "failed", "canceled":
			return true
		}
	}
	switch mr.DetailedMergeStatus {
	case "status_checks_must_pass":
		return true
	case "ci_must_pass":
		// "Pipeline must succeed" also covers a pipeline that was never
		// created; only a pipeline that exists and ended badly is a failed
		// check.
		return mr.HeadPipeline != nil &&
			(mr.HeadPipeline.Status == "failed" || mr.HeadPipeline.Status == "canceled")
	}
	return false
}

// forkProjectID resolves the fork's numeric project id once.
func (g *GitLabClient) forkProjectID() (int, error) {
	if g.forkID != 0 {
		return g.forkID, nil
	}
	var proj struct {
		ID int `json:"id"`
	}
	code, err := g.do(http.MethodGet, "/projects/"+encPath(g.Fork), nil, &proj)
	if err != nil {
		return 0, err
	}
	if code != http.StatusOK {
		return 0, fmt.Errorf("fork project %s: HTTP %d", g.Fork, code)
	}
	g.forkID = proj.ID
	return g.forkID, nil
}

// upstreamProjectID resolves the upstream project's numeric id once; the MR
// creation call needs it as an integer, a path string is rejected.
func (g *GitLabClient) upstreamProjectID() (int, error) {
	if g.upstreamID != 0 {
		return g.upstreamID, nil
	}
	var proj struct {
		ID int `json:"id"`
	}
	code, err := g.do(http.MethodGet, "/projects/"+encPath(g.Upstream), nil, &proj)
	if err != nil {
		return 0, err
	}
	if code != http.StatusOK {
		return 0, fmt.Errorf("upstream project %s: HTTP %d", g.Upstream, code)
	}
	g.upstreamID = proj.ID
	return g.upstreamID, nil
}

// botLogin is the identity behind this GitLab token; found merge requests
// are trusted only when it is their author.
func (g *GitLabClient) botLogin() (string, error) {
	var user struct {
		Username string `json:"username"`
	}
	code, err := g.do(http.MethodGet, "/user", nil, &user)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("get /user: HTTP %d", code)
	}
	return user.Username, nil
}

// findMR returns the merge request with exactly this title, if any.
func (g *GitLabClient) findMR(title string) (*mrInfo, error) {
	var mrs []mrInfo
	code, err := g.do(http.MethodGet,
		"/projects/"+encPath(g.Upstream)+"/merge_requests?search="+url.QueryEscape(title)+"&per_page=50",
		nil, &mrs)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("search MRs: HTTP %d", code)
	}
	for i := range mrs {
		if mrs[i].Title == title {
			return &mrs[i], nil
		}
	}
	return nil, nil
}

// mrChanges lists the files an MR touches.
func (g *GitLabClient) mrChanges(iid int) ([]string, error) {
	var resp struct {
		Changes []struct {
			NewPath string `json:"new_path"`
		} `json:"changes"`
	}
	code, err := g.do(http.MethodGet,
		fmt.Sprintf("/projects/%s/merge_requests/%d/changes", encPath(g.Upstream), iid), nil, &resp)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("MR !%d changes: HTTP %d", iid, code)
	}
	var out []string
	for _, c := range resp.Changes {
		out = append(out, c.NewPath)
	}
	return out, nil
}

// hasLGTM reports whether the MR already carries the /lgtm note. After a
// restart between MR creation and the note, the note must be re-checked and
// re-posted, or the self-service bot never lands the MR.
func (g *GitLabClient) hasLGTM(iid int) (bool, error) {
	var notes []struct {
		Body string `json:"body"`
	}
	code, err := g.do(http.MethodGet,
		fmt.Sprintf("/projects/%s/merge_requests/%d/notes?per_page=100", encPath(g.Upstream), iid), nil, &notes)
	if err != nil {
		return false, err
	}
	if code != http.StatusOK {
		return false, fmt.Errorf("notes on MR !%d: HTTP %d", iid, code)
	}
	for _, n := range notes {
		if strings.TrimSpace(n.Body) == "/lgtm" {
			return true, nil
		}
	}
	return false, nil
}

// rawFile reads a file from the upstream at the given ref, a branch name or
// a pinned sha: the write path pins the sha so the file it edits and the
// branch it cuts cannot move apart.
func (g *GitLabClient) rawFile(ref, path string) (string, error) {
	req, _ := http.NewRequest(http.MethodGet,
		fmt.Sprintf("%s/projects/%s/repository/files/%s/raw?ref=%s",
			g.API, encPath(g.Upstream), url.PathEscape(path), url.QueryEscape(ref)), nil)
	req.Header.Set("PRIVATE-TOKEN", g.Token)
	resp, err := g.client().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("raw %s@%s: HTTP %d", path, ref, resp.StatusCode)
	}
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// upstreamBranchSHA is what the upstream branch points at right now. Forks
// lag behind upstream; branching from the fork's own copy would bake that
// lag into every merge request, so branches are cut from this instead.
func (g *GitLabClient) upstreamBranchSHA() (string, error) {
	var branch struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	code, err := g.do(http.MethodGet,
		"/projects/"+encPath(g.Upstream)+"/repository/branches/"+url.PathEscape(g.UpstreamBranch), nil, &branch)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("upstream branch %s: HTTP %d", g.UpstreamBranch, code)
	}
	return branch.Commit.ID, nil
}

// commitBranch creates the branch on the fork and puts the commit on it in
// one call. The fork lags behind upstream — its own master may be months
// old — so the branch can never be cut from the fork's head or from a ref
// the fork holds: start_project and start_sha name the upstream commit the
// branch starts from, and GitLab resolves that commit through the upstream
// project, which the fork can always see. force rewrites a leftover branch
// of an earlier try onto the named start; the caller allows it only on the
// promoter's own branch and only when no merge request is open from it.
func (g *GitLabClient) commitBranch(branch, path, content, message, startSHA string, force bool) error {
	if g.DryRun {
		g.logf("DRY: would branch %s from %s and commit %s (%d bytes)", branch, startSHA, path, len(content))
		return nil
	}
	id, err := g.forkProjectID()
	if err != nil {
		return err
	}
	upID, err := g.upstreamProjectID()
	if err != nil {
		return err
	}
	payload := map[string]any{
		"branch":         branch,
		"commit_message": message,
		"start_project":  upID,
		"start_sha":      startSHA,
		"actions": []map[string]string{{
			"action":    "update",
			"file_path": path,
			"content":   content,
		}},
	}
	if force {
		payload["force"] = true
	}
	code, msg, err := g.call(http.MethodPost,
		fmt.Sprintf("/projects/%d/repository/commits", id), payload, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		if msg != "" {
			return fmt.Errorf("commit %s on %s: HTTP %d: %s", path, branch, code, msg)
		}
		return fmt.Errorf("commit %s on %s: HTTP %d", path, branch, code)
	}
	return nil
}

// openMRForBranch reports whether any merge request is open from the fork
// branch. Forcing the branch would move the source of such a merge request
// under it, so force is allowed only when none is. GitLab filters by
// source_branch itself: an unfiltered list would page, and a first page of
// a hundred can miss the one merge request that matters.
func (g *GitLabClient) openMRForBranch(branch string) (bool, error) {
	var mrs []mrInfo
	code, err := g.do(http.MethodGet,
		"/projects/"+encPath(g.Upstream)+"/merge_requests?state=opened&source_branch="+url.QueryEscape(branch), nil, &mrs)
	if err != nil {
		return false, err
	}
	if code != http.StatusOK {
		return false, fmt.Errorf("list open MRs for %s: HTTP %d", branch, code)
	}
	return len(mrs) > 0, nil
}

// createMR opens a merge request from the fork branch into the upstream
// branch. It is created on the fork's project with the upstream's numeric
// project id as target: GitLab rejects a path string there, and
// source_project_id is not a parameter at all (the project in the URL is
// the source).
func (g *GitLabClient) createMR(title, branch string) (*mrInfo, error) {
	forkID, err := g.forkProjectID()
	if err != nil {
		return nil, err
	}
	upstreamID, err := g.upstreamProjectID()
	if err != nil {
		return nil, err
	}
	if g.DryRun {
		g.logf("DRY: would open MR %q from fork branch %s into %s", title, branch, g.Upstream)
		return &mrInfo{IID: 0, Title: title, State: "opened", SourceBranch: branch}, nil
	}
	payload := map[string]any{
		"source_branch":        branch,
		"target_branch":        g.UpstreamBranch,
		"title":                title,
		"target_project_id":    upstreamID,
		"remove_source_branch": true,
	}
	var mr mrInfo
	code, err := g.do(http.MethodPost,
		fmt.Sprintf("/projects/%d/merge_requests", forkID), payload, &mr)
	if err != nil {
		return nil, err
	}
	if code != http.StatusCreated && code != http.StatusOK {
		return nil, fmt.Errorf("create MR %s: HTTP %d", title, code)
	}
	return &mr, nil
}

// note posts a comment on the merge request, e.g. the /lgtm that the
// self-service merge path needs.
func (g *GitLabClient) note(iid int, body string) error {
	if g.DryRun {
		g.logf("DRY: would post note %q on MR !%d", body, iid)
		return nil
	}
	code, err := g.do(http.MethodPost,
		fmt.Sprintf("/projects/%s/merge_requests/%d/notes?body=%s",
			encPath(g.Upstream), iid, url.QueryEscape(body)), nil, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("note on MR !%d: HTTP %d", iid, code)
	}
	return nil
}

// updateMRState closes or reopens a merge request. A release that is
// superseded or stopped must never leave an open promotion MR behind,
// because it already carries /lgtm and the self-service merge bot can land
// it later and downgrade the target; the promoter reopens the one it closed
// itself when a hold started, once the release resumes.
func (g *GitLabClient) updateMRState(iid int, event string) error {
	if g.DryRun {
		g.logf("DRY: would %s MR !%d", event, iid)
		return nil
	}
	payload := map[string]any{"state_event": event}
	code, err := g.do(http.MethodPut,
		fmt.Sprintf("/projects/%s/merge_requests/%d", encPath(g.Upstream), iid), payload, nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("%s MR !%d: HTTP %d", event, iid, code)
	}
	return nil
}

func (g *GitLabClient) closeMR(iid int) error  { return g.updateMRState(iid, "close") }
func (g *GitLabClient) reopenMR(iid int) error { return g.updateMRState(iid, "reopen") }

// getMR fetches one merge request's current state.
func (g *GitLabClient) getMR(iid int) (*mrInfo, error) {
	var mr mrInfo
	code, err := g.do(http.MethodGet,
		fmt.Sprintf("/projects/%s/merge_requests/%d", encPath(g.Upstream), iid), nil, &mr)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("get MR !%d: HTTP %d", iid, code)
	}
	return &mr, nil
}

// BumpDeployFile rewrites the one target block the namespace names: the
// three image values and the template ref, so the image tag and the
// template always travel together. The ref is the release's commit, not
// its tag: the app-interface schema for a saas target allows only a
// 40-hex commit or the words master, main, internal and stable (qontract
// schemas, saas-file-target-1.yml), so a "vX.Y.Z" ref is refused by the
// merge check no matter how right the images are. A sha that is not forty
// hex characters is refused here, before anything is written. Everything
// else is left untouched, including other resourceTemplates in the same
// file that reference the same namespace: only the target block whose own
// $ref line names the namespace is edited, so a second template can never
// be caught by a namespace-line match alone.
func BumpDeployFile(content, namespace, tag, sha string) (string, error) {
	if !isCommitSha(sha) {
		return "", fmt.Errorf("refuse to write ref %q for %s: the release's commit must be forty hex characters", sha, namespace)
	}
	ver := strings.TrimPrefix(tag, "v")
	lines := strings.Split(content, "\n")

	start := -1
	for i, ln := range lines {
		last := lastField(ln)
		if last != "" && strings.HasSuffix(last, "/namespaces/"+namespace) {
			start = i
			break
		}
	}
	if start < 0 {
		return "", fmt.Errorf("no target references namespace %s: deploy file layout changed?", namespace)
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "- ") && indentOf(lines[i]) <= indentOf(lines[start]) {
			end = i
			break
		}
	}

	changed := 0
	for i := start + 1; i < end; i++ {
		ln := lines[i]
		trimmed := strings.TrimSpace(ln)
		prefix := ln[:len(ln)-len(strings.TrimLeft(ln, " \t"))]
		switch {
		// Whatever the ref is now — main, or the previous release's commit
		// after the last promotion — it becomes this release's commit, so a
		// second promotion in a row finds and replaces it.
		case strings.HasPrefix(trimmed, "ref: "):
			lines[i] = prefix + "ref: " + sha
			changed++
		case strings.HasPrefix(trimmed, "BRIDGE_IMAGE_TAG:"):
			lines[i] = prefix + "BRIDGE_IMAGE_TAG: " + fmt.Sprintf("%q", ver)
			changed++
		case strings.HasPrefix(trimmed, "GATE_IMAGE:"):
			lines[i] = prefix + "GATE_IMAGE: " + fmt.Sprintf("%q", "ghcr.io/alcove-ai/alcove-gate:"+ver)
			changed++
		case strings.HasPrefix(trimmed, "SKIFF_IMAGE:"):
			lines[i] = prefix + "SKIFF_IMAGE: " + fmt.Sprintf("%q", "ghcr.io/alcove-ai/alcove-skiff-base:"+ver)
			changed++
		}
	}
	if changed != 4 {
		return "", fmt.Errorf("expected 4 edits in target %s, made %d: deploy file layout changed?", namespace, changed)
	}
	return strings.Join(lines, "\n"), nil
}

// CurrentTargetImageTag reads the version the target block pins in
// BRIDGE_IMAGE_TAG (without the v). ok is false when the target is not in
// the file or carries no tag: while the ref is still "main" it says nothing
// about the version, and BRIDGE_IMAGE_TAG is what does.
func CurrentTargetImageTag(content, namespace string) (string, bool) {
	lines := strings.Split(content, "\n")
	start := -1
	for i, ln := range lines {
		last := lastField(ln)
		if last != "" && strings.HasSuffix(last, "/namespaces/"+namespace) {
			start = i
			break
		}
	}
	if start < 0 {
		return "", false
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "- ") && indentOf(lines[i]) <= indentOf(lines[start]) {
			end = i
			break
		}
	}
	for i := start + 1; i < end; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if v, ok := strings.CutPrefix(trimmed, "BRIDGE_IMAGE_TAG:"); ok {
			return strings.Trim(strings.TrimSpace(v), `"`), true
		}
	}
	return "", false
}

// CurrentTargetRef reads the ref the named target block pins now: "main",
// a vX.Y.Z tag (from before the commit-ref change) or a 40-hex commit. ok
// is false when the target is not in the file.
func CurrentTargetRef(content, namespace string) (string, bool) {
	lines := strings.Split(content, "\n")
	start := -1
	for i, ln := range lines {
		last := lastField(ln)
		if last != "" && strings.HasSuffix(last, "/namespaces/"+namespace) {
			start = i
			break
		}
	}
	if start < 0 {
		return "", false
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "- ") && indentOf(lines[i]) <= indentOf(lines[start]) {
			end = i
			break
		}
	}
	for i := start + 1; i < end; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if ref, ok := strings.CutPrefix(trimmed, "ref: "); ok {
			return strings.TrimSpace(ref), true
		}
	}
	return "", false
}

func lastField(ln string) string {
	fields := strings.Fields(ln)
	if len(fields) == 0 {
		return ""
	}
	return fields[len(fields)-1]
}

func indentOf(ln string) int {
	return len(ln) - len(strings.TrimLeft(ln, " \t"))
}
