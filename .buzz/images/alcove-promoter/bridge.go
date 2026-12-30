package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// BridgeProvisioner provisions the suite's test credentials into the
// staging Bridge, so the service-account JSON never reaches the suite's
// environment: the suite's model-call check reads the credential by NAME
// out of the Bridge it is already testing.
type BridgeProvisioner interface {
	// EnsureModelCredential makes sure the staging Bridge holds exactly one
	// model provider credential under the given name, with the given
	// project, region and service-account JSON. It is idempotent: an
	// existing credential of the same name is deleted and recreated, so a
	// rotated service account replaces its own older version.
	EnsureModelCredential(name, projectID, region, credentialJSON string) error
}

// BridgeClient is the BridgeProvisioner against a live Bridge install. It
// signs in as the ordinary staging test user — the same login the suite
// uses — and holds nothing beyond that user's own reach.
type BridgeClient struct {
	// BaseURL is the install base URL, no trailing slash (the suite gets
	// the same value as ALCOVE_TARGET_URL).
	BaseURL  string
	Username string
	Password string
	HTTP     *http.Client
	Logf     func(format string, args ...any)
}

func (c *BridgeClient) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *BridgeClient) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

// bridgeCredential is the part of the Bridge's credential record the
// provisioning needs: the id to delete by and the name to match on.
type bridgeCredential struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Provider string `json:"provider"`
}

// login signs the staging test user in and returns the bearer token.
func (c *BridgeClient) login() (string, error) {
	body, err := json.Marshal(map[string]string{
		"username": c.Username,
		"password": c.Password,
	})
	if err != nil {
		return "", err
	}
	resp, err := c.client().Post(strings.TrimSuffix(c.BaseURL, "/")+"/api/v1/auth/login",
		"application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("bridge login: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.Token == "" {
		return "", fmt.Errorf("bridge login: answer carried no token")
	}
	return out.Token, nil
}

// call is one authenticated request. The body is built by the caller and
// sent from memory; the answer body is returned whole. Neither is ever
// logged: the request body can hold the service-account JSON.
func (c *BridgeClient) call(token, method, path string, reqBody []byte) (int, []byte, error) {
	var reader io.Reader
	if reqBody != nil {
		reader = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequest(method, strings.TrimSuffix(c.BaseURL, "/")+path, reader)
	if err != nil {
		return 0, nil, err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.client().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	return resp.StatusCode, out, err
}

// EnsureModelCredential implements BridgeProvisioner.
//
// The Bridge allows one LLM-category credential per team, so a leftover
// credential under the same name is deleted before the create: without
// that, every promoter restart after a rotation would fail with the 409
// and the suite's model-call check would skip forever. A 409 that still
// comes back means a DIFFERENT credential already fills the one-LLM slot;
// that is a real conflict for a person to look at, never something to
// delete around — the promoter deletes only credentials carrying its own
// configured name.
func (c *BridgeClient) EnsureModelCredential(name, projectID, region, credentialJSON string) error {
	token, err := c.login()
	if err != nil {
		return err
	}
	code, body, err := c.call(token, http.MethodGet, "/api/v1/credentials", nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("list credentials: HTTP %d", code)
	}
	var listed struct {
		Credentials []bridgeCredential `json:"credentials"`
		Count       int                `json:"count"`
	}
	if err := json.Unmarshal(body, &listed); err != nil {
		return err
	}
	for _, cred := range listed.Credentials {
		if cred.Name != name {
			continue
		}
		c.logf("bridge: deleting the existing %q credential (id %s) before re-creating it", name, cred.ID)
		code, _, err := c.call(token, http.MethodDelete, "/api/v1/credentials/"+cred.ID, nil)
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return fmt.Errorf("delete credential %s: HTTP %d", cred.ID, code)
		}
	}
	reqBody, err := json.Marshal(map[string]string{
		"name":       name,
		"provider":   "google-vertex",
		"auth_type":  "service_account",
		"credential": credentialJSON,
		"project_id": projectID,
		"region":     region,
	})
	if err != nil {
		return err
	}
	code, body, err = c.call(token, http.MethodPost, "/api/v1/credentials", reqBody)
	if err != nil {
		return err
	}
	switch code {
	case http.StatusCreated:
		c.logf("bridge: model credential %q provisioned (project %s, region %s)", name, projectID, region)
		return nil
	case http.StatusConflict:
		// The one-LLM-per-team rule. The answer names the existing
		// credential; the service-account JSON never appears in it, and
		// neither our request body nor the answer is logged.
		var confl struct {
			Error              string `json:"error"`
			ExistingCredential string `json:"existing_credential"`
		}
		_ = json.Unmarshal(body, &confl)
		return fmt.Errorf("create credential %q: the team already has an LLM credential (%q); remove it or change suite_model_credential",
			name, confl.ExistingCredential)
	default:
		return fmt.Errorf("create credential %q: HTTP %d", name, code)
	}
}
