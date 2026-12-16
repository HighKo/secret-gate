package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const pollToken = "poll-credential"

var allowed = field{"vault1", "item1", "password"}

func newGate(t *testing.T) (*gate, *ecdsa.PrivateKey, *atomic.Int32) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	calls := new(atomic.Int32)
	g := &gate{
		policy: map[string]field{"build": allowed},
		phone:  &key.PublicKey, pin: "1234567890abcdef1234567890abcdef",
		pollHash: sha256.Sum256([]byte(pollToken)),
		fetch: func(_ context.Context, f field) (string, error) {
			calls.Add(1)
			if f != allowed {
				t.Errorf("fetched wrong field %v", f)
			}
			return "only-the-password", nil
		},
	}
	return g, key, calls
}

func (g *gate) mobileRequest(method, path, token string, d decision) *httptest.ResponseRecorder {
	b, _ := json.Marshal(d)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	g.mobile(w, r)
	return w
}

func (g *gate) decide(d decision) int {
	return g.mobileRequest("POST", "/v1/decision", pollToken, d).Code
}

func (g *gate) waitChallenge(t *testing.T) challenge {
	t.Helper()
	for range 500 {
		w := g.mobileRequest("GET", "/v1/pending", pollToken, decision{})
		if w.Code == 200 {
			var c challenge
			if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
				t.Fatal(err)
			}
			if len(c.ID) != 64 || c.Expires <= time.Now().Unix() || c.Expires > time.Now().Unix()+90 || c.Alias != "build" || c.field != allowed || c.Reason != "run build" {
				t.Fatalf("unexpected challenge %s", w.Body)
			}
			if strings.Contains(w.Body.String(), "only-the-password") {
				t.Fatal("secret in phone response")
			}
			return c
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("no challenge")
	return challenge{}
}

func approve(t *testing.T, key *ecdsa.PrivateKey, c challenge, pin string) decision {
	t.Helper()
	sum := sha256.Sum256(c.message(pin))
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return decision{c.ID, "approve", sig}
}

func TestUnixClientSingleUse(t *testing.T) {
	t.Setenv("OP_CONNECT_TOKEN", "")
	g, key, calls := newGate(t)
	dir, err := os.MkdirTemp("", "pg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "gate.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	s := http.Server{Handler: http.HandlerFunc(g.read)}
	defer s.Close()
	go s.Serve(listener)
	result := make(chan string, 1)
	requestOnce := func() {
		value, err := readOnce(socket, "build", "run build")
		if err != nil {
			result <- err.Error()
		} else {
			result <- value
		}
	}
	go requestOnce()
	c := g.waitChallenge(t)
	if _, err := readOnce(socket, "build", "second request"); err == nil {
		t.Fatal("overlapped active request")
	}
	if calls.Load() != 0 {
		t.Fatal("called Connect before a grant")
	}
	if g.mobileRequest("GET", "/v1/pending", "wrong", decision{}).Code != 401 {
		t.Fatal("read metadata without paired credential")
	}
	valid := approve(t, key, c, g.pin)
	if g.mobileRequest("POST", "/v1/decision", "wrong", valid).Code != 401 {
		t.Fatal("accepted wrong poll token")
	}
	if g.decide(decision{ID: c.ID, Action: "approve"}) != 403 {
		t.Fatal("accepted empty signature")
	}
	_, other, _ := newGate(t)
	if g.decide(approve(t, other, c, g.pin)) != 403 || g.decide(approve(t, key, c, "other gate")) != 403 {
		t.Fatal("accepted a different phone or gate")
	}
	for _, mutate := range []func(*challenge){
		func(c *challenge) { c.Alias = "other" },
		func(c *challenge) { c.Reason = "different" },
		func(c *challenge) { c.Vault = "other" },
		func(c *challenge) { c.Item = "other" },
		func(c *challenge) { c.Field = "username" },
		func(c *challenge) { c.Expires++ },
		func(c *challenge) { c.ID = "other" },
	} {
		change := c
		mutate(&change)
		d := approve(t, key, change, g.pin)
		d.ID = c.ID
		if g.decide(d) != 403 {
			t.Fatalf("accepted modified challenge %+v", change)
		}
	}
	const attempts = 12
	codes := make(chan int, attempts)
	for range attempts {
		go func() { codes <- g.decide(valid) }()
	}
	wins := 0
	for range attempts {
		switch code := <-codes; code {
		case 204:
			wins++
		case 409:
		default:
			t.Fatalf("unexpected status %d", code)
		}
	}
	if wins != 1 || <-result != "only-the-password" || calls.Load() != 1 {
		t.Fatalf("wins %d, Connect reads %d", wins, calls.Load())
	}
	go requestOnce()
	fresh := g.waitChallenge(t)
	if c.ID == fresh.ID || g.decide(valid) != 409 {
		t.Fatal("replayed consumed grant")
	}
	valid.ID = fresh.ID
	if g.decide(valid) != 403 {
		t.Fatal("replayed signature on another nonce")
	}
	if g.decide(decision{ID: fresh.ID, Action: "deny"}) != 204 || <-result != "denied on phone" || calls.Load() != 1 {
		t.Fatal("denial failed")
	}
}

func TestFailClosed(t *testing.T) {
	g, key, calls := newGate(t)
	for _, path := range []string{"/v1/read", "/v1/pair", "/request", "/secret/abc", "/telegram", "/session"} {
		if g.mobileRequest("POST", path, pollToken, decision{}).Code != 404 {
			t.Errorf("unexpected mobile route %s", path)
		}
	}
	for _, body := range []string{
		`{"alias":"other","reason":"test"}`,
		`{"alias":"build","reason":"bad\nline"}`,
		`{"alias":"build","reason":""}`,
		`{"alias":"build","reason":"test","field":"other"}`,
		`{"alias":"build","reason":"test","session":true}`,
		`{"alias":"build","reason":"test"}{}`,
	} {
		w := httptest.NewRecorder()
		g.read(w, httptest.NewRequest("POST", "/v1/read", strings.NewReader(body)))
		if w.Code < 400 {
			t.Fatalf("accepted %s", body)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	g.current = &pending{challenge: challenge{ID: "test", Expires: time.Now().Unix()}, ctx: ctx, result: make(chan bool, 1)}
	if g.decide(approve(t, key, g.current.challenge, g.pin)) != 409 {
		t.Fatal("accepted expired approval")
	}
	g.current.Expires += 90
	cancel()
	if g.decide(approve(t, key, g.current.challenge, g.pin)) != 409 || calls.Load() != 0 {
		t.Fatal("accepted disconnected client")
	}
}

func TestFailedOrLateFetchConsumesGrant(t *testing.T) {
	for _, late := range []bool{false, true} {
		g, key, _ := newGate(t)
		r := httptest.NewRequest("POST", "/v1/read", strings.NewReader(`{"alias":"build","reason":"run build"}`))
		ctx, cancel := context.WithCancel(r.Context())
		g.fetch = func(context.Context, field) (string, error) {
			if late {
				cancel()
				return "SENSITIVE", nil
			}
			return "", errors.New("SENSITIVE")
		}
		done := make(chan struct{})
		w := httptest.NewRecorder()
		go func() { defer close(done); g.read(w, r.WithContext(ctx)) }()
		c := g.waitChallenge(t)
		d := approve(t, key, c, g.pin)
		if g.decide(d) != 204 {
			t.Fatal("expected approval")
		}
		<-done
		cancel()
		if strings.Contains(w.Body.String(), "SENSITIVE") || !strings.Contains(w.Body.String(), "failure") || g.decide(d) != 409 {
			t.Fatalf("leaked or replayed %s", w.Body)
		}
	}
}

func TestPolicy(t *testing.T) {
	for _, body := range []string{
		`{}`, `{"prod":{"vault":"v","item":"x"}}`,
		`{"prod":{"vault":"v","item":"../x","field":"f"}}`,
		`{"prod":{"vault":"v","item":"x","field":"*"}}`,
		`{"prod":{"vault":"v","item":"x","field":"f","allow_all":true}}`,
	} {
		if _, err := readPolicy(strings.NewReader(body)); err == nil {
			t.Fatalf("accepted %s", body)
		}
	}
	if _, err := readPolicy(strings.NewReader(`{"prod":{"vault":"v","item":"x","field":"f"}}`)); err != nil {
		t.Fatal(err)
	}
}
