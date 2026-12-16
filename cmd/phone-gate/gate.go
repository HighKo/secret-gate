package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// A grant belongs to one open Unix-socket request. There is no bearer credential
// for retrieval, no poll-for-secret API and no client/session cache.
const lifetime = 90 * time.Second

type field struct {
	Vault string `json:"vault"`
	Item  string `json:"item"`
	Field string `json:"field"`
}

type request struct {
	Alias  string `json:"alias"`
	Reason string `json:"reason"`
}

type challenge struct {
	request
	field
	ID      string `json:"id"`
	Expires int64  `json:"expires"`
}

// The phone reconstructs this from the same fields it renders. All string
// fields are single-line, validated before the challenge can become pending.
func (c challenge) message(pin string) []byte {
	return []byte(fmt.Sprintf("secret-gate/approve/v1\n%s\n%s\n%d\n%s\n%s\n%s\n%s\n%s",
		pin, c.ID, c.Expires, c.Alias, c.Vault, c.Item, c.Field, c.Reason))
}

type pending struct {
	challenge
	result  chan bool
	ctx     context.Context
	decided bool
}

type gate struct {
	policy   map[string]field
	phone    *ecdsa.PublicKey
	pin      string
	pollHash [32]byte
	fetch    func(context.Context, field) (string, error)
	mu       sync.Mutex
	current  *pending
}

var (
	identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	aliasName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	reasonText = regexp.MustCompile(`^[[:print:]]{1,160}$`)
)

func decode(r io.Reader, dst any) error {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

func readPolicy(r io.Reader) (map[string]field, error) {
	var p map[string]field
	if err := decode(r, &p); err != nil || len(p) == 0 {
		return nil, errors.New("invalid or empty policy")
	}
	for a, f := range p {
		if !aliasName.MatchString(a) || !identifier.MatchString(f.Vault) || !identifier.MatchString(f.Item) || !identifier.MatchString(f.Field) {
			return nil, errors.New("invalid alias or vault/item/field ID in policy")
		}
	}
	return p, nil
}

type reply struct {
	Value   string `json:"value,omitempty"`
	Failure string `json:"failure,omitempty"`
}

// read runs only on the local Unix socket.
func (g *gate) read(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var in request
	if r.Method != "POST" || r.URL.Path != "/v1/read" || decode(http.MaxBytesReader(w, r.Body, 1024), &in) != nil ||
		!reasonText.MatchString(in.Reason) || strings.TrimSpace(in.Reason) != in.Reason {
		http.Error(w, "invalid request", 400)
		return
	}
	f, ok := g.policy[in.Alias]
	if !ok {
		http.Error(w, "alias absent from policy", 403)
		return
	}

	var nonce [32]byte
	rand.Read(nonce[:])
	expires := time.Now().Add(lifetime).Unix()
	ctx, cancel := context.WithDeadline(r.Context(), time.Unix(expires, 0))
	defer cancel()
	p := &pending{
		challenge: challenge{request: in, field: f, ID: hex.EncodeToString(nonce[:]), Expires: expires},
		result:    make(chan bool, 1), ctx: ctx,
	}
	g.mu.Lock()
	if g.current != nil {
		g.mu.Unlock()
		http.Error(w, "another request is active", 409)
		return
	}
	g.current = p
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.current = nil
		g.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Gate-Ref", p.ID[:12])
	if err := http.NewResponseController(w).Flush(); err != nil {
		return
	}
	send := json.NewEncoder(w)
	select {
	case <-ctx.Done():
		send.Encode(reply{Failure: "request expired"})
	case yes := <-p.result:
		if !yes {
			send.Encode(reply{Failure: "denied on phone"})
			return
		}
		if !p.live() {
			send.Encode(reply{Failure: "request expired"})
			return
		}
		// A failure consumes the grant too. No retry, even if Connect times out.
		value, err := g.fetch(ctx, f)
		if !p.live() {
			send.Encode(reply{Failure: "request expired"})
		} else if err != nil || value == "" {
			send.Encode(reply{Failure: "Connect could not supply the exact field"})
		} else {
			send.Encode(reply{Value: value})
		}
	}
}

func (p *pending) live() bool {
	return p.ctx.Err() == nil && time.Now().Unix() < p.Expires
}

type decision struct {
	ID        string `json:"id"`
	Action    string `json:"action"`
	Signature []byte `json:"signature,omitempty"`
}

// The polling credential gates metadata and denial. Only the paired signing
// key can release a field. No value or retrieval handle is sent to Android.
func (g *gate) mobile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	digest := sha256.Sum256([]byte(token))
	if !ok || token == "" || subtle.ConstantTimeCompare(digest[:], g.pollHash[:]) != 1 {
		http.Error(w, "unauthorized", 401)
		return
	}
	var d decision
	switch {
	case r.Method == "POST" && r.URL.Path == "/v1/decision":
		if decode(http.MaxBytesReader(w, r.Body, 1024), &d) != nil || d.ID == "" {
			http.Error(w, "bad decision", 400)
			return
		}
	case r.Method == "GET" && r.URL.Path == "/v1/pending":
	default:
		http.NotFound(w, r)
		return
	}

	g.mu.Lock()
	p := g.current
	active := p != nil && !p.decided && p.live()
	if r.Method == "GET" {
		g.mu.Unlock()
		if !active {
			w.WriteHeader(204)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(p.challenge)
		return
	}
	defer g.mu.Unlock()
	if !active || d.ID != p.ID {
		http.Error(w, "no matching live request", 409)
		return
	}
	switch d.Action {
	case "approve":
		h := sha256.Sum256(p.message(g.pin))
		if !ecdsa.VerifyASN1(g.phone, h[:], d.Signature) {
			http.Error(w, "invalid approval", 403)
			return
		}
	case "deny":
	default:
		http.Error(w, "invalid action", 400)
		return
	}
	p.decided = true
	p.result <- d.Action == "approve"
	w.WriteHeader(204)
}
