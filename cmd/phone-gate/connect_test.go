package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConnect(t *testing.T) {
	for _, host := range []string{"http://127.0.0.1:8080", "https://127.0.0.1:8080/path", "https://example.com:8080", "https://192.168.1.1:8080", "https://127.0.0.1:8080?query", "https://localhost:8080"} {
		if _, err := connect(host, "token", false); err == nil {
			t.Errorf("accepted %s", host)
		}
	}
	for _, tc := range []struct {
		body    string
		allowed bool
	}{
		{`{"id":"item1","vault":{"id":"vault1"},"fields":[{"id":"password","value":"wanted"},{"id":"other","value":"private"}]}`, true},
		{`{"id":"other","vault":{"id":"vault1"},"fields":[{"id":"password","value":"private"}]}`, false},
		{`{"id":"item1","vault":{"id":"other"},"fields":[{"id":"password","value":"private"}]}`, false},
		{`{"id":"item1","vault":{"id":"vault1"},"fields":[{"label":"password","value":"private"}]}`, false},
		{`{"id":"item1","vault":{"id":"vault1"},"fields":[{"id":"password","value":"private"},{"id":"password","value":"private"}]}`, false},
		{"error", false}, {"redirect", false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != "/v1/vaults/vault1/items/item1" || r.Header.Get("Authorization") != "Bearer test" {
				t.Errorf("wrong Connect request, or followed redirect")
				http.Error(w, "private", 500)
				return
			}
			switch tc.body {
			case "redirect":
				http.Redirect(w, r, "/other", 302)
			case "error":
				http.Error(w, "private", 403)
			default:
				fmt.Fprint(w, tc.body)
			}
		}))
		fetch, err := connect(srv.URL, "test", true)
		if err != nil {
			t.Fatal(err)
		}
		value, err := fetch(t.Context(), allowed)
		srv.Close()
		if tc.allowed {
			if err != nil || value != "wanted" {
				t.Fatalf("expected one field, got %q %v", value, err)
			}
		} else if value != "" || err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("unsafe response %q %v", value, err)
		}
	}
}

func TestPairing(t *testing.T) {
	for _, prefix := range []string{"0.0.0.0/0", "172.16.0.1/8", "127.0.0.1/8", "8.8.8.8/24", "192.168.1.1/10", "10.0.0.1/32", "fd00::1/64"} {
		if privateSubnet(netip.MustParsePrefix(prefix)) {
			t.Fatalf("accepted %s", prefix)
		}
	}
	home := netip.MustParsePrefix("192.168.1.23/24")
	if !privateSubnet(home) {
		t.Fatal("rejected private subnet")
	}
	s, err := newState(home)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(s.Certificate)
	if err != nil || cert.VerifyHostname("192.168.1.23") != nil || len(s.pin()) != 32 {
		t.Fatal("invalid TLS identity")
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrong, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if _, err := phoneKey(wrong); err == nil {
		t.Fatal("accepted wrong curve")
	}
	path := filepath.Join(t.TempDir(), "pair.json")
	if err := s.save(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("state must be private")
	}
	if err := s.save(path); err == nil {
		t.Fatal("overwrote pairing")
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("accepted outside LAN") })
	r := httptest.NewRequest("GET", "https://192.168.1.23:9443/v1/pending", nil)
	r.RemoteAddr = "8.8.8.8:1234"
	r.Header.Set("X-Forwarded-For", "192.168.1.10")
	s.lan(next).ServeHTTP(httptest.NewRecorder(), r)
}
