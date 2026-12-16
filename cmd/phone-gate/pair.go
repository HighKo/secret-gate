package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

const mobilePort = "9443"

type state struct {
	Home        netip.Prefix
	Certificate []byte
	TLSKey      []byte
	Phone       []byte
	PollHash    [32]byte
}

func (s state) pin() string {
	h := sha256.Sum256(s.Certificate)
	return hex.EncodeToString(h[:16])
}

func privateSubnet(home netip.Prefix) bool {
	if !home.Addr().Is4() || home.Bits() > 30 {
		return false
	}
	for _, prefix := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		block := netip.MustParsePrefix(prefix)
		if block.Contains(home.Addr()) && home.Bits() >= block.Bits() {
			return true
		}
	}
	return false
}

func localInterface(home netip.Prefix) bool {
	if !privateSubnet(home) {
		return false
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagBroadcast == 0 ||
			iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			if addr.String() == home.String() {
				return true
			}
		}
	}
	return false
}

func (s state) lan(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || r.TLS == nil || !s.Home.Contains(peer.Addr()) || peer.Addr() == s.Home.Addr() || !localInterface(s.Home) {
			http.Error(w, "outside home network", 403)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s state) serveMobile(ctx context.Context, h http.Handler) error {
	if !localInterface(s.Home) {
		return errors.New("home must match a live private IPv4 interface and prefix, e.g. 192.168.1.23/24")
	}
	key, err := x509.ParseECPrivateKey(s.TLSKey)
	if err != nil {
		return err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{s.Certificate}, PrivateKey: key}}}
	server := &http.Server{
		Addr: net.JoinHostPort(s.Home.Addr().String(), mobilePort), TLSConfig: cfg, Handler: s.lan(h),
		ReadTimeout: 5 * time.Second, WriteTimeout: 130 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096,
	}
	server.SetKeepAlivesEnabled(false)
	go func() {
		<-ctx.Done()
		server.Close()
	}()
	return server.ListenAndServeTLS("", "")
}

func newState(home netip.Prefix) (state, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return state{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return state{}, err
	}
	template := x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IP(home.Addr().AsSlice())},
	}
	cert, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return state{}, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	return state{Home: home, Certificate: cert, TLSKey: der}, err
}

func phoneKey(der []byte) (*ecdsa.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	pub, ok := k.(*ecdsa.PublicKey)
	if err != nil || !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("expected a P-256 phone public key")
	}
	return pub, nil
}

type enrollment struct {
	Public []byte `json:"public"`
	Token  string `json:"token"`
}

// Confirm both the public key and polling credential on the trusted terminal.
// An unauthenticated LAN peer reaching the pairing port first cannot enroll
// itself by racing the real phone.
func (e enrollment) fingerprint() string {
	h := sha256.Sum256([]byte("pair/v1\n" + base64.StdEncoding.EncodeToString(e.Public) + "\n" + e.Token))
	return hex.EncodeToString(h[:6])
}

func pair(dir, network string) error {
	home, err := netip.ParsePrefix(network)
	if err != nil || !localInterface(home) {
		return errors.New("specify -home with the Mac's private LAN IPv4 address and prefix, e.g. 192.168.1.23/24")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := secureDir(dir, true); err != nil {
		return err
	}
	path := filepath.Join(dir, "pair.json")
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return errors.New("state already exists or inaccessible, use a fresh private directory")
	}
	s, err := newState(home)
	if err != nil {
		return err
	}
	fmt.Printf("Open Secret Gate on home Wi-Fi. Enter %s and this certificate pin within two minutes.\n%s\n", home.Addr(), s.pin())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var started atomic.Bool
	done := make(chan error, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var e enrollment
		if r.Method != "POST" || r.URL.Path != "/v1/pair" || decode(http.MaxBytesReader(w, r.Body, 1024), &e) != nil {
			http.Error(w, "bad enrollment", 400)
			return
		}
		token, err := hex.DecodeString(e.Token)
		if _, keyErr := phoneKey(e.Public); keyErr != nil || err != nil || len(token) != 32 {
			http.Error(w, "bad enrollment", 400)
			return
		}
		if !started.CompareAndSwap(false, true) {
			http.Error(w, "busy", 409)
			return
		}
		fmt.Print("Type the 12 characters shown on your phone to confirm its key, or 'cancel' to abort: ")
		var input string
		fmt.Fscan(os.Stdin, &input)
		var result error
		if !strings.EqualFold(input, e.fingerprint()) || ctx.Err() != nil || r.Context().Err() != nil {
			result = errors.New("phone code mismatch, cancellation or timeout")
		} else {
			s.Phone = e.Public
			s.PollHash = sha256.Sum256([]byte(e.Token))
			result = s.save(path)
		}
		if result != nil {
			http.Error(w, "pairing failed", 403)
		} else {
			w.WriteHeader(204)
		}
		http.NewResponseController(w).Flush()
		done <- result
	})
	go func() { done <- s.serveMobile(ctx, h) }()
	select {
	case <-ctx.Done():
		return errors.New("pairing expired")
	case err := <-done:
		if err == nil {
			log.Print("Paired. The pairing listener will close.")
		}
		return err
	}
}

func (s state) save(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(s)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
