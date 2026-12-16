// Command phone-gate is a separate, fail-closed approval path. It imports
// none of the Telegram, daemon, session, or legacy request handlers.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func secureDir(path string, private bool) error {
	info, err := os.Lstat(path)
	mask := os.FileMode(0022)
	if private {
		mask = 0077
	}
	if err != nil || !info.IsDir() || info.Mode().Perm()&mask != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return fmt.Errorf("expected a secure directory owned by the gate user: %s", path)
	}
	return nil
}

func serve(dir, policy, socket, group string, allowHTTP bool) error {
	if err := secureDir(dir, true); err != nil {
		return err
	}
	var s state
	file, err := os.Open(filepath.Join(dir, "pair.json"))
	if err != nil {
		return err
	}
	defer file.Close()
	if err := decode(file, &s); err != nil {
		return errors.New("invalid pairing state")
	}
	key, err := phoneKey(s.Phone)
	if err != nil {
		return err
	}
	p, err := os.Open(policy)
	if err != nil {
		return err
	}
	defer p.Close()
	entries, err := readPolicy(p)
	if err != nil {
		return err
	}
	fetch, err := connect(os.Getenv("OP_CONNECT_HOST"), os.Getenv("OP_CONNECT_TOKEN"), allowHTTP)
	if err != nil {
		return err
	}
	g := gate{phone: key, pin: s.pin(), pollHash: s.PollHash, policy: entries, fetch: fetch}
	if err := secureDir(filepath.Dir(socket), false); err != nil {
		return err
	}
	// Only the gate user may create files in the socket directory. Keep the
	// socket private while setting up optional access for the client group.
	old := syscall.Umask(0077)
	listener, err := net.Listen("unix", socket)
	syscall.Umask(old)
	if err != nil {
		return err
	}
	defer listener.Close()
	if group != "" {
		gr, err := user.LookupGroup(group)
		if err != nil {
			return err
		}
		gid, err := strconv.Atoi(gr.Gid)
		if err != nil {
			return err
		}
		if err := os.Chown(socket, -1, gid); err != nil {
			return err
		}
		if err := os.Chmod(socket, 0660); err != nil {
			return err
		}
	} else if err := os.Chmod(socket, 0600); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Handler: http.HandlerFunc(g.read), ReadTimeout: 5 * time.Second, WriteTimeout: lifetime + 5*time.Second, MaxHeaderBytes: 4096}
	defer srv.Close()
	done := make(chan error, 2)
	go func() { done <- srv.Serve(listener) }()
	go func() { done <- s.serveMobile(ctx, http.HandlerFunc(g.mobile)) }()
	log.Printf("Open Secret Gate to review requests on %s:%s. Local socket %s", s.Home.Addr(), mobilePort, socket)
	select {
	case <-ctx.Done():
		return nil
	case err := <-done:
		return err
	}
}

func readOnce(socket, alias, reason string) (string, error) {
	if os.Getenv("OP_CONNECT_TOKEN") != "" {
		return "", errors.New("remove OP_CONNECT_TOKEN from the client environment")
	}
	if !aliasName.MatchString(alias) || !reasonText.MatchString(reason) || strings.TrimSpace(reason) != reason {
		return "", errors.New("supply an alias and -reason with 1 to 160 printable ASCII characters")
	}
	c := &http.Client{
		Timeout: lifetime + 5*time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer c.CloseIdleConnections()
	body := fmt.Sprintf(`{"alias":%q,"reason":%q}`, alias, reason)
	res, err := c.Post("http://unix/v1/read", "application/json", strings.NewReader(body))
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 200:
		fmt.Fprintf(os.Stderr, "Open Secret Gate and match %s for %s within 90 seconds.\n", res.Header.Get("X-Gate-Ref"), alias)
	case 403:
		return "", errors.New("alias absent from policy")
	case 409:
		return "", errors.New("another request is active")
	default:
		return "", errors.New("gate rejected request")
	}
	var result reply
	if decode(res.Body, &result) != nil {
		return "", errors.New("no valid result from gate")
	}
	if result.Failure != "" {
		return "", errors.New(result.Failure)
	}
	if result.Value == "" {
		return "", errors.New("empty result from gate")
	}
	return result.Value, nil
}

func run(args []string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return errors.New("usage: phone-gate pair|serve|get|exec -h")
	}
	fs := flag.NewFlagSet(args[0], flag.ExitOnError)
	dir := fs.String("state", filepath.Join(home, ".config", "phone-gate"), "private pairing directory")
	socket := fs.String("socket", "", "Unix socket (default <state>/gate.sock)")
	var network, policy, group, reason, env string
	var allowHTTP bool
	switch args[0] {
	case "pair":
		fs.StringVar(&network, "home", "", "private IPv4 address and prefix of this host")
	case "serve":
		fs.BoolVar(&allowHTTP, "allow-http-loopback", false, "allow an unauthenticated Connect server for trusted local testing")
		fs.StringVar(&policy, "policy", "", "path to alias allowlist JSON")
		fs.StringVar(&group, "group", "", "optional client group for the socket")
	case "exec", "get":
		fs.StringVar(&reason, "reason", "", "why this field is needed")
		if args[0] == "exec" {
			fs.StringVar(&env, "env", "", "variable for the child process")
		}
	default:
		return errors.New("usage: phone-gate pair|serve|get|exec -h")
	}
	fs.Parse(args[1:])
	if *socket == "" {
		*socket = filepath.Join(*dir, "gate.sock")
	}
	switch args[0] {
	case "pair":
		return pair(*dir, network)
	case "serve":
		return serve(*dir, policy, *socket, group, allowHTTP)
	case "get":
		if fs.NArg() != 1 {
			return errors.New("usage: phone-gate get -reason WHY ALIAS")
		}
		value, err := readOnce(*socket, fs.Arg(0), reason)
		if err != nil {
			return err
		}
		_, err = fmt.Fprint(os.Stdout, value)
		return err
	default:
		if fs.NArg() < 2 || !regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`).MatchString(env) {
			return errors.New("usage: phone-gate exec -reason WHY -env NAME ALIAS COMMAND [ARGS...]")
		}
		cmd := exec.Command(fs.Arg(1), fs.Args()[2:]...)
		if cmd.Err != nil {
			return cmd.Err
		}
		value, err := readOnce(*socket, fs.Arg(0), reason)
		if err != nil {
			return err
		}
		cmd.Env = append(os.Environ(), env+"="+value)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return cmd.Run()
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.ExitCode())
		}
		log.Fatal(err)
	}
}
