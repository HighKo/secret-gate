package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/johnuopini/secret-gate/internal/opconnect"
)

// The gate process alone has access to a loopback Connect endpoint. Validate
// every returned ID, never follow redirects, never echo a Connect error body.
func connect(host, token string, allowHTTP bool) (func(context.Context, field) (string, error), error) {
	u, err := url.Parse(host)
	if err != nil {
		return nil, errors.New("invalid OP_CONNECT_HOST")
	}
	addr, err := netip.ParseAddrPort(u.Host)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery ||
		(u.Scheme != "http" && u.Scheme != "https") || (u.Path != "" && u.Path != "/") || token == "" {
		return nil, errors.New("set OP_CONNECT_HOST to a loopback URL with port and supply OP_CONNECT_TOKEN")
	}
	if u.Scheme == "http" && !allowHTTP {
		return nil, errors.New("use HTTPS for Connect or explicitly pass -allow-http-loopback for a trusted test machine")
	}
	c := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(ctx context.Context, f field) (string, error) {
		unavailable := errors.New("field unavailable")
		path := strings.TrimRight(host, "/") + "/v1/vaults/" + f.Vault + "/items/" + f.Item
		req, err := http.NewRequestWithContext(ctx, "GET", path, nil)
		if err != nil {
			return "", unavailable
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := c.Do(req)
		if err != nil {
			return "", unavailable
		}
		defer res.Body.Close()
		var item opconnect.Item
		if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&item) != nil ||
			item.ID != f.Item || item.Vault.ID != f.Vault {
			return "", unavailable
		}
		found := false
		var value string
		for _, v := range item.Fields {
			if v.ID == f.Field {
				if found {
					return "", unavailable
				}
				found = true
				value = v.Value
			}
		}
		if value == "" {
			return "", unavailable
		}
		return value, nil
	}, nil
}
