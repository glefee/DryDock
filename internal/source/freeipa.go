package source

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

// fetchFreeIPA opens a session with a password, then lists the hosts with the
// JSON-RPC call host_find.
func fetchFreeIPA(ctx context.Context, client *http.Client, cfg Config, secret string) ([]Host, error) {
	base, err := checkURL(cfg.URL)
	if err != nil {
		return nil, err
	}
	root := strings.TrimRight(base.String(), "/")
	// FreeIPA refuses requests whose referer is not its own address.
	referer := root + "/ipa"

	form := url.Values{"user": {cfg.Account}, "password": {secret}}
	_, cookies, err := do(ctx, client, http.MethodPost, root+"/ipa/session/login_password", http.Header{
		"Content-Type": {"application/x-www-form-urlencoded"}, "Accept": {"text/plain"}, "Referer": {referer},
	}, []byte(form.Encode()))
	if err != nil {
		return nil, err
	}
	var session string
	for _, cookie := range cookies {
		if cookie.Name == "ipa_session" {
			session = cookie.Value
		}
	}
	if session == "" {
		return nil, failure(CodeUnauthorized, nil)
	}

	call, err := json.Marshal(map[string]any{
		"id": 0, "method": "host_find",
		"params": []any{[]string{""}, map[string]any{"all": true, "sizelimit": 0, "version": "2.251"}},
	})
	if err != nil {
		return nil, failure(CodeInvalidConfig, nil)
	}
	data, _, err := do(ctx, client, http.MethodPost, root+"/ipa/session/json", http.Header{
		"Content-Type": {"application/json"}, "Accept": {"application/json"}, "Referer": {referer},
		"Cookie": {"ipa_session=" + session},
	}, call)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Error  json.RawMessage `json:"error"`
		Result *struct {
			Result []struct {
				FQDN       []string `json:"fqdn"`
				HostGroups []string `json:"memberof_hostgroup"`
			} `json:"result"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &answer); err != nil || answer.Result == nil {
		return nil, failure(CodeUnexpectedResponse, nil)
	}
	if len(answer.Result.Result) > MaxHosts {
		return nil, failure(CodeTooLarge, nil)
	}
	hosts := make([]Host, 0, len(answer.Result.Result))
	for _, entry := range answer.Result.Result {
		if len(entry.FQDN) == 0 {
			continue
		}
		fqdn := entry.FQDN[0]
		hosts = append(hosts, Host{Ref: fqdn, Name: fqdn, Address: fqdn, Groups: entry.HostGroups})
	}
	return hosts, nil
}
