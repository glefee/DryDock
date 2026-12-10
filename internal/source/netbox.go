package source

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const netboxPage = 200

type netboxNamed struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

type netboxObject struct {
	ID        int64   `json:"id"`
	Name      *string `json:"name"`
	PrimaryIP *struct {
		Address string `json:"address"`
	} `json:"primary_ip"`
	Site     *netboxNamed  `json:"site"`
	Role     *netboxNamed  `json:"role"`
	Cluster  *netboxNamed  `json:"cluster"`
	Platform *netboxNamed  `json:"platform"`
	Tags     []netboxNamed `json:"tags"`
}

// netboxFilter parses a filter and removes the paging parameters from it.
func netboxFilter(filter string) (url.Values, error) {
	values, err := url.ParseQuery(filter)
	if err != nil || len(filter) > 300 {
		return nil, failure(CodeInvalidConfig, errors.New("the filter is not valid"))
	}
	for _, reserved := range []string{"limit", "offset", "brief", "format"} {
		values.Del(reserved)
	}
	return values, nil
}

func fetchNetBox(ctx context.Context, client *http.Client, cfg Config, secret string) ([]Host, error) {
	base, err := checkURL(cfg.URL)
	if err != nil {
		return nil, err
	}
	filter, err := netboxFilter(cfg.Filter)
	if err != nil {
		return nil, err
	}
	header := http.Header{"Accept": {"application/json"}}
	// Version 2 tokens of NetBox are sent as bearer tokens.
	if strings.HasPrefix(secret, "nbt_") {
		header.Set("Authorization", "Bearer "+secret)
	} else {
		header.Set("Authorization", "Token "+secret)
	}

	collections := []struct{ path, prefix string }{{"/api/virtualization/virtual-machines/", "vm:"}}
	if cfg.Devices {
		collections = append(collections, struct{ path, prefix string }{"/api/dcim/devices/", "device:"})
	}
	var hosts []Host
	for _, collection := range collections {
		// Pages are asked by offset: the "next" link of an answer is not followed.
		for offset := 0; ; offset += netboxPage {
			query := url.Values{}
			for key, list := range filter {
				query[key] = list
			}
			query.Set("limit", strconv.Itoa(netboxPage))
			query.Set("offset", strconv.Itoa(offset))
			target := *base
			target.Path = strings.TrimRight(base.Path, "/") + collection.path
			target.RawQuery = query.Encode()

			data, _, err := do(ctx, client, http.MethodGet, target.String(), header.Clone(), nil)
			if err != nil {
				return nil, err
			}
			var page struct {
				Results []netboxObject `json:"results"`
			}
			if err := json.Unmarshal(data, &page); err != nil {
				return nil, failure(CodeUnexpectedResponse, nil)
			}
			for _, o := range page.Results {
				if o.Name == nil || *o.Name == "" {
					continue
				}
				host := Host{Ref: collection.prefix + strconv.FormatInt(o.ID, 10), Name: *o.Name, Address: *o.Name}
				if o.PrimaryIP != nil {
					host.Address, _, _ = strings.Cut(o.PrimaryIP.Address, "/")
				}
				for _, group := range []*netboxNamed{o.Site, o.Role, o.Cluster} {
					if group != nil && group.Name != "" {
						host.Groups = append(host.Groups, group.Name)
					}
				}
				if o.Platform != nil {
					host.Tags = append(host.Tags, o.Platform.Slug)
				}
				for _, tag := range o.Tags {
					host.Tags = append(host.Tags, tag.Slug)
				}
				hosts = append(hosts, host)
			}
			if len(hosts) > MaxHosts {
				return nil, failure(CodeTooLarge, nil)
			}
			if len(page.Results) < netboxPage {
				break
			}
		}
	}
	return hosts, nil
}
