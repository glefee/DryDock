package source

import (
	"bytes"
	"context"
	"encoding/xml"
	"net/http"
	"strconv"
	"strings"
)

type oneVM struct {
	ID       int64  `xml:"ID"`
	Name     string `xml:"NAME"`
	Group    string `xml:"GNAME"`
	Template struct {
		NICs []struct {
			IP string `xml:"IP"`
		} `xml:"NIC"`
	} `xml:"TEMPLATE"`
	UserTemplate struct {
		Labels string `xml:"LABELS"`
	} `xml:"USER_TEMPLATE"`
}

// fetchOpenNebula lists the virtual machines that are not terminated, with the
// XML-RPC call one.vmpool.infoextended.
func fetchOpenNebula(ctx context.Context, client *http.Client, cfg Config, secret string) ([]Host, error) {
	var call bytes.Buffer
	call.WriteString(`<?xml version="1.0"?><methodCall><methodName>one.vmpool.infoextended</methodName><params><param><value><string>`)
	if err := xml.EscapeText(&call, []byte(cfg.Account+":"+secret)); err != nil {
		return nil, failure(CodeInvalidConfig, nil)
	}
	call.WriteString(`</string></value></param>`)
	// Every owner (-2), the whole range (-1, -1), any state but terminated (-1).
	for _, n := range []int{-2, -1, -1, -1} {
		call.WriteString(`<param><value><int>` + strconv.Itoa(n) + `</int></value></param>`)
	}
	call.WriteString(`</params></methodCall>`)

	data, _, err := do(ctx, client, http.MethodPost, cfg.URL, http.Header{"Content-Type": {"text/xml"}}, call.Bytes())
	if err != nil {
		return nil, err
	}
	// The answer is an array: success, then the pool as an XML string.
	var answer struct {
		Values []struct {
			Boolean *int    `xml:"boolean"`
			String  *string `xml:"string"`
		} `xml:"params>param>value>array>data>value"`
	}
	if err := xml.Unmarshal(data, &answer); err != nil || len(answer.Values) < 2 || answer.Values[0].Boolean == nil || answer.Values[1].String == nil {
		return nil, failure(CodeUnexpectedResponse, nil)
	}
	if *answer.Values[0].Boolean != 1 {
		return nil, failure(CodeUnauthorized, nil)
	}
	var pool struct {
		VMs []oneVM `xml:"VM"`
	}
	if err := xml.Unmarshal([]byte(*answer.Values[1].String), &pool); err != nil {
		return nil, failure(CodeUnexpectedResponse, nil)
	}
	if len(pool.VMs) > MaxHosts {
		return nil, failure(CodeTooLarge, nil)
	}
	hosts := make([]Host, 0, len(pool.VMs))
	for _, vm := range pool.VMs {
		host := Host{Ref: "vm:" + strconv.FormatInt(vm.ID, 10), Name: vm.Name, Address: vm.Name}
		for _, nic := range vm.Template.NICs {
			if nic.IP != "" {
				host.Address = nic.IP
				break
			}
		}
		if vm.Group != "" {
			host.Groups = []string{vm.Group}
		}
		if vm.UserTemplate.Labels != "" {
			host.Tags = strings.Split(vm.UserTemplate.Labels, ",")
		}
		hosts = append(hosts, host)
	}
	return hosts, nil
}
