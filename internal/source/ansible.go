package source

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// maxInventory bounds an Ansible inventory file.
const maxInventory = 4 << 20

func fetchAnsible(ctx context.Context, client *http.Client, cfg Config, secret string) ([]Host, error) {
	header := http.Header{}
	if secret != "" {
		header.Set("Authorization", "Bearer "+secret)
	}
	data, _, err := do(ctx, client, http.MethodGet, cfg.URL, header, nil)
	if err != nil {
		return nil, err
	}
	return ParseAnsible(data)
}

type ansibleGroup struct {
	hosts    map[string]bool
	children map[string]bool
	port     int
}

type ansibleHost struct {
	address string
	port    int
}

type ansibleInventory struct {
	groups map[string]*ansibleGroup
	hosts  map[string]*ansibleHost
}

func (inv *ansibleInventory) group(name string) *ansibleGroup {
	g, ok := inv.groups[name]
	if !ok {
		g = &ansibleGroup{hosts: map[string]bool{}, children: map[string]bool{}}
		inv.groups[name] = g
	}
	return g
}

// addHosts records the hosts a pattern such as "web[01:03]" stands for.
func (inv *ansibleInventory) addHosts(group, pattern string, vars map[string]string) error {
	names, err := expandPattern(pattern)
	if err != nil {
		return err
	}
	for _, name := range names {
		h, ok := inv.hosts[name]
		if !ok {
			if len(inv.hosts) >= MaxHosts {
				return errors.New("too many hosts")
			}
			h = &ansibleHost{}
			inv.hosts[name] = h
		}
		if v := plain(vars["ansible_host"]); v != "" {
			h.address = v
		}
		if port, err := strconv.Atoi(plain(vars["ansible_port"])); err == nil {
			h.port = port
		}
		inv.group(group).hosts[name] = true
	}
	return nil
}

// plain returns a literal value, and nothing for a template.
func plain(v string) string {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	if strings.Contains(v, "{{") {
		return ""
	}
	return v
}

// ParseAnsible reads an inventory in the INI or the YAML format. It keeps the
// hosts, their groups, their address and their port, and nothing else:
// accounts and passwords an inventory may hold are not read.
func ParseAnsible(data []byte) ([]Host, error) {
	if len(data) > maxInventory {
		return nil, failure(CodeTooLarge, nil)
	}
	inv := &ansibleInventory{groups: map[string]*ansibleGroup{}, hosts: map[string]*ansibleHost{}}

	var tree map[string]any
	var err error
	if yaml.Unmarshal(data, &tree) == nil && isGroupTree(tree) {
		for name, node := range tree {
			if err = inv.walkYAML(name, node, 0); err != nil {
				break
			}
		}
	} else {
		err = inv.parseINI(data)
	}
	if err != nil {
		return nil, failure(CodeInvalidInventory, err)
	}
	if len(inv.hosts) == 0 {
		return nil, failure(CodeInvalidInventory, errors.New("no host found"))
	}
	return inv.resolve(), nil
}

func isGroupTree(tree map[string]any) bool {
	if len(tree) == 0 {
		return false
	}
	for _, node := range tree {
		if _, ok := node.(map[string]any); !ok && node != nil {
			return false
		}
	}
	return true
}

func (inv *ansibleInventory) walkYAML(name string, node any, depth int) error {
	if depth > 32 {
		return errors.New("groups are nested too deep")
	}
	g := inv.group(name)
	body, _ := node.(map[string]any)
	if vars, ok := body["vars"].(map[string]any); ok {
		if port, err := strconv.Atoi(plain(fmt.Sprint(vars["ansible_port"]))); err == nil {
			g.port = port
		}
	}
	if hosts, ok := body["hosts"].(map[string]any); ok {
		for pattern, raw := range hosts {
			vars := map[string]string{}
			if hostVars, ok := raw.(map[string]any); ok {
				for _, key := range []string{"ansible_host", "ansible_port"} {
					if v, ok := hostVars[key]; ok && v != nil {
						vars[key] = fmt.Sprint(v)
					}
				}
			}
			if err := inv.addHosts(name, pattern, vars); err != nil {
				return err
			}
		}
	}
	if children, ok := body["children"].(map[string]any); ok {
		for child, childNode := range children {
			g.children[child] = true
			if err := inv.walkYAML(child, childNode, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (inv *ansibleInventory) parseINI(data []byte) error {
	section, mode := "ungrouped", "hosts"
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			section, mode, _ = strings.Cut(line[1:len(line)-1], ":")
			if mode == "" {
				mode = "hosts"
			}
			if section == "" || (mode != "hosts" && mode != "vars" && mode != "children") {
				return fmt.Errorf("unknown section %q", line)
			}
			inv.group(section)
			continue
		}
		switch mode {
		case "children":
			inv.group(section).children[line] = true
			inv.group(line)
		case "vars":
			key, value, _ := strings.Cut(line, "=")
			if strings.TrimSpace(key) == "ansible_port" {
				if port, err := strconv.Atoi(plain(value)); err == nil {
					inv.group(section).port = port
				}
			}
		default:
			fields := strings.Fields(line)
			vars := map[string]string{}
			for _, field := range fields[1:] {
				if key, value, ok := strings.Cut(field, "="); ok {
					vars[key] = value
				}
			}
			pattern := fields[0]
			// "host:2222" is the old way to write a port.
			if i := strings.LastIndexByte(pattern, ':'); i > strings.LastIndexByte(pattern, ']') {
				if _, err := strconv.Atoi(pattern[i+1:]); err == nil && vars["ansible_port"] == "" {
					vars["ansible_port"] = pattern[i+1:]
					pattern = pattern[:i]
				}
			}
			if err := inv.addHosts(section, pattern, vars); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

// expandPattern expands numeric and alphabetic ranges: "db[1:3]", "n[a:c]".
func expandPattern(pattern string) ([]string, error) {
	open := strings.IndexByte(pattern, '[')
	if open < 0 {
		return []string{pattern}, nil
	}
	end := strings.IndexByte(pattern[open:], ']')
	if end < 0 {
		return nil, fmt.Errorf("unclosed range in %q", pattern)
	}
	end += open
	parts := strings.Split(pattern[open+1:end], ":")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, fmt.Errorf("unreadable range in %q", pattern)
	}
	var values []string
	first, errFirst := strconv.Atoi(parts[0])
	last, errLast := strconv.Atoi(parts[1])
	step := 1
	if len(parts) == 3 {
		var err error
		if step, err = strconv.Atoi(parts[2]); err != nil || step < 1 {
			return nil, fmt.Errorf("unreadable range in %q", pattern)
		}
	}
	switch {
	case errFirst == nil && errLast == nil && first <= last && (last-first)/step < 1024:
		for n := first; n <= last; n += step {
			values = append(values, fmt.Sprintf("%0*d", len(parts[0]), n))
		}
	case len(parts[0]) == 1 && len(parts[1]) == 1 && parts[0][0] <= parts[1][0]:
		const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
		from, to := strings.IndexByte(letters, parts[0][0]), strings.IndexByte(letters, parts[1][0])
		if from < 0 || to < 0 {
			return nil, fmt.Errorf("unreadable range in %q", pattern)
		}
		for i := from; i <= to; i += step {
			values = append(values, letters[i:i+1])
		}
	default:
		return nil, fmt.Errorf("unreadable range in %q", pattern)
	}
	tails, err := expandPattern(pattern[end+1:])
	if err != nil {
		return nil, err
	}
	if len(values)*len(tails) > 4096 {
		return nil, fmt.Errorf("range too large in %q", pattern)
	}
	names := make([]string, 0, len(values)*len(tails))
	for _, v := range values {
		for _, tail := range tails {
			names = append(names, pattern[:open]+v+tail)
		}
	}
	return names, nil
}

// resolve gives each host the groups it belongs to, directly or through a
// parent group, and the port of its nearest group when it has none.
func (inv *ansibleInventory) resolve() []Host {
	parents := map[string][]string{}
	for name, g := range inv.groups {
		for child := range g.children {
			parents[child] = append(parents[child], name)
		}
	}
	hosts := make([]Host, 0, len(inv.hosts))
	for name, h := range inv.hosts {
		host := Host{Ref: name, Name: name, Address: h.address, Port: h.port}
		if host.Address == "" {
			host.Address = name
		}
		seen := map[string]bool{}
		var queue []string
		for groupName, g := range inv.groups {
			if g.hosts[name] {
				queue = append(queue, groupName)
			}
		}
		sort.Strings(queue)
		for len(queue) > 0 {
			groupName := queue[0]
			queue = queue[1:]
			if seen[groupName] {
				continue
			}
			seen[groupName] = true
			if host.Port == 0 {
				host.Port = inv.groups[groupName].port
			}
			if groupName != "all" && groupName != "ungrouped" {
				host.Groups = append(host.Groups, groupName)
			}
			up := parents[groupName]
			sort.Strings(up)
			queue = append(queue, up...)
		}
		if host.Port == 0 {
			if all, ok := inv.groups["all"]; ok {
				host.Port = all.port
			}
		}
		hosts = append(hosts, host)
	}
	return hosts
}
