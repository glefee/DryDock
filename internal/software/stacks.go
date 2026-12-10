package software

import (
	"regexp"
	"sort"
)

// Stack is a piece of software worth naming on a machine: a web server, a
// database, a container engine.
type Stack struct {
	ID      string
	Name    string
	Version string
	// Running reports that one of its services runs.
	Running bool
}

type stackRule struct {
	id, name string
	// packages matches the name of the package that carries the version.
	packages *regexp.Regexp
	// services matches the services of the stack, without ".service".
	services *regexp.Regexp
	// family matches every package that belongs to the stack: modules,
	// libraries, tools.
	family *regexp.Regexp
}

func rule(id, name, packages, services string, family ...string) stackRule {
	all := "(?:" + packages + ")(?:-.*)?"
	if len(family) > 0 {
		all += "|" + family[0]
	}
	return stackRule{
		id: id, name: name, packages: regexp.MustCompile("^(?:" + packages + ")$"), services: regexp.MustCompile("^(?:" + services + ")$"),
		family: regexp.MustCompile("^(?:" + all + ")$"),
	}
}

var stackRules = []stackRule{
	rule("nginx", "nginx", `nginx|nginx-core`, `nginx`),
	rule("httpd", "Apache HTTP Server", `httpd|apache2`, `httpd|apache2`, `mod_.*|libapache2-mod-.*`),
	rule("haproxy", "HAProxy", `haproxy`, `haproxy`),
	rule("envoy", "Envoy", `envoy|getenvoy-envoy`, `envoy`),
	rule("tomcat", "Apache Tomcat", `tomcat|tomcat\d+`, `tomcat\d*`, `tomcat.*`),
	rule("postgresql", "PostgreSQL", `postgresql-server|postgresql\d+-server|postgresql-\d+`, `postgresql(?:-\d+|@.*)?`, `postgresql.*|libpq.*`),
	rule("mariadb", "MariaDB", `mariadb-server|MariaDB-server`, `mariadb|mysql`, `mariadb.*|MariaDB.*|galera.*`),
	rule("mysql", "MySQL", `mysql-server|mysql-community-server|mysql-server-\d.*`, `mysqld|mysql`, `mysql.*`),
	rule("redis", "Redis", `redis|redis-server|valkey`, `redis|redis-server|valkey`, `redis.*|valkey.*`),
	rule("mongodb", "MongoDB", `mongodb-org-server|mongodb-server`, `mongod`, `mongodb.*`),
	rule("elasticsearch", "Elasticsearch", `elasticsearch|opensearch`, `elasticsearch|opensearch`, `elasticsearch.*|opensearch.*`),
	rule("rabbitmq", "RabbitMQ", `rabbitmq-server`, `rabbitmq-server`, `rabbitmq.*|erlang.*`),
	rule("freeipa", "FreeIPA", `ipa-server|freeipa-server`, `ipa`, `ipa-.*|freeipa-.*`),
	rule("389ds", "389 Directory Server", `389-ds-base`, `dirsrv@.*`, `389-ds.*`),
	rule("keycloak", "Keycloak", `keycloak`, `keycloak`),
	rule("samba", "Samba", `samba`, `smb|smbd`, `samba.*|libsmbclient.*|libwbclient.*`),
	rule("bind", "BIND", `bind|bind9`, `named|bind9`, `bind9?.*`),
	rule("postfix", "Postfix", `postfix`, `postfix(?:@.*)?`),
	rule("docker", "Docker", `docker-ce|docker\.io|moby-engine|docker-engine`, `docker`, `docker.*|moby-.*`),
	rule("podman", "Podman", `podman`, `podman`),
	rule("containerd", "containerd", `containerd\.io|containerd`, `containerd`, `containerd.*`),
	rule("kubernetes", "Kubernetes", `kubelet`, `kubelet`, `kube.*`),
	rule("libvirt", "libvirt", `libvirt-daemon`, `libvirtd|virtqemud`, `libvirt.*|qemu.*`),
	rule("opennebula", "OpenNebula", `opennebula|opennebula-node-kvm`, `opennebula`, `opennebula.*`),
	rule("zabbix-agent", "Zabbix agent", `zabbix-agent2?`, `zabbix-agent2?`),
	rule("openssh", "OpenSSH server", `openssh-server`, `sshd|ssh`, `openssh.*`),
	rule("php", "PHP", `php|php-common|php\d+(?:\.\d+)?-common`, `php\d*(?:\.\d+)?-fpm`, `php.*`),
	rule("nodejs", "Node.js", `nodejs`, ``, `nodejs.*|npm`),
	rule("java", "Java", `java-\d+(?:\.\d+)*-openjdk-headless|openjdk-\d+-jre-headless|temurin-\d+-j(?:dk|re)`, ``, `java-.*-openjdk.*|openjdk-.*|temurin-.*`),
	rule("ansible", "Ansible", `ansible-core|ansible`, ``),
}

// Stacks names the notable software of an inventory, in alphabetical order.
// A container engine that answers counts even when no package carries it.
func Stacks(inv *Inventory) []Stack {
	running := map[string]bool{}
	for _, s := range inv.Services {
		running[s.Name] = s.Running
	}
	var found []Stack
	for _, r := range stackRules {
		stack := Stack{ID: r.id, Name: r.name}
		present := false
		for _, p := range inv.Packages {
			if r.packages.MatchString(p.Name) {
				// Several versions side by side: one is kept, always the same.
				if !present || p.EVR() > stack.Version {
					stack.Version = p.EVR()
				}
				present = true
			}
		}
		if version, ok := inv.Engines[r.id]; ok && !present {
			present, stack.Version = true, version
		}
		if !present {
			continue
		}
		for name, up := range running {
			stack.Running = stack.Running || (up && r.services.String() != "^(?:)$" && r.services.MatchString(name))
		}
		found = append(found, stack)
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Name < found[j].Name })
	return found
}

// StackOf names the stack a package belongs to, if any: "nginx" for
// nginx-mod-stream, "postgresql" for libpq5. Other packages belong to the
// operating system.
func StackOf(pkg string) (id, name string, ok bool) {
	for _, r := range stackRules {
		if r.family.MatchString(pkg) {
			return r.id, r.name, true
		}
	}
	return "", "", false
}

// StackName returns the name of a stack from its ID.
func StackName(id string) (string, bool) {
	for _, r := range stackRules {
		if r.id == id {
			return r.name, true
		}
	}
	return "", false
}
