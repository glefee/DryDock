package software

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const listing = "drydock-software 1\n" +
	"[os]\nversion=9.8\nid=rocky\n" +
	"[kernel]\n5.14.0-687.10.1.el9_8.0.1.x86_64\n" +
	"[reboot]\nyes\n" +
	"[reboot packages]\nglibc\nkernel\nbad name; reboot\n" +
	"[restart services]\nauditd.service\nuser@1000.service\n$(id)\n" +
	"[packages rpm]\n" +
	"nginx\t1\t1.20.1\t14.el9_2.1\tx86_64\tnginx-1.20.1-14.el9_2.1.src.rpm\n" +
	"bash\t0\t5.1.8\t9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\n" +
	"gpg-pubkey\t0\t350d275d\t6279464b\t(none)\t(none)\n" +
	"postgresql-server\t0\t13.20\t1.el9\tx86_64\tpostgresql-13.20-1.el9.src.rpm\n" +
	"broken\tnot-a-number\t1\t1\tx86_64\tx.src.rpm\n" +
	"too\tfew\n" +
	"evil\x1b[31m\t0\t1\t1\tx86_64\tx.src.rpm\n" +
	"[packages deb]\n" +
	"openssl\t1:3.0.11-1~deb12u2\tamd64\topenssl\n" +
	"[services running]\n" +
	"nginx.service\n" +
	"sshd.service\n" +
	"not-a-service\n" +
	"[services enabled]\n" +
	"nginx.service\n" +
	"postgresql.service\n" +
	"[engine podman]\n" +
	"5.8.2\n" +
	"[containers podman]\n" +
	"0123abcd\tweb\tdocker.io/library/nginx:1.27\trunning\n" +
	"[images podman]\n" +
	"sha256:aaaa\tdocker.io/library/nginx\t1.27\tsha256:bbbb\n" +
	"sha256:cccc\t<none>\t<none>\t<none>\n" +
	"[containers podman user app]\n" +
	"feed\tcache\tdocker.io/library/redis:alpine\trunning\n" +
	"[containers podman user Bad;name]\n" +
	"dead\tx\ty\trunning\n" +
	"[image-os podman sha256:" + digest + "]\nversion=12\nid=debian\nid=$(reboot)\nrocky\n" +
	"[image-packages podman sha256:" + digest + " deb]\n" +
	"openssl\t1:3.0.11-1~deb12u2\tamd64\t\n" +
	"zlib1g\t1.2.13.dfsg-1\tamd64\tzlib\n" +
	"[image-packages podman sha256:nothex apk]\n" +
	"musl\t1.2.5-r0\tx86_64\tmusl\n" +
	"[image-packages podman sha256:" + digest + " rpm]\n" +
	"bash\t5\tx86_64\tbash\n" +
	"[containers nerdctl]\n" +
	"x\ty\tz\trunning\n" +
	"[end]\n"

func TestParse(t *testing.T) {
	inv, err := Parse(strings.NewReader(listing))
	if err != nil {
		t.Fatal(err)
	}
	if inv.OSID != "rocky" || inv.OSVersion != "9.8" {
		t.Errorf("os = %q %q", inv.OSID, inv.OSVersion)
	}
	if inv.Kernel != "5.14.0-687.10.1.el9_8.0.1.x86_64" || inv.Reboot == nil || !*inv.Reboot {
		t.Errorf("kernel = %q, reboot = %v", inv.Kernel, inv.Reboot)
	}
	if strings.Join(inv.RebootPackages, ",") != "glibc,kernel" || strings.Join(inv.RestartServices, ",") != "auditd,user@1000" {
		t.Errorf("reboot packages = %v, services = %v", inv.RebootPackages, inv.RestartServices)
	}
	if len(inv.Packages) != 4 {
		t.Fatalf("packages = %+v", inv.Packages)
	}
	if p := inv.Packages[0]; p.Name != "nginx" || p.EVR() != "1:1.20.1-14.el9_2.1" || p.Source != "nginx" || p.Manager != "rpm" {
		t.Errorf("first package = %+v", p)
	}
	if p := inv.Packages[3]; p.Manager != "deb" || p.Epoch != 1 || p.EVR() != "1:3.0.11-1~deb12u2" {
		t.Errorf("deb package = %+v", p)
	}
	if len(inv.Services) != 3 || inv.Services[0] != (Service{Name: "nginx", Running: true, Enabled: true}) || inv.Services[2] != (Service{Name: "postgresql", Enabled: true}) {
		t.Errorf("services = %+v", inv.Services)
	}
	if len(inv.Contents) != 1 || inv.Contents[0].OSID != "debian" || inv.Contents[0].OSVersion != "12" || len(inv.Contents[0].Packages) != 2 {
		t.Fatalf("image contents = %+v", inv.Contents)
	}
	if p := inv.Contents[0].Packages[0]; p.Manager != "deb" || p.Epoch != 1 || p.EVR() != "1:3.0.11-1~deb12u2" {
		t.Errorf("image package = %+v", p)
	}
	if len(inv.Containers) != 2 || inv.Containers[1].Owner != "app" || inv.Containers[0].Owner != "" {
		t.Errorf("rootless containers = %+v", inv.Containers)
	}
	if inv.Containers[0].Engine != "podman" || inv.Containers[0].Image != "docker.io/library/nginx:1.27" {
		t.Errorf("containers = %+v", inv.Containers)
	}
	if len(inv.Images) != 2 || inv.Images[1].Repository != "" || inv.Engines["podman"] != "5.8.2" {
		t.Errorf("images = %+v, engines = %v", inv.Images, inv.Engines)
	}
}

func TestParseRefusesWhatIsNotAWholeListing(t *testing.T) {
	for name, text := range map[string]string{
		"empty":         "",
		"other text":    "Last login: today\n[end]\n",
		"cut short":     strings.TrimSuffix(listing, "[end]\n"),
		"line too long": "drydock-software 1\n[packages rpm]\n" + strings.Repeat("a", 5000) + "\n[end]\n",
	} {
		if _, err := Parse(strings.NewReader(text)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error = %v, want ErrInvalid", name, err)
		}
	}
	silent, err := Parse(strings.NewReader("drydock-software 1\n[end]\n"))
	if err != nil || silent.Reboot != nil || silent.RestartServices != nil {
		t.Errorf("a machine that cannot tell = %+v, %v", silent, err)
	}
	long := "drydock-software 1\n[packages rpm]\n" + strings.Repeat("a", 400) + "\t0\t1\t1\tx\tx.src.rpm\n[end]\n"
	if inv, err := Parse(strings.NewReader(long)); err != nil || len(inv.Packages) != 0 {
		t.Errorf("a field too long was kept: %+v, %v", inv, err)
	}
}

func TestStacks(t *testing.T) {
	inv, err := Parse(strings.NewReader(listing))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Stack{}
	for _, s := range Stacks(inv) {
		got[s.ID] = s
	}
	if len(got) != 3 {
		t.Fatalf("stacks = %+v", got)
	}
	if s := got["nginx"]; !s.Running || s.Version != "1:1.20.1-14.el9_2.1" {
		t.Errorf("nginx = %+v", s)
	}
	if s := got["postgresql"]; s.Running || s.Name != "PostgreSQL" {
		t.Errorf("postgresql = %+v", s)
	}
	// Podman answers although no package carries it here.
	if s := got["podman"]; s.Version != "5.8.2" {
		t.Errorf("podman = %+v", s)
	}
}

func TestBOM(t *testing.T) {
	inv, err := Parse(strings.NewReader(listing))
	if err != nil {
		t.Fatal(err)
	}
	subject := Subject{Name: "srv-01", Distribution: "rocky", OSVersion: "9.8", CollectedAt: time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)}
	bom := NewBOM("00000000-0000-0000-0000-000000000001", "test", subject, inv.Packages, inv.Images)
	if bom.SpecVersion != "1.5" || bom.Metadata.Timestamp != "2026-11-28T08:00:00Z" || bom.Metadata.Component.Name != "srv-01" {
		t.Errorf("bom = %+v", bom)
	}
	purls := map[string]string{}
	containers := 0
	for _, c := range bom.Components {
		purls[c.Name] = c.PURL
		if c.Type == "container" {
			containers++
		}
	}
	if got, want := purls["nginx"], "pkg:rpm/rocky/nginx@1.20.1-14.el9_2.1?arch=x86_64&epoch=1"; got != want {
		t.Errorf("rpm purl = %q, want %q", got, want)
	}
	if got, want := purls["openssl"], "pkg:deb/rocky/openssl@1:3.0.11-1~deb12u2?arch=amd64"; got != want {
		t.Errorf("deb purl = %q, want %q", got, want)
	}
	if containers != 1 || len(bom.Components) != 6 {
		t.Errorf("components = %d, containers = %d", len(bom.Components), containers)
	}
}

func TestStackOf(t *testing.T) {
	for pkg, want := range map[string]string{
		"nginx": "nginx", "nginx-mod-stream": "nginx", "httpd-tools": "httpd", "mod_ssl": "httpd", "libpq5": "postgresql",
		"postgresql-libs": "postgresql", "openssh-clients": "openssh", "openssh-server": "openssh", "docker-ce-cli": "docker",
		"qemu-kvm": "libvirt", "java-17-openjdk-headless": "java", "php-fpm": "php", "kernel": "", "glibc": "", "openssl-libs": "",
		"bash": "", "nginxx": "",
	} {
		id, _, ok := StackOf(pkg)
		if id != want || ok != (want != "") {
			t.Errorf("StackOf(%q) = %q, %v; want %q", pkg, id, ok, want)
		}
	}
}
