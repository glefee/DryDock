package server

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"drydock/internal/api"
	"drydock/internal/sshprobe"
)

func TestSoftwareIsCollectedSearchedAndExported(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator, viewer := a.login("alice"), a.login("oscar"), a.login("victor")
	machine := trusted(t, a, operator, newIdentity(t, a, admin, "prod"))
	base := "/api/v1/machines/" + machine.Id.String()

	before := decode[api.Software](t, a.get(viewer, base+"/software"))
	if before.CollectedAt != nil || before.Packages != 0 || len(before.Stacks) != 0 {
		t.Fatalf("software before any collection = %+v", before)
	}
	if rec := a.get(viewer, base+"/sbom"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "software_not_collected") {
		t.Errorf("sbom before any collection: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(viewer, http.MethodPost, base+"/software", nil); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer collected: %d", rec.Code)
	}

	rec := a.send(operator, http.MethodPost, base+"/software", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("collect: %d %s", rec.Code, rec.Body.String())
	}
	got := decode[api.Software](t, rec)
	if got.CollectedAt == nil || got.Error != "" || got.Packages != 8 || len(got.Containers) != 3 || len(got.Images) != 3 || len(got.Services) != 4 {
		t.Fatalf("software = %+v", got)
	}
	stacks := map[string]api.Stack{}
	for _, s := range got.Stacks {
		stacks[s.Id] = s
	}
	if len(stacks) != 4 || !stacks["nginx"].Running || stacks["postgresql"].Running || stacks["podman"].Version != "5:5.4.0-9.el9" || !stacks["openssh"].Running {
		t.Errorf("stacks = %+v", got.Stacks)
	}

	if c := got.Containers[2]; c.Owner != "appli" || c.Name != "cache" {
		t.Errorf("rootless container = %+v", c)
	}
	if i := got.Images[0]; i.Os != "alpine" || i.Packages != 3 || got.Images[2].Packages != 0 || got.Images[2].Owner != "appli" {
		t.Errorf("images = %+v", got.Images)
	}
	inside := decode[[]api.Package](t, a.get(viewer, base+"/images/"+got.Images[0].Id+"/packages"))
	if len(inside) != 3 || inside[1].Name != "libcrypto3" || inside[1].Manager != "apk" || inside[1].Source != "openssl" {
		t.Errorf("packages of the image = %+v", inside)
	}
	imageBOM := a.get(viewer, base+"/images/"+got.Images[0].Id+"/sbom")
	if imageBOM.Code != http.StatusOK || !strings.Contains(imageBOM.Body.String(), "pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64") || !strings.Contains(imageBOM.Body.String(), `"type":"container"`) {
		t.Errorf("bill of materials of the image: %d %s", imageBOM.Code, imageBOM.Body.String())
	}
	for _, id := range []string{got.Images[1].Id, "sha256:" + strings.Repeat("0", 64), "..%2f..%2fetc"} {
		if rec := a.get(viewer, base+"/images/"+id+"/packages"); rec.Code != http.StatusNotFound && rec.Code != http.StatusBadRequest {
			t.Errorf("packages of image %q: %d", id, rec.Code)
		}
	}

	packages := decode[[]api.Package](t, a.get(viewer, base+"/packages"))
	if len(packages) != 8 || packages[1].Name != "nginx" || packages[1].Version != "1:1.20.1-14.el9_2.1" || packages[1].Source != "nginx" {
		t.Errorf("packages = %+v", packages)
	}

	bom := decode[map[string]any](t, a.get(viewer, base+"/sbom"))
	components, _ := bom["components"].([]any)
	if bom["bomFormat"] != "CycloneDX" || bom["specVersion"] != "1.5" || len(components) != 12 {
		t.Errorf("bom = %v components, %v %v", len(components), bom["bomFormat"], bom["specVersion"])
	}
	if !strings.Contains(a.get(viewer, base+"/sbom").Body.String(), "pkg:rpm/rocky/nginx@1.20.1-14.el9_2.1?arch=x86_64\\u0026epoch=1") &&
		!strings.Contains(a.get(viewer, base+"/sbom").Body.String(), "pkg:rpm/rocky/nginx@1.20.1-14.el9_2.1?arch=x86_64&epoch=1") {
		t.Error("the bill of materials lacks the purl of nginx")
	}

	for query, want := range map[string]int{"nginx": 2, "GRAFANA": 1, "zzz": 0, "openss": 3, "musl": 1, "redis": 1} {
		hits := decode[[]api.SoftwareHit](t, a.get(viewer, "/api/v1/software?q="+query))
		if len(hits) != want {
			t.Errorf("search %q = %+v, want %d hits", query, hits, want)
		}
	}
	if hits := decode[[]api.SoftwareHit](t, a.get(viewer, "/api/v1/software?q=nginx")); hits[0].Kind != "stack" || !hits[0].Running || hits[0].Machine.Name != machine.Name {
		t.Errorf("first hit = %+v", hits[0])
	}
	if rec := a.get(viewer, "/api/v1/software?q=a"); rec.Code != http.StatusBadRequest {
		t.Errorf("a one-letter search: %d", rec.Code)
	}
	if len(a.db.events("software.collect")) != 1 {
		t.Error("a collection must be audited")
	}
}

func TestSoftwareDistrustsTheListing(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator := a.login("alice"), a.login("oscar")
	machine := trusted(t, a, operator, newIdentity(t, a, admin, "prod"))
	base := "/api/v1/machines/" + machine.Id.String()
	if rec := a.send(operator, http.MethodPost, base+"/software", nil); rec.Code != http.StatusOK {
		t.Fatalf("collect: %d", rec.Code)
	}

	for name, c := range map[string]struct {
		out  string
		err  error
		code string
	}{
		"cut short":      {out: "drydock-software 1\n[packages rpm]\nbash\t0\t5\t1\tx86_64\tbash-5-1.src.rpm\n", code: "invalid_listing"},
		"not a listing":  {out: "<html>", code: "invalid_listing"},
		"too large":      {err: sshprobe.ErrOutputTooLarge, code: "listing_too_large"},
		"wrapper absent": {err: &sshprobe.ExecError{Status: sshprobe.StatusOK, ExitCode: 1}, code: "wrapper_refused"},
		"unreachable":    {err: &sshprobe.ExecError{Status: sshprobe.StatusUnreachable, ExitCode: -1}, code: "unreachable"},
	} {
		a.runner.exec = func(_ context.Context, _ sshprobe.Target, command string, _ io.Reader, _ int64) ([]byte, error) {
			if command != "sudo -n /usr/libexec/drydock/audit software" {
				t.Errorf("%s: command = %q", name, command)
			}
			return []byte(c.out), c.err
		}
		got := decode[api.Software](t, a.send(operator, http.MethodPost, base+"/software", nil))
		// A failed collection keeps what was known.
		if got.Error != c.code || got.Packages != 8 {
			t.Errorf("%s: software = error %q, %d packages", name, got.Error, got.Packages)
		}
	}
}
