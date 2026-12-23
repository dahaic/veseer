package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/urfave/cli/v2"
)

func TestBackendAutoDetectionAndExplicitFlags(t *testing.T) {
	if got, err := resolveBackend("", "/tmp/matcher.db"); err != nil || got != backendSQLite {
		t.Fatalf("resolveBackend('', matcher.db) = %q, %v; want sqlite", got, err)
	}
	if got, err := resolveBackend("auto", "/tmp/matcher.vexidx"); err != nil || got != backendVexidx {
		t.Fatalf("resolveBackend('auto', matcher.vexidx) = %q, %v; want vexidx", got, err)
	}
	if got, err := resolveBackend("vexidx", "/tmp/custom-file"); err != nil || got != backendVexidx {
		t.Fatalf("resolveBackend('vexidx', custom-file) = %q, %v; want vexidx", got, err)
	}
	if got, err := resolveBackend("sqlite", "/tmp/matcher.vexidx"); err != nil || got != backendSQLite {
		t.Fatalf("resolveBackend('sqlite', matcher.vexidx) = %q, %v; want sqlite", got, err)
	}
	if _, err := resolveBackend("invalid", "/tmp/x"); err == nil {
		t.Fatal("expected error for invalid backend")
	}
}

func TestCLIUpdateAndScanVexidxAllFormats(t *testing.T) {
	dir := t.TempDir()
	archivePath := filepath.Join(dir, "feed.tar.zst")
	vexPath := filepath.Join(dir, "matcher.vexidx")

	// Build a minimal valid CSAF VEX .tar.zst archive.
	csafDoc := `{
	  "document": {
	    "title": "CVE-2025-8888",
	    "csaf_version": "2.0",
	    "category": "csaf_vex",
	    "tracking": {
	      "id": "CVE-2025-8888",
	      "status": "final",
	      "initial_release_date": "2025-01-01T00:00:00Z",
	      "current_release_date": "2025-01-01T00:00:00Z"
	    }
	  },
	  "product_tree": {
	    "branches": [
	      {"category":"product_name","name":"r9","product":{"name":"r9","product_id":"r9","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux:9::baseos"}}},
	      {"category":"product_version","name":"glibc","product":{"name":"glibc","product_id":"glibc-fix","product_identification_helper":{"purl":"pkg:rpm/redhat/glibc@2.34-99.el9?epoch=0"}}}
	    ],
	    "relationships": [
	      {"category":"default_component_of","full_product_name":{"name":"r9:glibc-fix","product_id":"r9:glibc-fix"},"product_reference":"glibc-fix","relates_to_product_reference":"r9"}
	    ]
	  },
	  "vulnerabilities": [{
	    "cve": "CVE-2025-8888",
	    "release_date": "2025-01-01T00:00:00Z",
	    "notes": [{"category":"description","text":"CLI test vulnerability"}],
	    "product_status": {"fixed":["r9:glibc-fix"]},
	    "threats": [{"category":"impact","details":"Important","product_ids":["r9:glibc-fix"]}],
	    "scores": [{"cvss_v3":{"version":"3.1","baseScore":7.8,"vectorString":"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},"products":["r9:glibc-fix"]}],
	    "remediations": [{"category":"vendor_fix","url":"https://access.redhat.com/errata/RHSA-2025:8888","product_ids":["r9:glibc-fix"]}]
	  }]
	}`

	var zbuf bytes.Buffer
	zw, err := zstd.NewWriter(&zbuf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: "2025/cve-2025-8888.json", Mode: 0o644, Size: int64(len(csafDoc)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(csafDoc)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archivePath, zbuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	app := &cli.App{
		Commands: []*cli.Command{scanCmd, updateCmd, catalogCmd},
	}

	// Run `veseer update` with .vexidx auto-detection from --db-path!
	if err := app.Run([]string{"veseer", "update", "--db-path", vexPath, "--vex-archive", archivePath}); err != nil {
		t.Fatalf("veseer update .vexidx: %v", err)
	}
	if _, err := os.Stat(vexPath); err != nil {
		t.Fatalf("expected .vexidx output file: %v", err)
	}

	// Prepare an empty OCI image tar so `veseer scan` runs offline without host DNF.
	ociPath := scanOCITar(t, scanLayerTar(t))

	for _, fmtName := range []string{"plain", "clair", "quay", "sarif"} {
		t.Run("format_"+fmtName, func(t *testing.T) {
			origStdout := os.Stdout
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			os.Stdout = w
			runErr := app.Run([]string{"veseer", "scan", "--backend", "vexidx", "--db-path", vexPath, "--image-path", ociPath, "--format", fmtName})
			_ = w.Close()
			os.Stdout = origStdout

			var out bytes.Buffer
			_, _ = out.ReadFrom(r)
			_ = r.Close()

			if runErr != nil {
				t.Fatalf("veseer scan --format %s failed: %v", fmtName, runErr)
			}
			if fmtName != "plain" {
				var parsed any
				if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
					t.Fatalf("veseer scan --format %s produced invalid JSON: %v\noutput:\n%s", fmtName, err, out.String())
				}
			} else if out.Len() == 0 {
				t.Fatal("veseer scan --format plain produced empty output")
			}
		})
	}
}
