package vexidx_test

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	ds_sqlite "github.com/ComplianceAsCode/veseer/datastore/sqlite"
	"github.com/ComplianceAsCode/veseer/datastore/vexidx"
	"github.com/quay/claircore"
	"github.com/quay/claircore/libvuln"
	"github.com/quay/claircore/libvuln/driver"
	_ "github.com/quay/claircore/matchers/defaults"
	"github.com/quay/claircore/rhel/vex"
	"github.com/quay/claircore/toolkit/types"
	"github.com/quay/claircore/toolkit/types/cpe"
)

type noopLockSource struct{}

func (noopLockSource) TryLock(ctx context.Context, _ string) (context.Context, context.CancelFunc) {
	return context.WithCancel(ctx)
}
func (noopLockSource) Lock(ctx context.Context, _ string) (context.Context, context.CancelFunc) {
	return context.WithCancel(ctx)
}
func (noopLockSource) Close(context.Context) error { return nil }

type normFinding struct {
	CVE            string
	FixedInVersion string
	NormSeverity   string
	CVSSVector     string
	RepoCPE        string
	HasRHSALink    bool
	Description    string
}

func extractFindings(vr *claircore.VulnerabilityReport, pkgID string) []normFinding {
	var out []normFinding
	for _, vid := range vr.PackageVulnerabilities[pkgID] {
		v := vr.Vulnerabilities[vid]
		out = append(out, normFinding{
			CVE:            v.Name,
			FixedInVersion: v.FixedInVersion,
			NormSeverity:   v.NormalizedSeverity.String(),
			CVSSVector:     v.Severity,
			RepoCPE:        v.Repo.Name,
			HasRHSALink:    strings.Contains(v.Links, "https://access.redhat.com/errata/RHSA-"),
			Description:    v.Description,
		})
	}
	slices.SortFunc(out, func(a, b normFinding) int {
		if c := strings.Compare(a.CVE, b.CVE); c != 0 {
			return c
		}
		if c := strings.Compare(a.RepoCPE, b.RepoCPE); c != 0 {
			return c
		}
		return strings.Compare(a.FixedInVersion, b.FixedInVersion)
	})
	return out
}

// TestDifferentialParitySQLiteVsVexidx ingests a representative multi-file CSAF 2.0
// VEX JSON corpus into BOTH claircore+SQLite and .vexidx, evaluates identical
// RPM + catalog/repository IndexReports, and asserts exact parity across all
// standard cases while explicitly verifying and documenting the known_not_affected
// per-repo shadowing behavior where claircore skips RPM known_not_affected rows.
func TestDifferentialParitySQLiteVsVexidx(t *testing.T) {
	ctx := context.Background()
	docs := buildDifferentialFixtureCorpus(t)

	// 1. Ingest corpus into claircore + SQLite via vex.NewParser() + sqliteMatcherStore.
	sqlitePath := filepath.Join(t.TempDir(), "baseline.db")
	sqliteStore, err := ds_sqlite.NewSQLiteMatcherStore(sqlitePath, true)
	if err != nil {
		t.Fatalf("NewSQLiteMatcherStore: %v", err)
	}
	ccParser := vex.NewParser()
	var allCCVulns []*claircore.Vulnerability
	for name, raw := range docs {
		vs, pErr := ccParser.Parse(ctx, raw)
		if pErr != nil {
			t.Fatalf("claircore vex.Parser.Parse(%s): %v", name, pErr)
		}
		allCCVulns = append(allCCVulns, vs...)
	}
	if _, err := sqliteStore.UpdateVulnerabilities(ctx, "rhel-vex", "fixture-fp-1", allCCVulns); err != nil {
		t.Fatalf("sqlite UpdateVulnerabilities: %v", err)
	}

	lv, err := libvuln.New(ctx, &libvuln.Options{
		Client:                   &http.Client{},
		Store:                    sqliteStore,
		Locker:                   noopLockSource{},
		DisableBackgroundUpdates: true,
		UpdateWorkers:            1,
		MatcherNames:             []string{"rhel"},
		UpdaterSets:              []string{},
		Enrichers:                []driver.Enricher{},
	})
	if err != nil {
		t.Fatalf("libvuln.New: %v", err)
	}

	// 2. Ingest the exact same corpus into .vexidx.
	vexPath := filepath.Join(t.TempDir(), "candidate.vexidx")
	builder, err := vexidx.NewBuilder(vexidx.BuildMetadata{})
	if err != nil {
		t.Fatalf("vexidx.NewBuilder: %v", err)
	}
	docNames := make([]string, 0, len(docs))
	for k := range docs {
		docNames = append(docNames, k)
	}
	slices.Sort(docNames)
	for _, name := range docNames {
		if err := builder.AddDocument(docs[name]); err != nil {
			t.Fatalf("vexidx AddDocument(%s): %v", name, err)
		}
	}
	if err := builder.WriteFile(vexPath); err != nil {
		t.Fatalf("vexidx WriteFile: %v", err)
	}

	idx, err := vexidx.Open(vexPath)
	if err != nil {
		t.Fatalf("vexidx Open: %v", err)
	}
	defer idx.Close()
	if err := idx.VerifyDigest(); err != nil {
		t.Fatalf("vexidx VerifyDigest: %v", err)
	}

	// 3. Build identical RPM + catalog CPE IndexReport covering all scenarios.
	ir := &claircore.IndexReport{
		Repositories: map[string]*claircore.Repository{
			"r9-baseos":    {ID: "r9-baseos", Key: "rhel-cpe-repository", CPE: cpe.MustUnbind("cpe:/o:redhat:enterprise_linux:9::baseos")},
			"r9-appstream": {ID: "r9-appstream", Key: "rhel-cpe-repository", CPE: cpe.MustUnbind("cpe:/a:redhat:enterprise_linux:9::appstream")},
			"r8-baseos":    {ID: "r8-baseos", Key: "rhel-cpe-repository", CPE: cpe.MustUnbind("cpe:/o:redhat:enterprise_linux:8::baseos")},
			"r8-appstream": {ID: "r8-appstream", Key: "rhel-cpe-repository", CPE: cpe.MustUnbind("cpe:/a:redhat:enterprise_linux:8::appstream")},
			"r90-eus":      {ID: "r90-eus", Key: "rhel-cpe-repository", CPE: cpe.MustUnbind("cpe:/o:redhat:enterprise_linux:9.0::baseos")},
			"r94-eus":      {ID: "r94-eus", Key: "rhel-cpe-repository", CPE: cpe.MustUnbind("cpe:/o:redhat:enterprise_linux:9.4::baseos")},
		},
		Packages: map[string]*claircore.Package{
			// (a) Vulnerable binary RPM (< FixedEVR with Epoch 1)
			"openssl-vuln": {
				ID: "openssl-vuln", Name: "openssl-libs", Version: "1:3.0.7-24.el9", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "openssl", Version: "1:3.0.7-24.el9", Kind: types.SourcePackage},
			},
			// (b) Patched binary RPM (>= FixedEVR)
			"openssl-patched": {
				ID: "openssl-patched", Name: "openssl-libs", Version: "1:3.0.7-27.el9", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "openssl", Version: "1:3.0.7-27.el9", Kind: types.SourcePackage},
			},
			// (c) Architecture-filtered binary RPM (s390x not in x86_64|aarch64 rule)
			"archpkg-s390x": {
				ID: "archpkg-s390x", Name: "microcode_ctl", Version: "20230808-2.el9", Arch: "s390x", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "microcode_ctl", Version: "20230808-2.el9", Kind: types.SourcePackage},
			},
			"archpkg-x86_64": {
				ID: "archpkg-x86_64", Name: "microcode_ctl", Version: "20230808-2.el9", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "microcode_ctl", Version: "20230808-2.el9", Kind: types.SourcePackage},
			},
			// (d) Unpatched known_affected via SourceRPM split (python3-libxml2 built from libxml2.src)
			"subpkg-unpatched": {
				ID: "subpkg-unpatched", Name: "python3-libxml2", Version: "2.9.13-5.el9", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "libxml2", Version: "2.9.13-5.el9", Kind: types.SourcePackage},
			},
			// (e) Modular RPMs: postgresql:15 vulnerable, postgresql:16 patched
			"pg15-vuln": {
				ID: "pg15-vuln", Name: "postgresql-server", Version: "15.5-1.module+el9", Module: "postgresql:15", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "postgresql", Version: "15.5-1.module+el9", Kind: types.SourcePackage},
			},
			"pg16-patched": {
				ID: "pg16-patched", Name: "postgresql-server", Version: "16.2-1.module+el9", Module: "postgresql:16", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "postgresql", Version: "16.2-1.module+el9", Kind: types.SourcePackage},
			},
			// (f) Per-product threat severity & CVSS override: RHEL 9 High/8.8 vs RHEL 8 Medium/5.3
			"sev-rhel9": {
				ID: "sev-rhel9", Name: "gnutls", Version: "3.8.2-1.el9", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "gnutls", Version: "3.8.2-1.el9", Kind: types.SourcePackage},
			},
			"sev-rhel8": {
				ID: "sev-rhel8", Name: "gnutls", Version: "3.6.16-8.el8", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "gnutls", Version: "3.6.16-8.el8", Kind: types.SourcePackage},
			},
			// (g) Multi-repo known_not_affected shadowing:
			// Package present in BOTH r90-eus (known_not_affected) AND r94-eus (affected via enterprise_linux:9):
			// BOTH engines must report CVE-2024-9006!
			"shadow-multirepo": {
				ID: "shadow-multirepo", Name: "expat", Version: "2.5.0-1.el9", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "expat", Version: "2.5.0-1.el9", Kind: types.SourcePackage},
			},
			// (h) Single-repo known_not_affected shadowing:
			// Package present ONLY in r90-eus (explicitly known_not_affected, while parent CPE enterprise_linux:9 is known_affected):
			// Intentional documented divergence:
			// - .vexidx subtracts unaffectedRepos -> 0 findings (true negative)
			// - claircore+SQLite ignores RPM known_not_affected (claircore/rhel/vex/parser.go:1080) -> 1 false-positive finding
			"shadow-singlerepo": {
				ID: "shadow-singlerepo", Name: "expat", Version: "2.5.0-1.el9", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "expat", Version: "2.5.0-1.el9", Kind: types.SourcePackage},
			},
		},
		Environments: map[string][]*claircore.Environment{
			"openssl-vuln":      {{RepositoryIDs: []string{"r9-baseos"}}},
			"openssl-patched":   {{RepositoryIDs: []string{"r9-baseos"}}},
			"archpkg-s390x":     {{RepositoryIDs: []string{"r9-baseos"}}},
			"archpkg-x86_64":    {{RepositoryIDs: []string{"r9-baseos"}}},
			"subpkg-unpatched":  {{RepositoryIDs: []string{"r9-appstream"}}},
			"pg15-vuln":         {{RepositoryIDs: []string{"r9-appstream"}}},
			"pg16-patched":      {{RepositoryIDs: []string{"r9-appstream"}}},
			"sev-rhel9":         {{RepositoryIDs: []string{"r9-baseos"}}},
			"sev-rhel8":         {{RepositoryIDs: []string{"r8-baseos"}}},
			"shadow-multirepo":  {{RepositoryIDs: []string{"r90-eus", "r94-eus"}}},
			"shadow-singlerepo": {{RepositoryIDs: []string{"r90-eus"}}},
		},
	}

	sqliteVR, err := lv.Scan(ctx, ir)
	if err != nil {
		t.Fatalf("sqlite lv.Scan: %v", err)
	}
	vexVR, err := idx.Scan(ctx, ir)
	if err != nil {
		t.Fatalf("vexidx Scan: %v", err)
	}

	// Assert 100% exact field-by-field parity on all shared scenarios!
	exactParityPkgs := []string{
		"openssl-vuln",
		"openssl-patched",
		"archpkg-s390x",
		"archpkg-x86_64",
		"subpkg-unpatched",
		"pg15-vuln",
		"pg16-patched",
		"sev-rhel9",
		"sev-rhel8",
		"shadow-multirepo",
	}
	for _, pkgID := range exactParityPkgs {
		sqGot := extractFindings(sqliteVR, pkgID)
		vxGot := extractFindings(vexVR, pkgID)
		if !slices.Equal(sqGot, vxGot) {
			t.Errorf("parity mismatch on %s:\n  sqlite = %+v\n  vexidx = %+v", pkgID, sqGot, vxGot)
		}
	}

	// Spot-check non-trivial expected findings so we know neither engine silently returned empty!
	if got := extractFindings(vexVR, "openssl-vuln"); len(got) != 1 || got[0].CVE != "CVE-2024-9001" || !got[0].HasRHSALink {
		t.Fatalf("openssl-vuln unexpected findings: %+v", got)
	}
	if got := extractFindings(vexVR, "sev-rhel9"); len(got) != 1 || got[0].NormSeverity != "High" {
		t.Fatalf("sev-rhel9 expected High override, got: %+v", got)
	}
	if got := extractFindings(vexVR, "sev-rhel8"); len(got) != 1 || got[0].NormSeverity != "Medium" {
		t.Fatalf("sev-rhel8 expected Medium override, got: %+v", got)
	}
	if got := extractFindings(vexVR, "shadow-multirepo"); len(got) != 1 || got[0].CVE != "CVE-2024-9006" {
		t.Fatalf("shadow-multirepo expected CVE-2024-9006, got: %+v", got)
	}

	// Explicitly verify and explain the intentional single-repo known_not_affected divergence:
	// claircore/rhel/vex/parser.go:1080 skips packageurl.TypeRPM in knownNotAffectedVulnerabilities
	// (and datastore/sqlite/update_vulnerabilities.go:202 drops Invert=true rows), so SQLite falsely
	// flags shadow-singlerepo via parent CPE cpe:/o:redhat:enterprise_linux:9, whereas .vexidx
	// honours known_not_affected on cpe:/o:redhat:enterprise_linux:9.0::baseos via
	// effectiveRepos = vulnRepos &^ unaffectedRepos == 0.
	sqSingle := extractFindings(sqliteVR, "shadow-singlerepo")
	vxSingle := extractFindings(vexVR, "shadow-singlerepo")
	if len(vxSingle) != 0 {
		t.Fatalf("vexidx should suppress known_not_affected on shadow-singlerepo, got: %+v", vxSingle)
	}
	if len(sqSingle) != 1 || sqSingle[0].CVE != "CVE-2024-9006" {
		t.Fatalf("expected documented claircore RPM known_not_affected gap on shadow-singlerepo, got: %+v", sqSingle)
	}

	// Verify concurrent Scan race-freedom on the shared read-only mmap'd Index.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, sErr := idx.Scan(ctx, ir)
			if sErr != nil {
				t.Errorf("concurrent Scan error: %v", sErr)
				return
			}
			if len(r.PackageVulnerabilities["openssl-vuln"]) != 1 {
				t.Errorf("concurrent Scan mismatch: %+v", r.PackageVulnerabilities["openssl-vuln"])
			}
		}()
	}
	wg.Wait()
}

func buildDifferentialFixtureCorpus(t *testing.T) map[string][]byte {
	t.Helper()
	mkDoc := func(id, desc string, products []map[string]any, rels []map[string]any, status map[string][]string, threats []map[string]any, scores []map[string]any, rems []map[string]any) []byte {
		doc := map[string]any{
			"document": map[string]any{
				"title":        id,
				"csaf_version": "2.0",
				"category":     "csaf_vex",
				"tracking": map[string]any{
					"id":                   id,
					"status":               "final",
					"initial_release_date": "2024-09-01T00:00:00Z",
					"current_release_date": "2024-09-01T00:00:00Z",
				},
				"references": []map[string]any{
					{"category": "self", "url": "https://security.access.redhat.com/data/csaf/v2/vex-feed/2024/" + strings.ToLower(id) + ".json"},
				},
			},
			"product_tree": map[string]any{
				"branches":      products,
				"relationships": rels,
			},
			"vulnerabilities": []map[string]any{
				{
					"cve":            id,
					"release_date":   "2024-09-01T00:00:00Z",
					"notes":          []map[string]any{{"category": "description", "text": desc}},
					"references":     []map[string]any{{"category": "self", "url": "https://access.redhat.com/security/cve/" + id}},
					"product_status": status,
					"threats":        threats,
					"scores":         scores,
					"remediations":   rems,
				},
			},
		}
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	cpeBranch := func(id, cpeStr string) map[string]any {
		return map[string]any{
			"category": "product_name", "name": id,
			"product": map[string]any{"name": id, "product_id": id, "product_identification_helper": map[string]any{"cpe": cpeStr}},
		}
	}
	purlBranch := func(id, purl string) map[string]any {
		return map[string]any{
			"category": "product_version", "name": id,
			"product": map[string]any{"name": id, "product_id": id, "product_identification_helper": map[string]any{"purl": purl}},
		}
	}
	rel := func(repoID, pkgID string) map[string]any {
		cid := repoID + ":" + pkgID
		return map[string]any{
			"category":                     "default_component_of",
			"full_product_name":            map[string]any{"name": cid, "product_id": cid},
			"product_reference":            pkgID,
			"relates_to_product_reference": repoID,
		}
	}
	scoreV3 := func(score float64, vec string, pids ...string) map[string]any {
		return map[string]any{
			"cvss_v3":  map[string]any{"version": "3.1", "baseScore": score, "vectorString": vec},
			"products": pids,
		}
	}
	threat := func(sev string, pids ...string) map[string]any {
		return map[string]any{"category": "impact", "details": sev, "product_ids": pids}
	}
	vfix := func(rhsa string, pids ...string) map[string]any {
		return map[string]any{"category": "vendor_fix", "url": rhsa, "product_ids": pids}
	}

	return map[string][]byte{
		// 1. Fixed binary RPM with Epoch 1 + RHSA + ignored src sibling
		"cve-2024-9001.json": mkDoc(
			"CVE-2024-9001",
			"OpenSSL X.509 certificate chain verification flaw",
			[]map[string]any{
				cpeBranch("r9-baseos", "cpe:/o:redhat:enterprise_linux:9::baseos"),
				purlBranch("openssl-src", "pkg:rpm/redhat/openssl@3.0.7-27.el9?arch=src&epoch=1"),
				purlBranch("openssl-libs", "pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?epoch=1&upstream=openssl"),
			},
			[]map[string]any{rel("r9-baseos", "openssl-src"), rel("r9-baseos", "openssl-libs")},
			map[string][]string{"fixed": {"r9-baseos:openssl-src", "r9-baseos:openssl-libs"}},
			[]map[string]any{threat("Important", "r9-baseos:openssl-src", "r9-baseos:openssl-libs")},
			[]map[string]any{scoreV3(7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "r9-baseos:openssl-src", "r9-baseos:openssl-libs")},
			[]map[string]any{vfix("https://access.redhat.com/errata/RHSA-2024:9001", "r9-baseos:openssl-libs")},
		),

		// 2. Architecture-restricted Fixed rule (x86_64 + aarch64 only)
		"cve-2024-9002.json": mkDoc(
			"CVE-2024-9002",
			"CPU microcode speculative execution flaw",
			[]map[string]any{
				cpeBranch("r9-baseos", "cpe:/o:redhat:enterprise_linux:9::baseos"),
				purlBranch("ucode-x86", "pkg:rpm/redhat/microcode_ctl@20240101-1.el9?arch=x86_64&epoch=0"),
				purlBranch("ucode-arm", "pkg:rpm/redhat/microcode_ctl@20240101-1.el9?arch=aarch64&epoch=0"),
			},
			[]map[string]any{rel("r9-baseos", "ucode-x86"), rel("r9-baseos", "ucode-arm")},
			map[string][]string{"fixed": {"r9-baseos:ucode-x86", "r9-baseos:ucode-arm"}},
			[]map[string]any{threat("Moderate", "r9-baseos:ucode-x86", "r9-baseos:ucode-arm")},
			[]map[string]any{scoreV3(5.5, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "r9-baseos:ucode-x86", "r9-baseos:ucode-arm")},
			[]map[string]any{vfix("https://access.redhat.com/errata/RHSA-2024:9002", "r9-baseos:ucode-x86", "r9-baseos:ucode-arm")},
		),

		// 3. Unpatched known_affected on SourceRPM matching binary subpackage
		"cve-2024-9003.json": mkDoc(
			"CVE-2024-9003",
			"Unpatched libxml2 entity expansion issue",
			[]map[string]any{
				cpeBranch("r9-appstream", "cpe:/a:redhat:enterprise_linux:9::appstream"),
				purlBranch("libxml2.src", "pkg:rpm/redhat/libxml2?arch=src"),
			},
			[]map[string]any{rel("r9-appstream", "libxml2.src")},
			map[string][]string{"known_affected": {"r9-appstream:libxml2.src"}},
			[]map[string]any{threat("Low", "r9-appstream:libxml2.src")},
			[]map[string]any{scoreV3(3.3, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L", "r9-appstream:libxml2.src")},
			[]map[string]any{{"category": "will_not_fix", "details": "Will not fix", "product_ids": []string{"r9-appstream:libxml2.src"}}},
		),

		// 4. Modular RPM streams (postgresql:15 vs postgresql:16)
		"cve-2024-9004.json": mkDoc(
			"CVE-2024-9004",
			"PostgreSQL privilege escalation in modular streams",
			[]map[string]any{
				cpeBranch("r9-appstream", "cpe:/a:redhat:enterprise_linux:9::appstream"),
				purlBranch("pg15", "pkg:rpm/redhat/postgresql-server@15.6-1.module%2Bel9?epoch=0&rpmmod=postgresql:15:904002024:1111"),
				purlBranch("pg16", "pkg:rpm/redhat/postgresql-server@16.2-1.module%2Bel9?epoch=0&rpmmod=postgresql:16:904002024:2222"),
			},
			[]map[string]any{rel("r9-appstream", "pg15"), rel("r9-appstream", "pg16")},
			map[string][]string{"fixed": {"r9-appstream:pg15", "r9-appstream:pg16"}},
			[]map[string]any{threat("Important", "r9-appstream:pg15", "r9-appstream:pg16")},
			[]map[string]any{scoreV3(8.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "r9-appstream:pg15", "r9-appstream:pg16")},
			[]map[string]any{vfix("https://access.redhat.com/errata/RHSA-2024:9004", "r9-appstream:pg15", "r9-appstream:pg16")},
		),

		// 5. Per-product threat severity & CVSS overrides across RHEL 9 vs RHEL 8
		"cve-2024-9005.json": mkDoc(
			"CVE-2024-9005",
			"GnuTLS handshake vulnerability with per-product impact overrides",
			[]map[string]any{
				cpeBranch("r9-baseos", "cpe:/o:redhat:enterprise_linux:9::baseos"),
				cpeBranch("r8-baseos", "cpe:/o:redhat:enterprise_linux:8::baseos"),
				purlBranch("gnutls-el9", "pkg:rpm/redhat/gnutls@3.8.3-1.el9?epoch=0"),
				purlBranch("gnutls-el8", "pkg:rpm/redhat/gnutls@3.6.16-9.el8?epoch=0"),
			},
			[]map[string]any{rel("r9-baseos", "gnutls-el9"), rel("r8-baseos", "gnutls-el8")},
			map[string][]string{"fixed": {"r9-baseos:gnutls-el9", "r8-baseos:gnutls-el8"}},
			[]map[string]any{
				threat("Important", "r9-baseos:gnutls-el9"),
				threat("Moderate", "r8-baseos:gnutls-el8"),
			},
			[]map[string]any{
				scoreV3(8.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "r9-baseos:gnutls-el9"),
				scoreV3(5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", "r8-baseos:gnutls-el8"),
			},
			[]map[string]any{
				vfix("https://access.redhat.com/errata/RHSA-2024:9005", "r9-baseos:gnutls-el9"),
				vfix("https://access.redhat.com/errata/RHSA-2024:9006", "r8-baseos:gnutls-el8"),
			},
		),

		// 6. Multi-repo known_not_affected shadowing
		"cve-2024-9006.json": mkDoc(
			"CVE-2024-9006",
			"Expat XML parser issue affecting RHEL 9.4+ but not RHEL 9.0",
			[]map[string]any{
				cpeBranch("r9-broad", "cpe:/o:redhat:enterprise_linux:9"),
				cpeBranch("r90-specific", "cpe:/o:redhat:enterprise_linux:9.0::baseos"),
				purlBranch("expat.src", "pkg:rpm/redhat/expat?arch=src"),
			},
			[]map[string]any{rel("r9-broad", "expat.src"), rel("r90-specific", "expat.src")},
			map[string][]string{
				"known_affected":     {"r9-broad:expat.src"},
				"known_not_affected": {"r90-specific:expat.src"},
			},
			[]map[string]any{threat("Moderate", "r9-broad:expat.src")},
			[]map[string]any{scoreV3(6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H", "r9-broad:expat.src")},
			nil,
		),
	}
}
