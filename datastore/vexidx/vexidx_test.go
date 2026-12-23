package vexidx

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/quay/claircore"
	"github.com/quay/claircore/toolkit/types"
	"github.com/quay/claircore/toolkit/types/cpe"
)

func assertPointerFree(t *testing.T, typ reflect.Type) {
	t.Helper()
	switch typ.Kind() {
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64:
		return
	case reflect.Array:
		assertPointerFree(t, typ.Elem())
	case reflect.Struct:
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			assertPointerFree(t, f.Type)
		}
	default:
		t.Fatalf("type %s contains GC-scanned kind %s", typ, typ.Kind())
	}
}

func TestPODStructsArePointerFreeAndAligned(t *testing.T) {
	podTypes := []reflect.Type{
		reflect.TypeFor[StrRef](),
		reflect.TypeFor[SectionMeta](),
		reflect.TypeFor[FileHeader](),
		reflect.TypeFor[CPEEntry](),
		reflect.TypeFor[PkgHashSlot](),
		reflect.TypeFor[PkgBucket](),
		reflect.TypeFor[FixedRule](),
		reflect.TypeFor[UnpatchedRule](),
		reflect.TypeFor[UnaffectedRule](),
		reflect.TypeFor[CVERecord](),
	}
	for _, typ := range podTypes {
		assertPointerFree(t, typ)
	}
}

func TestHeaderAlignmentDigestAndEndianGuard(t *testing.T) {
	idxPath := filepath.Join(t.TempDir(), "test.vexidx")
	b, err := NewBuilder(BuildMetadata{
		FeedTimestamp: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC),
		ChangesETag:   `"etag-c1"`,
		DeletionsETag: `"etag-d1"`,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := buildSyntheticCSAFDoc(csafDocSpec{
		ID:        "CVE-2025-9001",
		Desc:      "Buffer overflow in widget parser",
		CVSSVec:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		BaseScore: 9.8,
		Products: []csafProdSpec{
			{
				RepoID: "rhel9-baseos",
				CPE:    "cpe:/o:redhat:enterprise_linux:9::baseos",
				PkgID:  "widget-0:1.2.0-3.el9",
				PURL:   "pkg:rpm/redhat/widget@1.2.0-3.el9?epoch=0",
				Status: "fixed",
				Threat: "Critical",
				RHSA:   "https://access.redhat.com/errata/RHSA-2025:1234",
			},
		},
	})
	if err := b.AddDocument(doc); err != nil {
		t.Fatalf("AddDocument: %v", err)
	}
	if err := b.WriteFile(idxPath); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	idx, err := Open(idxPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer idx.Close()

	if err := idx.VerifyDigest(); err != nil {
		t.Fatalf("VerifyDigest: %v", err)
	}

	hdr := idx.Header()
	if hdr.FileSize%SectionAlign != 0 {
		t.Fatalf("FileSize %d not %d-byte aligned", hdr.FileSize, SectionAlign)
	}
	for i, sec := range hdr.Sections {
		if sec.Offset%SectionAlign != 0 {
			t.Fatalf("section %d offset %d not %d-byte aligned", i, sec.Offset, SectionAlign)
		}
	}
	// Verify ColdTextArena is at the end of the file.
	if hdr.Sections[SecColdText].Offset < hdr.Sections[SecHotStrings].Offset {
		t.Fatalf("ColdTextArena offset %d precedes HotStringArena %d", hdr.Sections[SecColdText].Offset, hdr.Sections[SecHotStrings].Offset)
	}

	raw, err := os.ReadFile(idxPath)
	if err != nil {
		t.Fatal(err)
	}

	// Test payload corruption caught by VerifyDigest.
	corruptPath := filepath.Join(t.TempDir(), "corrupt.vexidx")
	corruptBytes := slices.Clone(raw)
	corruptBytes[len(corruptBytes)-1] ^= 0xFF
	if err := os.WriteFile(corruptPath, corruptBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	cIdx, err := Open(corruptPath)
	if err != nil {
		t.Fatalf("Open corrupt payload: %v", err)
	}
	if err := cIdx.VerifyDigest(); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("VerifyDigest on corrupt payload = %v, want ErrDigestMismatch", err)
	}
	_ = cIdx.Close()

	// Test swapped endianness sentinel (simulating s390x <-> x86_64 mismatch).
	endianPath := filepath.Join(t.TempDir(), "swapped.vexidx")
	swapped := slices.Clone(raw)
	// Offset 12..16 in FileHeader is EndianSentinel.
	swapped[12], swapped[13], swapped[14], swapped[15] = swapped[15], swapped[14], swapped[13], swapped[12]
	if err := os.WriteFile(endianPath, swapped, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(endianPath); !errors.Is(err, ErrEndianMismatch) {
		t.Fatalf("Open swapped endian = %v, want ErrEndianMismatch", err)
	}

	// Test truncated file rejected safely before unsafe.Slice.
	truncPath := filepath.Join(t.TempDir(), "trunc.vexidx")
	if err := os.WriteFile(truncPath, raw[:HeaderSize+32], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(truncPath); !errors.Is(err, ErrCorruptIndex) {
		t.Fatalf("Open truncated = %v, want ErrCorruptIndex", err)
	}
}

func TestInlineAndPooledCPESetRefIntersectionAndZeroAllocEval(t *testing.T) {
	// Create >70 distinct CPEs so CPEMaskPool spans multiple uint64 words (WordsPerCPEMask == 2).
	var prods []csafProdSpec
	// CVE-INLINE hits a single CPE (inline CPESetRef: bit 31 == 0).
	for i := 0; i < 72; i++ {
		cpeStr := fmt.Sprintf("cpe:/a:redhat:product_%02d:9::appstream", i)
		prods = append(prods, csafProdSpec{
			RepoID: fmt.Sprintf("repo-%02d", i),
			CPE:    cpeStr,
			PkgID:  "pooledpkg-0:2.0.0-1.el9",
			PURL:   "pkg:rpm/redhat/pooledpkg@2.0.0-1.el9?epoch=0",
			Status: "fixed",
			Threat: "Important",
			RHSA:   "https://access.redhat.com/errata/RHSA-2025:2000",
		})
	}

	inlineDoc := buildSyntheticCSAFDoc(csafDocSpec{
		ID:        "CVE-2025-2001",
		Desc:      "Inline single-CPE advisory",
		CVSSVec:   "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
		BaseScore: 7.8,
		Products: []csafProdSpec{{
			RepoID: "openshift-4",
			CPE:    "cpe:/a:redhat:openshift:4",
			PkgID:  "inlinepkg-0:1.5.0-1.el9",
			PURL:   "pkg:rpm/redhat/inlinepkg@1.5.0-1.el9?epoch=0",
			Status: "fixed",
			Threat: "Moderate",
			RHSA:   "https://access.redhat.com/errata/RHSA-2025:2001",
		}},
	})
	pooledDoc := buildSyntheticCSAFDoc(csafDocSpec{
		ID:        "CVE-2025-2002",
		Desc:      "Pooled multi-word CPE advisory",
		CVSSVec:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		BaseScore: 9.8,
		Products:  prods,
	})

	idxPath := filepath.Join(t.TempDir(), "cpe.vexidx")
	b, err := NewBuilder(BuildMetadata{})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddDocument(inlineDoc); err != nil {
		t.Fatal(err)
	}
	if err := b.AddDocument(pooledDoc); err != nil {
		t.Fatal(err)
	}
	if err := b.WriteFile(idxPath); err != nil {
		t.Fatal(err)
	}

	idx, err := Open(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	defer idx.Close()

	st := idx.Stats()
	if st.NumCPEs != 73 {
		t.Fatalf("NumCPEs = %d, want 73", st.NumCPEs)
	}
	if idx.Header().WordsPerCPEMask != 2 {
		t.Fatalf("WordsPerCPEMask = %d, want 2", idx.Header().WordsPerCPEMask)
	}
	if st.NumMaskPoolSets != 1 {
		t.Fatalf("NumMaskPoolSets = %d, want 1", st.NumMaskPoolSets)
	}

	// Verify bit 31 encoding on inline vs pooled FixedRules.
	bInline := idx.lookupBucket("inlinepkg", "")
	bPooled := idx.lookupBucket("pooledpkg", "")
	if bInline == nil || bPooled == nil {
		t.Fatalf("missing buckets: inline=%v pooled=%v", bInline, bPooled)
	}
	if (idx.fixed[bInline.FixedOff].CPESetRef & CPESetPooledBit) != 0 {
		t.Fatalf("inlinepkg CPESetRef 0x%x unexpectedly has pooled bit set", idx.fixed[bInline.FixedOff].CPESetRef)
	}
	if (idx.fixed[bPooled.FixedOff].CPESetRef & CPESetPooledBit) == 0 {
		t.Fatalf("pooledpkg CPESetRef 0x%x missing pooled bit", idx.fixed[bPooled.FixedOff].CPESetRef)
	}

	// Test IsCPESubstringMatch dotted prefix (4 matches 4.13::el9, NOT 40::el9) + word-1 pooled CPE #70.
	hostCPEs := []cpe.WFN{
		cpe.MustUnbind("cpe:/a:redhat:openshift:4.13::el9"),     // slot 0 -> matches openshift:4
		cpe.MustUnbind("cpe:/a:redhat:openshift:40::el9"),       // slot 1 -> must NOT match openshift:4
		cpe.MustUnbind("cpe:/a:redhat:product_70:9::appstream"), // slot 2 -> in word 1 of CPEMaskPool
	}
	sc, err := idx.PrepareScan(hostCPEs)
	if err != nil {
		t.Fatal(err)
	}

	var scratch EvalScratch
	// Slot 1 (openshift:40) must NOT match inlinepkg.
	if got := sc.EvaluatePackage(PackageQuery{
		Name: "inlinepkg", Version: "1.4.0-1.el9", Arch: "x86_64", RepoMask: 1 << 1,
	}, &scratch); len(got) != 0 {
		t.Fatalf("openshift:40 falsely matched openshift:4: %+v", got)
	}
	// Slot 0 (openshift:4.13) MUST match inlinepkg.
	if got := sc.EvaluatePackage(PackageQuery{
		Name: "inlinepkg", Version: "1.4.0-1.el9", Arch: "x86_64", RepoMask: 1 << 0,
	}, &scratch); len(got) != 1 {
		t.Fatalf("openshift:4.13 matches = %d, want 1", len(got))
	}
	// Slot 2 (product_70 in second 64-bit word) MUST match pooledpkg when version < 2.0.0-1.el9.
	if got := sc.EvaluatePackage(PackageQuery{
		Name: "pooledpkg", Version: "1.9.0-1.el9", Arch: "x86_64", RepoMask: 1 << 2,
	}, &scratch); len(got) != 1 {
		t.Fatalf("pooledpkg word-1 CPE matches = %d, want 1", len(got))
	}

	// Verify 0 heap allocations per EvaluatePackage on warm scratch!
	q := PackageQuery{Name: "pooledpkg", Version: "1.9.0-1.el9", Arch: "x86_64", RepoMask: (1 << 0) | (1 << 2)}
	_ = sc.EvaluatePackage(q, &scratch)
	allocs := testing.AllocsPerRun(1000, func() {
		res := sc.EvaluatePackage(q, &scratch)
		if len(res) != 1 {
			t.Fatal("expected 1 match")
		}
	})
	if allocs != 0 {
		t.Fatalf("EvaluatePackage allocated %.2f objects/op, want 0", allocs)
	}
}

func TestModulesSourceSubpackagesPruningAndMultiRepoShadowing(t *testing.T) {
	ctx := context.Background()
	idxPath := filepath.Join(t.TempDir(), "rules.vexidx")
	b, err := NewBuilder(BuildMetadata{})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Standalone known_not_affected document — MUST be completely pruned!
	standaloneNotAffected := buildSyntheticCSAFDoc(csafDocSpec{
		ID:        "CVE-2025-3000",
		Desc:      "Standalone not affected CVE",
		CVSSVec:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		BaseScore: 5.3,
		Products: []csafProdSpec{{
			RepoID: "rhel9-baseos",
			CPE:    "cpe:/o:redhat:enterprise_linux:9::baseos",
			PkgID:  "bash",
			PURL:   "pkg:rpm/redhat/bash?upstream=bash",
			Status: "known_not_affected",
			Threat: "Low",
		}},
	})

	// 2. Modular package stream isolation (nodejs:18 fixed at 18.19.0, nodejs:20 fixed at 20.11.0).
	modularDoc := buildSyntheticCSAFDoc(csafDocSpec{
		ID:        "CVE-2025-3001",
		Desc:      "Modular nodejs stream vulnerability",
		CVSSVec:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		BaseScore: 7.5,
		Products: []csafProdSpec{
			{
				RepoID: "rhel8-appstream",
				CPE:    "cpe:/a:redhat:enterprise_linux:8::appstream",
				PkgID:  "nodejs18",
				PURL:   "pkg:rpm/redhat/nodejs@18.19.0-1.module%2Bel8?epoch=1&rpmmod=nodejs:18:8090020240101:abcdef01",
				Status: "fixed",
				Threat: "Important",
				RHSA:   "https://access.redhat.com/errata/RHSA-2025:3001",
			},
			{
				RepoID: "rhel8-appstream",
				CPE:    "cpe:/a:redhat:enterprise_linux:8::appstream",
				PkgID:  "nodejs20",
				PURL:   "pkg:rpm/redhat/nodejs@20.11.0-1.module%2Bel8?epoch=1&rpmmod=nodejs:20:8090020240101:12345678",
				Status: "fixed",
				Threat: "Moderate",
				RHSA:   "https://access.redhat.com/errata/RHSA-2025:3002",
			},
		},
	})

	// 3. Source vs binary subpackage + subpackage exemption + multi-repo known_not_affected shadowing!
	//    - openssh.src is known_affected on broad cpe:/o:redhat:enterprise_linux:9
	//    - openssh-debuginfo (?upstream=openssh) is known_not_affected on cpe:/o:redhat:enterprise_linux:9
	//    - openssh.src is known_not_affected on specific cpe:/o:redhat:enterprise_linux:9.0::baseos
	//    - unrelated_pkg is known_not_affected in same CVE (must be pruned since unrelated_pkg has no Fixed/Unpatched!)
	shadowDoc := buildSyntheticCSAFDoc(csafDocSpec{
		ID:        "CVE-2025-3002",
		Desc:      "Multi-repo shadowing and subpackage exemption",
		CVSSVec:   "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		BaseScore: 8.1,
		Products: []csafProdSpec{
			{
				RepoID: "rhel9",
				CPE:    "cpe:/o:redhat:enterprise_linux:9",
				PkgID:  "openssh.src",
				PURL:   "pkg:rpm/redhat/openssh?arch=src",
				Status: "known_affected",
				Threat: "Important",
				RemCat: "mitigation",
			},
			{
				RepoID: "rhel9",
				CPE:    "cpe:/o:redhat:enterprise_linux:9",
				PkgID:  "openssh-debuginfo",
				PURL:   "pkg:rpm/redhat/openssh-debuginfo?upstream=openssh",
				Status: "known_not_affected",
			},
			{
				RepoID: "rhel90-baseos",
				CPE:    "cpe:/o:redhat:enterprise_linux:9.0::baseos",
				PkgID:  "openssh.src",
				PURL:   "pkg:rpm/redhat/openssh?arch=src",
				Status: "known_not_affected",
			},
			{
				RepoID: "rhel9",
				CPE:    "cpe:/o:redhat:enterprise_linux:9",
				PkgID:  "unrelated_pkg",
				PURL:   "pkg:rpm/redhat/unrelated_pkg?upstream=unrelated_pkg",
				Status: "known_not_affected",
			},
		},
	})

	for _, doc := range [][]byte{standaloneNotAffected, modularDoc, shadowDoc} {
		if err := b.AddDocument(doc); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.WriteFile(idxPath); err != nil {
		t.Fatal(err)
	}

	idx, err := Open(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	defer idx.Close()

	// Verify pruning: "bash" (from standalone CVE-2025-3000) and "unrelated_pkg" must NOT exist!
	if idx.lookupBucket("bash", "") != nil {
		t.Fatal("standalone known_not_affected package 'bash' was not pruned")
	}
	if idx.lookupBucket("unrelated_pkg", "") != nil {
		t.Fatal("standalone known_not_affected package 'unrelated_pkg' was not pruned")
	}
	if idx.Stats().NumCVEs != 2 {
		t.Fatalf("NumCVEs = %d, want 2 (CVE-2025-3000 must be pruned)", idx.Stats().NumCVEs)
	}

	// Build an IndexReport covering:
	// - repo-el8-appstream: cpe:/a:redhat:enterprise_linux:8::appstream
	// - repo-el90-baseos:   cpe:/o:redhat:enterprise_linux:9.0::baseos (unaffected for openssh!)
	// - repo-el94-baseos:   cpe:/o:redhat:enterprise_linux:9.4::baseos (affected via enterprise_linux:9!)
	ir := &claircore.IndexReport{
		Repositories: map[string]*claircore.Repository{
			"repo-el8":  {ID: "repo-el8", Key: "rhel-cpe-repository", CPE: cpe.MustUnbind("cpe:/a:redhat:enterprise_linux:8::appstream")},
			"repo-el90": {ID: "repo-el90", Key: "rhel-cpe-repository", CPE: cpe.MustUnbind("cpe:/o:redhat:enterprise_linux:9.0::baseos")},
			"repo-el94": {ID: "repo-el94", Key: "rhel-cpe-repository", CPE: cpe.MustUnbind("cpe:/o:redhat:enterprise_linux:9.4::baseos")},
		},
		Packages: map[string]*claircore.Package{
			// nodejs:18 at 1:18.18.0 -> vulnerable (< 1:18.19.0)
			"node18-vuln": {ID: "node18-vuln", Name: "nodejs", Version: "1:18.18.0-1.module+el8", Module: "nodejs:18", Arch: "x86_64", Kind: types.BinaryPackage},
			// nodejs:20 at 1:20.11.0 -> patched (>= 1:20.11.0)
			"node20-ok": {ID: "node20-ok", Name: "nodejs", Version: "1:20.11.0-1.module+el8", Module: "nodejs:20", Arch: "x86_64", Kind: types.BinaryPackage},
			// non-modular nodejs at 1:18.18.0 -> must NOT match modular buckets
			"node-nonmod": {ID: "node-nonmod", Name: "nodejs", Version: "1:18.18.0-1.el8", Module: "", Arch: "x86_64", Kind: types.BinaryPackage},

			// openssh-clients on ONLY repo-el90 -> SHADOWED by known_not_affected on 9.0::baseos!
			"ssh-el90-only": {
				ID: "ssh-el90-only", Name: "openssh-clients", Version: "8.7p1-30.el9", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "openssh", Version: "8.7p1-30.el9", Kind: types.SourcePackage},
			},
			// openssh-clients on BOTH repo-el90 AND repo-el94 -> NOT masked on repo-el94!
			"ssh-multirepo": {
				ID: "ssh-multirepo", Name: "openssh-clients", Version: "8.7p1-34.el9", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "openssh", Version: "8.7p1-34.el9", Kind: types.SourcePackage},
			},
			// openssh-debuginfo on repo-el94 -> SHADOWED by subpackage known_not_affected!
			"ssh-debuginfo": {
				ID: "ssh-debuginfo", Name: "openssh-debuginfo", Version: "8.7p1-34.el9", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "openssh", Version: "8.7p1-34.el9", Kind: types.SourcePackage},
			},
		},
		Environments: map[string][]*claircore.Environment{
			"node18-vuln":   {{RepositoryIDs: []string{"repo-el8"}}},
			"node20-ok":     {{RepositoryIDs: []string{"repo-el8"}}},
			"node-nonmod":   {{RepositoryIDs: []string{"repo-el8"}}},
			"ssh-el90-only": {{RepositoryIDs: []string{"repo-el90"}}},
			"ssh-multirepo": {{RepositoryIDs: []string{"repo-el90", "repo-el94"}}},
			"ssh-debuginfo": {{RepositoryIDs: []string{"repo-el94"}}},
		},
	}

	vr, err := idx.Scan(ctx, ir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	gotCVEs := func(pkgID string) []string {
		var names []string
		for _, vID := range vr.PackageVulnerabilities[pkgID] {
			names = append(names, vr.Vulnerabilities[vID].Name)
		}
		slices.Sort(names)
		return names
	}

	if got := gotCVEs("node18-vuln"); !slices.Equal(got, []string{"CVE-2025-3001"}) {
		t.Errorf("node18-vuln CVEs = %v, want [CVE-2025-3001]", got)
	}
	if got := gotCVEs("node20-ok"); len(got) != 0 {
		t.Errorf("node20-ok CVEs = %v, want []", got)
	}
	if got := gotCVEs("node-nonmod"); len(got) != 0 {
		t.Errorf("node-nonmod CVEs = %v, want []", got)
	}
	if got := gotCVEs("ssh-el90-only"); len(got) != 0 {
		t.Errorf("ssh-el90-only CVEs = %v, want [] (shadowed on 9.0::baseos)", got)
	}
	if got := gotCVEs("ssh-multirepo"); !slices.Equal(got, []string{"CVE-2025-3002"}) {
		t.Errorf("ssh-multirepo CVEs = %v, want [CVE-2025-3002] (9.0::baseos must not mask 9.4::baseos)", got)
	}
	if got := gotCVEs("ssh-debuginfo"); len(got) != 0 {
		t.Errorf("ssh-debuginfo CVEs = %v, want [] (shadowed by binary subpackage known_not_affected)", got)
	}
}

// Regression test for real Red Hat VEX pattern (e.g. CVE-2026-14456):
// rhel-9.8.z::baseos has fixed binary RPMs (openssl-libs@1:3.5.8-1.el9_8 on
// cpe:/o:redhat:enterprise_linux:9::baseos), while rhel-9.9 marks openssl.src
// as known_not_affected under umbrella CPE cpe:/o:redhat:enterprise_linux:9.
// The umbrella source known_not_affected must NOT mask the explicit binary FixedRule.
func TestSourceNotAffectedUmbrellaCPEDoesNotMaskBinaryFixedRule(t *testing.T) {
	ctx := context.Background()
	idxPath := filepath.Join(t.TempDir(), "umbrella.vexidx")
	b, err := NewBuilder(BuildMetadata{})
	if err != nil {
		t.Fatal(err)
	}
	doc := buildSyntheticCSAFDoc(csafDocSpec{
		ID:        "CVE-2026-14456",
		Desc:      "OpenSSL regression where newer minor stream uses umbrella CPE",
		CVSSVec:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
		BaseScore: 7.5,
		Products: []csafProdSpec{
			{
				RepoID: "rhel-9.8.z::baseos",
				CPE:    "cpe:/o:redhat:enterprise_linux:9::baseos",
				PkgID:  "openssl-src-fix",
				PURL:   "pkg:rpm/redhat/openssl@3.5.8-1.el9_8?arch=src&epoch=1",
				Status: "fixed",
				Threat: "Moderate",
			},
			{
				RepoID: "rhel-9.8.z::baseos",
				CPE:    "cpe:/o:redhat:enterprise_linux:9::baseos",
				PkgID:  "openssl-libs-fix",
				PURL:   "pkg:rpm/redhat/openssl-libs@3.5.8-1.el9_8?epoch=1&upstream=openssl",
				Status: "fixed",
				Threat: "Moderate",
				RHSA:   "https://access.redhat.com/errata/RHSA-2026:1445",
			},
			{
				RepoID: "rhel-9.9",
				CPE:    "cpe:/o:redhat:enterprise_linux:9",
				PkgID:  "openssl.src",
				PURL:   "pkg:rpm/redhat/openssl?arch=src",
				Status: "known_not_affected",
			},
			{
				RepoID: "rhel-9.9",
				CPE:    "cpe:/o:redhat:enterprise_linux:9",
				PkgID:  "openssl-libs-unaff",
				PURL:   "pkg:rpm/redhat/openssl-libs?upstream=openssl",
				Status: "known_not_affected",
			},
		},
	})
	if err := b.AddDocument(doc); err != nil {
		t.Fatal(err)
	}
	if err := b.WriteFile(idxPath); err != nil {
		t.Fatal(err)
	}

	idx, err := Open(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	defer idx.Close()

	ir := &claircore.IndexReport{
		Repositories: map[string]*claircore.Repository{
			"r9b": {ID: "r9b", Key: "rhel-cpe-repository", CPE: cpe.MustUnbind("cpe:/o:redhat:enterprise_linux:9::baseos")},
		},
		Packages: map[string]*claircore.Package{
			"openssl-libs": {
				ID: "openssl-libs", Name: "openssl-libs", Version: "1:3.5.1-7.el9_7", Arch: "x86_64", Kind: types.BinaryPackage,
				Source: &claircore.Package{Name: "openssl", Version: "1:3.5.1-7.el9_7", Kind: types.SourcePackage},
			},
		},
		Environments: map[string][]*claircore.Environment{
			"openssl-libs": {{RepositoryIDs: []string{"r9b"}}},
		},
	}
	vr, err := idx.Scan(ctx, ir)
	if err != nil {
		t.Fatal(err)
	}
	if len(vr.PackageVulnerabilities["openssl-libs"]) != 1 {
		t.Fatalf("expected CVE-2026-14456 to match openssl-libs@1:3.5.1-7.el9_7, got %+v", vr.PackageVulnerabilities)
	}
}

func TestIncrementalSyncCompactionAndAtomicRename(t *testing.T) {
	ctx := context.Background()

	// Initial archive has CVE-2025-4001 (fixed 1.0-2), CVE-2025-4002 (fixed 1.0-2), CVE-2025-4003 (to be deleted).
	doc1 := buildSyntheticCSAFDoc(csafDocSpec{
		ID: "CVE-2025-4001", Desc: "v1", CVSSVec: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", BaseScore: 7.5,
		Products: []csafProdSpec{{
			RepoID: "r9", CPE: "cpe:/o:redhat:enterprise_linux:9::baseos",
			PkgID: "curl-1", PURL: "pkg:rpm/redhat/curl@7.76.1-20.el9?epoch=0", Status: "fixed", Threat: "Moderate",
		}},
	})
	doc2 := buildSyntheticCSAFDoc(csafDocSpec{
		ID: "CVE-2025-4002", Desc: "unchanged", CVSSVec: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", BaseScore: 7.5,
		Products: []csafProdSpec{{
			RepoID: "r9", CPE: "cpe:/o:redhat:enterprise_linux:9::baseos",
			PkgID: "curl-2", PURL: "pkg:rpm/redhat/curl@7.76.1-30.el9?epoch=0", Status: "fixed", Threat: "Important",
		}},
	})
	doc3 := buildSyntheticCSAFDoc(csafDocSpec{
		ID: "CVE-2025-4003", Desc: "delete-me", CVSSVec: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", BaseScore: 7.5,
		Products: []csafProdSpec{{
			RepoID: "r9", CPE: "cpe:/o:redhat:enterprise_linux:9::baseos",
			PkgID: "curl-3", PURL: "pkg:rpm/redhat/curl@7.76.1-30.el9?epoch=0", Status: "fixed", Threat: "Low",
		}},
	})

	archiveBytes := makeTarZstArchive(t, map[string][]byte{
		"2025/cve-2025-4001.json": doc1,
		"2025/cve-2025-4002.json": doc2,
		"2025/cve-2025-4003.json": doc3,
	})
	archiveTime := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

	phase := 1
	// In phase 2: CVE-2025-4001 updates FixedEVR to 7.76.1-35.el9, CVE-2025-4004 is added, CVE-2025-4003 is deleted!
	doc1Updated := buildSyntheticCSAFDoc(csafDocSpec{
		ID: "CVE-2025-4001", Desc: "v2-updated", CVSSVec: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", BaseScore: 7.5,
		Products: []csafProdSpec{{
			RepoID: "r9", CPE: "cpe:/o:redhat:enterprise_linux:9::baseos",
			PkgID: "curl-1b", PURL: "pkg:rpm/redhat/curl@7.76.1-35.el9?epoch=0", Status: "fixed", Threat: "Important",
		}},
	})
	doc4Added := buildSyntheticCSAFDoc(csafDocSpec{
		ID: "CVE-2025-4004", Desc: "added-in-delta", CVSSVec: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", BaseScore: 9.8,
		Products: []csafProdSpec{{
			RepoID: "r9", CPE: "cpe:/o:redhat:enterprise_linux:9::baseos",
			PkgID: "curl-4", PURL: "pkg:rpm/redhat/curl@7.76.1-40.el9?epoch=0", Status: "fixed", Threat: "Critical",
		}},
	})

	archiveHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/archive_latest.txt":
			_, _ = w.Write([]byte("csaf_vex_test.tar.zst\n"))
		case "/csaf_vex_test.tar.zst":
			w.Header().Set("Last-Modified", archiveTime.Format(http.TimeFormat))
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			archiveHits++
			_, _ = w.Write(archiveBytes)
		case "/changes.csv":
			if phase == 1 {
				w.Header().Set("ETag", `"c-v1"`)
				w.WriteHeader(http.StatusOK)
				return
			}
			if r.Header.Get("If-None-Match") == `"c-v2"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"c-v2"`)
			future := time.Now().UTC().Add(1 * time.Hour).Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, "\"2025/cve-2025-4001.json\",%q\n\"2025/cve-2025-4004.json\",%q\n", future, future)
		case "/deletions.csv":
			if phase == 1 {
				w.Header().Set("ETag", `"d-v1"`)
				w.WriteHeader(http.StatusOK)
				return
			}
			if r.Header.Get("If-None-Match") == `"d-v2"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"d-v2"`)
			future := time.Now().UTC().Add(1 * time.Hour).Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, "\"2025/cve-2025-4003.json\",%q\n", future)
		case "/2025/cve-2025-4001.json":
			_, _ = w.Write(doc1Updated)
		case "/2025/cve-2025-4004.json":
			_, _ = w.Write(doc4Added)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dbPath := filepath.Join(t.TempDir(), "matcher.vexidx")

	// Phase 1: Initial full sync.
	res1, err := Sync(ctx, UpdateOptions{DBPath: dbPath, BaseURL: srv.URL + "/", Client: srv.Client()})
	if err != nil {
		t.Fatalf("Phase 1 Sync: %v", err)
	}
	if res1.Incremental || archiveHits != 1 {
		t.Fatalf("Phase 1 expected full archive sync: res=%+v archiveHits=%d", res1, archiveHits)
	}

	// Keep an open mmap reader across Phase 2 to verify POSIX lock-free CoW atomic rename safety!
	readerPhase1, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer readerPhase1.Close()

	// Phase 2: Incremental CoW compaction.
	phase = 2
	res2, err := Sync(ctx, UpdateOptions{DBPath: dbPath, BaseURL: srv.URL + "/", Client: srv.Client()})
	if err != nil {
		t.Fatalf("Phase 2 Sync: %v", err)
	}
	if !res2.Incremental || archiveHits != 1 {
		t.Fatalf("Phase 2 must NOT re-download archive: res=%+v archiveHits=%d", res2, archiveHits)
	}
	if res2.DocsAdded != 2 || res2.DocsDeleted != 1 {
		t.Fatalf("Phase 2 counts = %+v, want DocsAdded=2 DocsDeleted=1", res2)
	}
	if _, err := os.Stat(dbPath + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temp file %s.tmp still exists after atomic rename", dbPath)
	}

	// Verify old mmap reader still sees consistent v1 snapshot!
	if err := readerPhase1.VerifyDigest(); err != nil {
		t.Fatalf("Phase 1 open reader corrupted by CoW rename: %v", err)
	}

	// Open compacted v2 index and verify curl@7.76.1-25.el9 matches:
	// - CVE-2025-4001 (updated fix 7.76.1-35 > 7.76.1-25; in v1 it was 7.76.1-20 <= 7.76.1-25!)
	// - CVE-2025-4002 (carried forward, fix 7.76.1-30 > 7.76.1-25)
	// - CVE-2025-4004 (newly added, fix 7.76.1-40 > 7.76.1-25)
	// - NOT CVE-2025-4003 (deleted!)
	readerPhase2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer readerPhase2.Close()
	if err := readerPhase2.VerifyDigest(); err != nil {
		t.Fatal(err)
	}

	ir := &claircore.IndexReport{
		Repositories: map[string]*claircore.Repository{
			"r9": {ID: "r9", Key: "rhel-cpe-repository", CPE: cpe.MustUnbind("cpe:/o:redhat:enterprise_linux:9::baseos")},
		},
		Packages: map[string]*claircore.Package{
			"curl": {ID: "curl", Name: "curl", Version: "7.76.1-25.el9", Arch: "x86_64", Kind: types.BinaryPackage},
		},
		Environments: map[string][]*claircore.Environment{
			"curl": {{RepositoryIDs: []string{"r9"}}},
		},
	}
	vr, err := readerPhase2.Scan(ctx, ir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, vid := range vr.PackageVulnerabilities["curl"] {
		got = append(got, vr.Vulnerabilities[vid].Name)
	}
	slices.Sort(got)
	want := []string{"CVE-2025-4001", "CVE-2025-4002", "CVE-2025-4004"}
	if !slices.Equal(got, want) {
		t.Fatalf("after incremental compaction got CVEs %v, want %v", got, want)
	}

	// Phase 3: Re-running Sync with unchanged ETags hits 304 Not Modified fast-path.
	res3, err := Sync(ctx, UpdateOptions{DBPath: dbPath, BaseURL: srv.URL + "/", Client: srv.Client()})
	if err != nil {
		t.Fatalf("Phase 3 Sync: %v", err)
	}
	if !res3.Incremental || !res3.NoChanges {
		t.Fatalf("Phase 3 expected NoChanges=true, got %+v", res3)
	}
}

// --- Test fixture helpers ---

type csafProdSpec struct {
	RepoID  string
	CPE     string
	PkgID   string
	PURL    string
	Status  string // "fixed", "known_affected", "known_not_affected"
	Threat  string // "Low", "Moderate", "Important", "Critical"
	CVSSVec string // optional per-product CVSS override
	Score   float64
	RHSA    string
	RemCat  string // optional remediation category for known_affected
}

type csafDocSpec struct {
	ID        string
	Status    string
	Released  string
	Desc      string
	CVSSVec   string
	BaseScore float64
	Products  []csafProdSpec
}

func buildSyntheticCSAFDoc(spec csafDocSpec) []byte {
	if spec.Status == "" {
		spec.Status = "final"
	}
	if spec.Released == "" {
		spec.Released = "2025-06-15T10:00:00Z"
	}

	repoBranches := map[string]map[string]any{}
	pkgBranches := map[string]map[string]any{}
	var rels []map[string]any
	statusMap := map[string][]string{}
	threatsBySev := map[string][]string{}
	type scoreKey struct {
		vec   string
		score float64
	}
	scoresMap := map[scoreKey][]string{}
	var rems []map[string]any

	for _, p := range spec.Products {
		if _, ok := repoBranches[p.RepoID]; !ok {
			repoBranches[p.RepoID] = map[string]any{
				"category": "product_name",
				"name":     p.RepoID,
				"product": map[string]any{
					"name":       p.RepoID,
					"product_id": p.RepoID,
					"product_identification_helper": map[string]any{
						"cpe": p.CPE,
					},
				},
			}
		}
		if _, ok := pkgBranches[p.PkgID]; !ok {
			pkgName := p.PkgID
			if idx := strings.IndexByte(pkgName, '-'); idx > 0 {
				pkgName = pkgName[:idx]
			}
			pkgBranches[p.PkgID] = map[string]any{
				"category": "product_version",
				"name":     p.PkgID,
				"product": map[string]any{
					"name":       pkgName,
					"product_id": p.PkgID,
					"product_identification_helper": map[string]any{
						"purl": p.PURL,
					},
				},
			}
		}

		compID := p.RepoID + ":" + p.PkgID
		rels = append(rels, map[string]any{
			"category": "default_component_of",
			"full_product_name": map[string]any{
				"name":       compID,
				"product_id": compID,
			},
			"product_reference":            p.PkgID,
			"relates_to_product_reference": p.RepoID,
		})
		statusMap[p.Status] = append(statusMap[p.Status], compID)

		if p.Threat != "" {
			threatsBySev[p.Threat] = append(threatsBySev[p.Threat], compID)
		}
		vec := spec.CVSSVec
		sc := spec.BaseScore
		if p.CVSSVec != "" {
			vec = p.CVSSVec
			sc = p.Score
		}
		if vec != "" {
			sk := scoreKey{vec: vec, score: sc}
			scoresMap[sk] = append(scoresMap[sk], compID)
		}
		if p.RHSA != "" {
			rems = append(rems, map[string]any{
				"category":    "vendor_fix",
				"url":         p.RHSA,
				"product_ids": []string{compID},
			})
		}
		if p.RemCat != "" {
			rems = append(rems, map[string]any{
				"category":    p.RemCat,
				"details":     p.RemCat,
				"product_ids": []string{compID},
			})
		}
	}

	var branches []any
	for _, b := range repoBranches {
		branches = append(branches, b)
	}
	for _, b := range pkgBranches {
		branches = append(branches, b)
	}

	var threats []map[string]any
	for sev, pids := range threatsBySev {
		threats = append(threats, map[string]any{
			"category":    "impact",
			"details":     sev,
			"product_ids": pids,
		})
	}

	var scores []map[string]any
	for sk, pids := range scoresMap {
		scores = append(scores, map[string]any{
			"cvss_v3": map[string]any{
				"version":      "3.1",
				"baseScore":    sk.score,
				"vectorString": sk.vec,
			},
			"products": pids,
		})
	}

	doc := map[string]any{
		"document": map[string]any{
			"title":        spec.ID,
			"csaf_version": "2.0",
			"category":     "csaf_vex",
			"tracking": map[string]any{
				"id":                   spec.ID,
				"status":               spec.Status,
				"initial_release_date": spec.Released,
				"current_release_date": spec.Released,
			},
			"references": []map[string]any{
				{
					"category": "self",
					"url":      "https://security.access.redhat.com/data/csaf/v2/vex-feed/2025/" + strings.ToLower(spec.ID) + ".json",
				},
			},
		},
		"product_tree": map[string]any{
			"branches":      branches,
			"relationships": rels,
		},
		"vulnerabilities": []map[string]any{
			{
				"cve":          spec.ID,
				"release_date": spec.Released,
				"notes": []map[string]any{
					{"category": "description", "text": spec.Desc},
				},
				"references": []map[string]any{
					{"category": "self", "url": "https://access.redhat.com/security/cve/" + spec.ID},
				},
				"product_status": statusMap,
				"threats":        threats,
				"scores":         scores,
				"remediations":   rems,
			},
		},
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return raw
}

func makeTarZstArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)

	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, name := range keys {
		data := files[name]
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
