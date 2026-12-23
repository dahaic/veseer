package sqlite

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/quay/claircore"
	"github.com/quay/claircore/datastore"
	"github.com/quay/claircore/rhel"
	"github.com/quay/claircore/toolkit/types"
	"github.com/quay/claircore/toolkit/types/cpe"
)

func TestGetHonorsOptsVulnerable(t *testing.T) {
	ctx := context.Background()
	store, err := NewSQLiteMatcherStore(filepath.Join(t.TempDir(), "matcher.db"), true)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}

	vulns := []*claircore.Vulnerability{
		{
			Name:           "CVE-2025-1001",
			Updater:        "rhel-vex",
			FixedInVersion: "0:2.34-60.el9",
			Package:        &claircore.Package{Name: "glibc", Kind: types.BinaryPackage},
			Dist:           &claircore.Distribution{},
			Repo:           &claircore.Repository{Name: "cpe:2.3:o:redhat:enterprise_linux:9:*:baseos:*:*:*:*:*", Key: "rhel-cpe-repository"},
		},
		{
			Name:           "CVE-2025-1002",
			Updater:        "rhel-vex",
			FixedInVersion: "0:2.34-100.el9",
			Package:        &claircore.Package{Name: "glibc", Kind: types.BinaryPackage},
			Dist:           &claircore.Distribution{},
			Repo:           &claircore.Repository{Name: "cpe:2.3:o:redhat:enterprise_linux:9:*:baseos:*:*:*:*:*", Key: "rhel-cpe-repository"},
		},
		{
			Name:           "CVE-2025-1003",
			Updater:        "rhel-vex",
			FixedInVersion: "0:2.28-250.el8",
			Package:        &claircore.Package{Name: "glibc", Kind: types.BinaryPackage},
			Dist:           &claircore.Distribution{},
			Repo:           &claircore.Repository{Name: "cpe:2.3:o:redhat:enterprise_linux:8:*:baseos:*:*:*:*:*", Key: "rhel-cpe-repository"},
		},
	}
	if _, err := store.UpdateVulnerabilities(ctx, "rhel-vex", "fp-1", vulns); err != nil {
		t.Fatalf("UpdateVulnerabilities: %v", err)
	}

	repoCPE := cpe.MustUnbind("cpe:/o:redhat:enterprise_linux:9::baseos")
	rec := &claircore.IndexRecord{
		Package: &claircore.Package{
			ID:      "pkg-glibc",
			Name:    "glibc",
			Version: "2.34-80.el9",
			Arch:    "x86_64",
			Kind:    types.BinaryPackage,
			Source:  &claircore.Package{Name: "glibc", Kind: types.SourcePackage, Version: "2.34-80.el9"},
		},
		Distribution: &claircore.Distribution{},
		Repository: &claircore.Repository{
			ID:   "repo-1",
			Key:  "rhel-cpe-repository",
			Name: repoCPE.String(),
			CPE:  repoCPE,
		},
	}

	var m rhel.Matcher
	got, err := store.Get(ctx, []*claircore.IndexRecord{rec}, datastore.GetOpts{
		Matchers:   m.Query(),
		Vulnerable: m.Vulnerable,
	})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	matched := got[rec.Package.ID]
	if len(matched) != 1 || matched[0].Name != "CVE-2025-1002" {
		t.Fatalf("matched = %+v, want only CVE-2025-1002", matched)
	}
}
