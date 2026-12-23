package vexidx

import (
	"context"
	"strings"
	"testing"

	"github.com/quay/claircore"
	"github.com/quay/claircore/rhel"
	"github.com/quay/claircore/toolkit/types"
	"github.com/quay/claircore/toolkit/types/cpe"
)

func TestCompareEVREdgeCases(t *testing.T) {
	cases := []struct {
		name string
		a    string
		b    string
		want int
	}{
		// Basic & implicit/explicit zero epochs
		{"identical", "0:1.2.3-4.el9", "0:1.2.3-4.el9", 0},
		{"implicit_zero_epoch", "1.2.3-4.el9", "0:1.2.3-4.el9", 0},
		{"empty_colon_epoch", ":1.2.3-4.el9", "0:1.2.3-4.el9", 0},
		{"leading_zero_epoch", "00:1.2.3-4.el9", "0:1.2.3-4.el9", 0},
		{"nonzero_epoch_wins", "1:1.0.0-1.el9", "0:99.99.99-99.el9", 1},
		{"epoch_lt", "1:2.0-1", "2:1.0-1", -1},
		{"epoch_leading_zeros", "02:1.0-1", "2:1.0-1", 0},

		// Tilde '~' pre-release sorting (sorts before base version)
		{"tilde_before_base", "1.0~rc1-1.el9", "1.0-1.el9", -1},
		{"base_after_tilde", "1.0-1.el9", "1.0~rc1-1.el9", 1},
		{"tilde_alpha_order", "1.0~alpha-1", "1.0~beta-1", -1},
		{"double_tilde", "1.0~~alpha-1", "1.0~alpha-1", -1},
		{"tilde_in_release", "2.34-60.el9~1", "2.34-60.el9", -1},

		// Caret '^' post-release snapshot sorting (after base, before next segment)
		{"caret_after_base", "1.0^20240101git-1.el9", "1.0-1.el9", 1},
		{"base_before_caret", "1.0-1.el9", "1.0^20240101git-1.el9", -1},
		{"caret_before_dot_patch", "1.0^20240101git-1.el9", "1.0.1-1.el9", -1},
		{"tilde_lt_base_lt_caret", "1.0~rc1-1", "1.0^git1-1", -1},
		{"caret_order", "1.0^git1-1", "1.0^git2-1", -1},

		// Leading zeros & huge numbers exceeding uint64
		{"leading_zeros_equal", "1.002.0003-04.el9", "1.2.3-4.el9", 0},
		{"all_zeros_equal", "0.00-000", "0.0-0", 0},
		{"huge_int_gt_uint64", "1.999999999999999999999999999-1", "1.999999999999999999999999998-1", 1},
		{"huge_int_length_wins", "1.1000000000000000000000000000-1", "1.999999999999999999999999999-1", 1},

		// Numeric vs alphabetic segments (numeric always newer than alpha)
		{"num_beats_alpha", "1.0.1-1", "1.0.a-1", 1},
		{"alpha_loses_to_num", "1.0.beta-1", "1.0.0-1", -1},
		{"openssh_patchlevel", "8.7p1-38.el9_4.1", "8.7p1-38.el9_4", 1},
		{"glibc_zstream", "0:2.28-225.el8_8.6", "0:2.28-225.el8_8.10", -1},

		// Known .arch suffix stripping parity with claircore rpmver.Parse
		{"strip_x86_64_suffix", "2.34-60.el9.x86_64", "0:2.34-60.el9", 0},
		{"strip_noarch_suffix", "1:3.0.7-27.el9.noarch", "1:3.0.7-27.el9", 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := CompareEVR([]byte(tc.a), []byte(tc.b))
			if got != tc.want {
				t.Fatalf("CompareEVR(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
			}
			if gotStr := CompareEVRString(tc.a, tc.b); gotStr != tc.want {
				t.Fatalf("CompareEVRString(%q, %q) = %d, want %d", tc.a, tc.b, gotStr, tc.want)
			}

			// Verify antisymmetry.
			rev := CompareEVR([]byte(tc.b), []byte(tc.a))
			if rev != -tc.want {
				t.Fatalf("CompareEVR(%q, %q) = %d, want %d", tc.b, tc.a, rev, -tc.want)
			}

			// Cross-check against claircore's internal rpmver via rhel.Matcher.Vulnerable
			// (which returns true iff installedEVR < FixedInVersion).
			if strings.Contains(tc.a, "-") && strings.Contains(tc.b, "-") &&
				!strings.HasSuffix(tc.a, ".x86_64") && !strings.HasSuffix(tc.a, ".noarch") &&
				!strings.HasSuffix(tc.b, ".x86_64") && !strings.HasSuffix(tc.b, ".noarch") {
				testCPE := cpe.MustUnbind("cpe:/o:redhat:enterprise_linux:9::baseos")
				var m rhel.Matcher
				vuln := &claircore.Vulnerability{
					Name:           "CVE-TEST-1",
					FixedInVersion: tc.b,
					Package:        &claircore.Package{Name: "pkg", Kind: types.BinaryPackage},
					Repo:           &claircore.Repository{Name: testCPE.String(), Key: "rhel-cpe-repository"},
				}
				rec := &claircore.IndexRecord{
					Package:    &claircore.Package{Name: "pkg", Version: tc.a, Arch: "x86_64", Kind: types.BinaryPackage},
					Repository: &claircore.Repository{Name: testCPE.String(), Key: "rhel-cpe-repository", CPE: testCPE},
				}
				isLess, err := m.Vulnerable(context.Background(), rec, vuln)
				if err == nil {
					wantLess := tc.want < 0
					if isLess != wantLess {
						t.Fatalf("disagreement with claircore rhel.Matcher.Vulnerable(%q < %q): got %v, want %v", tc.a, tc.b, isLess, wantLess)
					}
				}
			}
		})
	}
}

func TestCompareEVRZeroAllocations(t *testing.T) {
	a := []byte("0:2.34-60.el9_2.7~rc1^20240101")
	b := []byte("2.34-60.el9_2.7^20240102.x86_64")
	allocs := testing.AllocsPerRun(1000, func() {
		if CompareEVR(a, b) >= 0 {
			t.Fatal("unexpected comparison result")
		}
	})
	if allocs != 0 {
		t.Fatalf("CompareEVR allocated %.2f objects/op, want 0", allocs)
	}
}
