package vexidx

import (
	"bytes"
	"unsafe"
)

var zeroEpochBytes = []byte{'0'}

// CompareEVR compares two RPM EVR (or EVRA) byte slices ("[epoch:]version[-release[.arch]]")
// using RPM's rpmvercmp algorithm with zero heap allocations.
//
// Returns:
//
//	-1 if a < b
//	 0 if a == b
//	+1 if a > b
func CompareEVR(a, b []byte) int {
	if bytes.Equal(a, b) {
		return 0
	}
	eA, vA, rA := SplitEVR(a)
	eB, vB, rB := SplitEVR(b)

	if cmp := rpmvercmpBytes(eA, eB); cmp != 0 {
		return cmp
	}
	if cmp := rpmvercmpBytes(vA, vB); cmp != 0 {
		return cmp
	}
	return rpmvercmpBytes(rA, rB)
}

// CompareEVRString compares two RPM EVR strings with zero heap allocations.
func CompareEVRString(a, b string) int {
	if a == b {
		return 0
	}
	return CompareEVR(
		unsafe.Slice(unsafe.StringData(a), len(a)),
		unsafe.Slice(unsafe.StringData(b), len(b)),
	)
}

// SplitEVR splits an EVR or EVRA byte slice into (epoch, version, release)
// without allocating. Missing or empty epoch defaults to "0", and known
// trailing ".arch" suffixes on release are stripped to match claircore's rpmver.Parse.
func SplitEVR(evr []byte) (epoch, version, release []byte) {
	epoch = zeroEpochBytes
	dashIdx := bytes.IndexByte(evr, '-')
	var ev []byte
	if dashIdx >= 0 {
		ev = evr[:dashIdx]
		release = stripKnownArchSuffix(evr[dashIdx+1:])
	} else {
		ev = evr
	}

	if colonIdx := bytes.IndexByte(ev, ':'); colonIdx >= 0 {
		if colonIdx > 0 {
			epoch = ev[:colonIdx]
		}
		version = ev[colonIdx+1:]
	} else {
		version = ev
	}
	return epoch, version, release
}

func stripKnownArchSuffix(rel []byte) []byte {
	dotIdx := bytes.LastIndexByte(rel, '.')
	if dotIdx < 0 {
		return rel
	}
	suf := rel[dotIdx+1:]
	switch len(suf) {
	case 3:
		if bytes.Equal(suf, []byte("src")) {
			return rel[:dotIdx]
		}
	case 4:
		if bytes.Equal(suf, []byte("i686")) {
			return rel[:dotIdx]
		}
	case 5:
		if bytes.Equal(suf, []byte("s390x")) || bytes.Equal(suf, []byte("riscv")) {
			return rel[:dotIdx]
		}
	case 6:
		if bytes.Equal(suf, []byte("x86_64")) || bytes.Equal(suf, []byte("noarch")) {
			return rel[:dotIdx]
		}
	case 7:
		if bytes.Equal(suf, []byte("aarch64")) || bytes.Equal(suf, []byte("ppc64le")) {
			return rel[:dotIdx]
		}
	}
	return rel
}

// rpmvercmpBytes is a zero-allocation byte-slice port of RPM's rpmvercmp.cc
// (matching claircore/internal/rpmver).
func rpmvercmpBytes(a, b []byte) int {
	if bytes.Equal(a, b) {
		return 0
	}

	for {
		a = trimNonOperative(a)
		b = trimNonOperative(b)

		// Tilde '~' sorts before everything else, including end-of-version.
		aTilde := len(a) > 0 && a[0] == '~'
		bTilde := len(b) > 0 && b[0] == '~'
		if aTilde || bTilde {
			if aTilde && bTilde {
				a = a[1:]
				b = b[1:]
				continue
			}
			if aTilde {
				return -1
			}
			return 1
		}

		// Caret '^' sorts higher than end-of-version (base version),
		// but lower than any regular alphanumeric segment.
		aCaret := len(a) > 0 && a[0] == '^'
		bCaret := len(b) > 0 && b[0] == '^'
		if aCaret || bCaret {
			if aCaret && bCaret {
				a = a[1:]
				b = b[1:]
				continue
			}
			if len(a) == 0 && bCaret {
				return -1
			}
			if aCaret && len(b) == 0 {
				return 1
			}
			if aCaret {
				return -1
			}
			return 1
		}

		if len(a) == 0 || len(b) == 0 {
			break
		}

		isNum := isDigitByte(a[0])
		var aSeg, bSeg []byte
		if isNum {
			aSeg, a = splitDigits(a)
			bSeg, b = splitDigits(b)
		} else {
			aSeg, a = splitAlpha(a)
			bSeg, b = splitAlpha(b)
		}

		if len(aSeg) == 0 {
			return -1
		}
		if len(bSeg) == 0 {
			if isNum {
				return 1
			}
			return -1
		}

		if isNum {
			aSeg = trimLeadingZeros(aSeg)
			bSeg = trimLeadingZeros(bSeg)
			if len(aSeg) > len(bSeg) {
				return 1
			}
			if len(aSeg) < len(bSeg) {
				return -1
			}
		}

		if cmp := bytes.Compare(aSeg, bSeg); cmp != 0 {
			return cmp
		}
	}

	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	if len(a) != 0 {
		return 1
	}
	return -1
}

func trimNonOperative(s []byte) []byte {
	i := 0
	for i < len(s) {
		c := s[i]
		if isAlnumByte(c) || c == '~' || c == '^' {
			break
		}
		i++
	}
	return s[i:]
}

func trimLeadingZeros(s []byte) []byte {
	i := 0
	for i < len(s) && s[i] == '0' {
		i++
	}
	return s[i:]
}

func splitDigits(s []byte) (seg, rest []byte) {
	i := 0
	for i < len(s) && isDigitByte(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

func splitAlpha(s []byte) (seg, rest []byte) {
	i := 0
	for i < len(s) && isAlphaByte(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

func isDigitByte(c byte) bool {
	return c >= '0' && c <= '9'
}

func isAlphaByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isAlnumByte(c byte) bool {
	return isDigitByte(c) || isAlphaByte(c)
}
