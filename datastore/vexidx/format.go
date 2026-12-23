// Package vexidx implements a single-file, zero-deserialization mmap binary
// index (.vexidx) for Red Hat CSAF 2.0 VEX ingestion and RPM vulnerability
// scanning.
package vexidx

import (
	"errors"
	"unsafe"
)

const (
	// FormatVersion is the binary schema version of .vexidx files.
	FormatVersion uint32 = 1

	// EndianSentinelNative is written in host-native byte order and checked on
	// mmap open so big-endian (s390x) vs little-endian (x86_64/aarch64/ppc64le)
	// mismatches fail fast and safely.
	EndianSentinelNative  uint32 = 0x01020304
	EndianSentinelSwapped uint32 = 0x04030201

	// HeaderSize is the fixed byte size of FileHeader (6 * 64B cache lines).
	HeaderSize = 384

	// SectionAlign is the cache-line alignment in bytes for every file section.
	SectionAlign = 64

	// CPESetPooledBit marks a CPESetRef as an index into CPEMaskPool rather
	// than an inline CPE_ID.
	CPESetPooledBit uint32 = 1 << 31
	CPESetIndexMask uint32 = ^CPESetPooledBit

	// EmptyHashSlot marks an unoccupied slot in PkgHashTable.
	EmptyHashSlot uint32 = 0xFFFFFFFF
)

// MagicBytes identifies a .vexidx v1 file.
var MagicBytes = [8]byte{'V', 'E', 'X', 'I', 'D', 'X', 0x00, 0x01}

var (
	ErrBadMagic       = errors.New("vexidx: invalid magic header")
	ErrBadVersion     = errors.New("vexidx: unsupported format version")
	ErrEndianMismatch = errors.New("vexidx: host endianness mismatch (rebuild index on this architecture)")
	ErrCorruptIndex   = errors.New("vexidx: corrupt or truncated index file")
	ErrDigestMismatch = errors.New("vexidx: payload SHA-256 digest mismatch")
)

// HeaderFlags bit definitions.
const (
	HeaderFlagIgnoreKernel uint32 = 1 << 0
)

// Section indices inside FileHeader.Sections.
const (
	SecCPETable = iota
	SecCPEMaskPool
	SecPkgHash
	SecPkgBuckets
	SecFixedRules
	SecUnpatchedRules
	SecUnaffectedRules
	SecCVETable
	SecHotStrings
	SecColdText
	NumSections
)

// TargetFlags encode source-vs-binary RPM rule targeting and compact flags.
const (
	TargetBinary uint8 = 1 << 0
	TargetSource uint8 = 1 << 1
	TargetMask   uint8 = TargetBinary | TargetSource

	RuleFlagRHSAErrataPrefix uint8 = 1 << 2 // RHSA string omits "https://access.redhat.com/errata/"
	RuleFlagHasCustomCVSS    uint8 = 1 << 3 // CVSSCold overrides CVERecord.DefaultCVSSCold
)

// CVEFlags encode compact flags on CVERecord.
const (
	CVEFlagIssuedZero uint8 = 1 << 0
)

// RemediationKind encodes the CSAF remediation category on UnpatchedRule.
type RemediationKind uint8

const (
	RemediationUnspecified RemediationKind = iota
	RemediationNoneAvailable
	RemediationWillNotFix
	RemediationWorkaround
	RemediationMitigation
	RemediationVendorFix
)

func ParseRemediationKind(cat string) RemediationKind {
	switch cat {
	case "none_available":
		return RemediationNoneAvailable
	case "will_not_fix":
		return RemediationWillNotFix
	case "workaround":
		return RemediationWorkaround
	case "mitigation":
		return RemediationMitigation
	case "vendor_fix":
		return RemediationVendorFix
	default:
		return RemediationUnspecified
	}
}

func (r RemediationKind) String() string {
	switch r {
	case RemediationNoneAvailable:
		return "none_available"
	case RemediationWillNotFix:
		return "will_not_fix"
	case RemediationWorkaround:
		return "workaround"
	case RemediationMitigation:
		return "mitigation"
	case RemediationVendorFix:
		return "vendor_fix"
	default:
		return ""
	}
}

// ArchMask encodes RPM target architectures in 16 bits.
const (
	ArchX86_64  uint16 = 1 << 0 // matches both "x86_64" and "amd64"
	ArchAarch64 uint16 = 1 << 1
	ArchPPC64LE uint16 = 1 << 2
	ArchS390X   uint16 = 1 << 3
	ArchI686    uint16 = 1 << 4
	ArchNoarch  uint16 = 1 << 5
	ArchRiscv64 uint16 = 1 << 6
	ArchRiscv   uint16 = 1 << 7
	ArchPPC64   uint16 = 1 << 8
	ArchS390    uint16 = 1 << 9
	ArchI386    uint16 = 1 << 10
	ArchArm64   uint16 = 1 << 11
	ArchArmv7hl uint16 = 1 << 12
	ArchPPC     uint16 = 1 << 13
	ArchIA64    uint16 = 1 << 14
	ArchOther   uint16 = 1 << 15

	ArchAny uint16 = 0xFFFF
)

// ArchBitFromString maps a single RPM architecture name to its bit in ArchMask.
// Returns 0 for empty string.
func ArchBitFromString(arch string) uint16 {
	switch arch {
	case "":
		return 0
	case "x86_64", "amd64":
		return ArchX86_64
	case "aarch64":
		return ArchAarch64
	case "ppc64le":
		return ArchPPC64LE
	case "s390x":
		return ArchS390X
	case "i686":
		return ArchI686
	case "noarch":
		return ArchNoarch
	case "riscv64":
		return ArchRiscv64
	case "riscv":
		return ArchRiscv
	case "ppc64":
		return ArchPPC64
	case "s390":
		return ArchS390
	case "i386":
		return ArchI386
	case "arm64":
		return ArchArm64
	case "armv7hl":
		return ArchArmv7hl
	case "ppc":
		return ArchPPC
	case "ia64":
		return ArchIA64
	default:
		return ArchOther
	}
}

// ArchMaskMatches reports whether pkgArchBit (from ArchBitFromString) satisfies ruleMask.
func ArchMaskMatches(ruleMask, pkgArchBit uint16) bool {
	if ruleMask == ArchAny {
		return true
	}
	if pkgArchBit == 0 {
		return false
	}
	return (ruleMask & pkgArchBit) != 0
}

// FormatArchMask formats an ArchMask as a claircore-compatible pattern string
// (or "" when ArchAny).
func FormatArchMask(mask uint16) string {
	if mask == ArchAny || mask == 0 {
		return ""
	}
	type entry struct {
		bit  uint16
		name string
	}
	table := [...]entry{
		{ArchX86_64, "amd64|x86_64"},
		{ArchAarch64, "aarch64"},
		{ArchPPC64LE, "ppc64le"},
		{ArchS390X, "s390x"},
		{ArchI686, "i686"},
		{ArchNoarch, "noarch"},
		{ArchRiscv64, "riscv64"},
		{ArchRiscv, "riscv"},
		{ArchPPC64, "ppc64"},
		{ArchS390, "s390"},
		{ArchI386, "i386"},
		{ArchArm64, "arm64"},
		{ArchArmv7hl, "armv7hl"},
		{ArchPPC, "ppc"},
		{ArchIA64, "ia64"},
	}
	var out []byte
	for _, e := range table {
		if (mask & e.bit) != 0 {
			if len(out) > 0 {
				out = append(out, '|')
			}
			out = append(out, e.name...)
		}
	}
	return string(out)
}

// StrRef is a pointer-free byte slice reference (offset + length) into either
// HotStringArena or ColdTextArena.
type StrRef struct {
	Off uint32
	Len uint32
}

// SectionMeta describes a 64-byte-aligned section within a .vexidx file.
type SectionMeta struct {
	Offset uint64 // byte offset from start of file (multiple of 64)
	Length uint64 // exact byte length of the section
	Count  uint32 // number of elements (equal to Length for byte arenas)
	Stride uint32 // byte size of each element (1 for byte arenas)
}

// FileHeader occupies bytes [0..384) of a .vexidx file (6 cache lines).
type FileHeader struct {
	Magic             [8]byte
	FormatVersion     uint32
	EndianSentinel    uint32
	Flags             uint32
	WordsPerCPEMask   uint32
	HashTableMask     uint64
	FileSize          uint64
	FeedTimestampUnix int64
	CreatedUnix       int64
	ChangesETagCold   StrRef
	DeletionsETagCold StrRef
	BaseURLCold       StrRef
	PayloadSHA256     [32]byte
	Reserved          [32]byte
	Sections          [NumSections]SectionMeta
}

// CPEEntry is an 8-byte POD record in the sorted CPETable.
type CPEEntry struct {
	CPE StrRef // into HotStringArena
}

// PkgHashSlot is a 16-byte POD slot in the open-addressed FNV-1a package hash table.
type PkgHashSlot struct {
	Hash      uint64 // non-zero FNV-1a hash when occupied
	BucketIdx uint32 // index into PkgBuckets, or EmptyHashSlot
	Reserved  uint32
}

// PkgBucket is a 40-byte POD descriptor for a (PkgName, ModuleStream) CSR bucket.
type PkgBucket struct {
	PkgName         StrRef // into HotStringArena
	ModuleStream    StrRef // into HotStringArena
	FixedOff        uint32
	FixedCount      uint32
	UnpatchedOff    uint32
	UnpatchedCount  uint32
	UnaffectedOff   uint32
	UnaffectedCount uint32
}

// FixedRule is a 32-byte POD record in FixedRules, sorted ascending by FixedEVR.
type FixedRule struct {
	FixedEVROff uint32 // into HotStringArena
	FixedEVRLen uint16
	ArchMask    uint16
	CVEID       uint32
	CPESetRef   uint32
	RHSAOff     uint32 // into HotStringArena
	RHSALen     uint16
	Severity    uint8 // claircore.Severity
	Flags       uint8 // TargetFlags | RuleFlag*
	CVSSColdOff uint32
	CVSSColdLen uint32
}

// UnpatchedRule is a 24-byte POD record in UnpatchedRules (known_affected).
type UnpatchedRule struct {
	CVEID           uint32
	CPESetRef       uint32
	ArchMask        uint16
	Severity        uint8 // claircore.Severity
	RemediationKind uint8 // RemediationKind
	Flags           uint8 // TargetFlags | RuleFlagHasCustomCVSS
	Pad             [3]uint8
	CVSSColdOff     uint32
	CVSSColdLen     uint32
}

// UnaffectedRule is a 16-byte POD record in UnaffectedRules (known_not_affected),
// sorted ascending by CVEID.
type UnaffectedRule struct {
	CVEID     uint32
	CPESetRef uint32
	ArchMask  uint16
	Flags     uint8 // TargetFlags
	Pad       [5]uint8
}

// CVERecord is a 40-byte POD record in CVETable indexed by CVEID.
type CVERecord struct {
	NameOff         uint32 // into HotStringArena
	NameLen         uint16
	DefaultSeverity uint8
	Flags           uint8 // CVEFlag*
	IssuedUnix      int64
	DescCold        StrRef // into ColdTextArena
	LinksCold       StrRef // into ColdTextArena
	DefaultCVSSCold StrRef // into ColdTextArena
}

// Compile-time exact POD size and cache-line alignment assertions.
var (
	_ [8 - unsafe.Sizeof(StrRef{})]byte
	_ [unsafe.Sizeof(StrRef{}) - 8]byte

	_ [24 - unsafe.Sizeof(SectionMeta{})]byte
	_ [unsafe.Sizeof(SectionMeta{}) - 24]byte

	_ [HeaderSize - unsafe.Sizeof(FileHeader{})]byte
	_ [unsafe.Sizeof(FileHeader{}) - HeaderSize]byte
	_ [HeaderSize % SectionAlign]byte

	_ [8 - unsafe.Sizeof(CPEEntry{})]byte
	_ [unsafe.Sizeof(CPEEntry{}) - 8]byte

	_ [16 - unsafe.Sizeof(PkgHashSlot{})]byte
	_ [unsafe.Sizeof(PkgHashSlot{}) - 16]byte

	_ [40 - unsafe.Sizeof(PkgBucket{})]byte
	_ [unsafe.Sizeof(PkgBucket{}) - 40]byte

	_ [32 - unsafe.Sizeof(FixedRule{})]byte
	_ [unsafe.Sizeof(FixedRule{}) - 32]byte

	_ [24 - unsafe.Sizeof(UnpatchedRule{})]byte
	_ [unsafe.Sizeof(UnpatchedRule{}) - 24]byte

	_ [16 - unsafe.Sizeof(UnaffectedRule{})]byte
	_ [unsafe.Sizeof(UnaffectedRule{}) - 16]byte

	_ [40 - unsafe.Sizeof(CVERecord{})]byte
	_ [unsafe.Sizeof(CVERecord{}) - 40]byte
)

// AlignUp64 rounds n up to the next 64-byte boundary.
func AlignUp64(n uint64) uint64 {
	return (n + (SectionAlign - 1)) &^ (SectionAlign - 1)
}

const (
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

// HashPkgKey computes a non-zero 64-bit FNV-1a hash of (pkgName, 0x00, moduleStream)
// without heap allocations.
func HashPkgKey(pkgName, moduleStream string) uint64 {
	var h uint64 = fnvOffset64
	for i := 0; i < len(pkgName); i++ {
		h ^= uint64(pkgName[i])
		h *= fnvPrime64
	}
	h ^= 0
	h *= fnvPrime64
	for i := 0; i < len(moduleStream); i++ {
		h ^= uint64(moduleStream[i])
		h *= fnvPrime64
	}
	if h == 0 {
		return 1
	}
	return h
}

// HashPkgKeyBytes computes the identical non-zero 64-bit FNV-1a hash from []byte slices.
func HashPkgKeyBytes(pkgName, moduleStream []byte) uint64 {
	var h uint64 = fnvOffset64
	for _, b := range pkgName {
		h ^= uint64(b)
		h *= fnvPrime64
	}
	h ^= 0
	h *= fnvPrime64
	for _, b := range moduleStream {
		h ^= uint64(b)
		h *= fnvPrime64
	}
	if h == 0 {
		return 1
	}
	return h
}
