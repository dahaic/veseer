package vexidx

import (
	"context"
	"math/bits"
	"strconv"
	"time"
	"unsafe"

	"github.com/quay/claircore"
	"github.com/quay/claircore/rhel"
	"github.com/quay/claircore/toolkit/types"
	"github.com/quay/claircore/toolkit/types/cpe"
)

const rhelRepoKey = "rhel-cpe-repository"

// ScanContext holds precomputed CPE bitmask tables for a single host/catalog
// repository set (up to 64 distinct CPEs per pass).
type ScanContext struct {
	idx               *Index
	wordsPerMask      uint32
	vexCPEToRepoMask  []uint64
	activeMaskWords   []uint64
	activeWordIndices []uint32
}

// PrepareScan matches up to 64 host/catalog CPEs against the index's sorted
// CPETable using claircore's rhel.IsCPESubstringMatch, precomputing active
// bitmask words and the vex_cpe_id -> uint64 host-repo bitmask lookup array.
func (idx *Index) PrepareScan(hostCPEs []cpe.WFN) (*ScanContext, error) {
	if len(hostCPEs) > 64 {
		hostCPEs = hostCPEs[:64]
	}
	numCPEs := len(idx.cpes)
	wordsPer := idx.hdr.WordsPerCPEMask

	sc := &ScanContext{
		idx:              idx,
		wordsPerMask:     wordsPer,
		vexCPEToRepoMask: make([]uint64, numCPEs),
		activeMaskWords:  make([]uint64, wordsPer),
	}
	if len(hostCPEs) == 0 || numCPEs == 0 {
		return sc, nil
	}

	for cpeID := 0; cpeID < numCPEs; cpeID++ {
		cpeStr := idx.hotString(idx.cpes[cpeID].CPE)
		vulnWFN, err := cpe.Unbind(cpeStr)
		if err != nil {
			continue
		}
		var repoMask uint64
		for r, hostWFN := range hostCPEs {
			if rhel.IsCPESubstringMatch(hostWFN, vulnWFN) {
				repoMask |= uint64(1) << r
			}
		}
		if repoMask != 0 {
			sc.vexCPEToRepoMask[cpeID] = repoMask
			w := uint32(cpeID / 64)
			sc.activeMaskWords[w] |= uint64(1) << (cpeID % 64)
		}
	}

	for w, word := range sc.activeMaskWords {
		if word != 0 {
			sc.activeWordIndices = append(sc.activeWordIndices, uint32(w))
		}
	}
	return sc, nil
}

// evalCPESet intersects a rule's CPESetRef (inline CPE_ID when bit 31 == 0,
// pooled []uint64 bitmask when bit 31 == 1) against pkgRepoMask with zero allocations.
func (sc *ScanContext) evalCPESet(ref uint32, pkgRepoMask uint64) uint64 {
	if (ref & CPESetPooledBit) == 0 {
		return sc.vexCPEToRepoMask[ref] & pkgRepoMask
	}
	if len(sc.activeWordIndices) == 0 {
		return 0
	}
	poolIdx := ref & CPESetIndexMask
	base := poolIdx * sc.wordsPerMask
	maskWords := sc.idx.maskPool[base : base+sc.wordsPerMask]

	var matchedRepos uint64
	for _, w := range sc.activeWordIndices {
		overlap := maskWords[w] & sc.activeMaskWords[w]
		for overlap != 0 {
			bit := bits.TrailingZeros64(overlap)
			cpeID := w*64 + uint32(bit)
			matchedRepos |= sc.vexCPEToRepoMask[cpeID]
			overlap &= overlap - 1
		}
	}
	return matchedRepos & pkgRepoMask
}

// MatchedCandidate represents a zero-allocation hot-path vulnerability match
// after per-repository known_not_affected shadowing.
type MatchedCandidate struct {
	CVEID          uint32
	RuleGlobalIdx  uint32
	BucketIdx      uint32
	EffectiveRepos uint64
	IsFixed        bool
	FromSource     bool
}

// EvalScratch holds reusable slices so hot-path package evaluation executes
// with zero heap allocations per package.
type EvalScratch struct {
	raw []MatchedCandidate
	out []MatchedCandidate
}

// Reset clears scratch slices while retaining capacity.
func (es *EvalScratch) Reset() {
	es.raw = es.raw[:0]
	es.out = es.out[:0]
}

// PackageQuery describes an installed RPM package for hot-path evaluation.
type PackageQuery struct {
	Name          string
	Version       string
	Arch          string
	Module        string
	SourceName    string
	SourceVersion string
	RepoMask      uint64
}

// EvaluatePackage runs the zero-allocation hot-path probe across both the
// binary RPM bucket and SourceRPM bucket, applying binary search on FixedRules
// and per-repository Unaffected bitmask subtraction.
func (sc *ScanContext) EvaluatePackage(q PackageQuery, scratch *EvalScratch) []MatchedCandidate {
	scratch.Reset()
	if q.RepoMask == 0 || q.Name == "" {
		return nil
	}

	idx := sc.idx
	pkgArchBit := ArchBitFromString(q.Arch)
	binEVR := stringToReadOnlyBytes(q.Version)

	bBin := idx.lookupBucket(q.Name, q.Module)
	var bBinIdx uint32
	if bBin != nil {
		bBinIdx = bucketIndex(idx, bBin)
		sc.probeBucketPositive(bBin, bBinIdx, binEVR, pkgArchBit, TargetBinary, false, q.RepoMask, scratch)
	}

	var bSrc *PkgBucket
	var bSrcIdx uint32
	if q.SourceName != "" {
		if q.SourceName == q.Name {
			bSrc = bBin
			bSrcIdx = bBinIdx
		} else {
			bSrc = idx.lookupBucket(q.SourceName, q.Module)
			if bSrc != nil {
				bSrcIdx = bucketIndex(idx, bSrc)
			}
		}
		if bSrc != nil {
			srcEVR := binEVR
			if q.SourceVersion != "" {
				srcEVR = stringToReadOnlyBytes(q.SourceVersion)
			}
			sc.probeBucketPositive(bSrc, bSrcIdx, srcEVR, pkgArchBit, TargetSource, true, q.RepoMask, scratch)
		}
	}

	if len(scratch.raw) == 0 {
		return nil
	}

	// Apply per-repository known_not_affected shadowing:
	// effectiveRepos = vulnRepos &^ unaffectedRepos
	// Binary UnaffectedRules shadow both binary and source positive matches (e.g.
	// subpackage exemptions like glibc-minimal-langpack or openssh-debuginfo),
	// while SourceRPM UnaffectedRules only shadow SourceRPM positive matches so a
	// source-level not_affected never masks an explicit binary RPM FixedRule.
	for i := range scratch.raw {
		cand := scratch.raw[i]
		var unaffectedRepos uint64
		if bBin != nil && bBin.UnaffectedCount > 0 {
			unaffectedRepos |= sc.lookupUnaffectedRepos(bBin, cand.CVEID, pkgArchBit, TargetBinary, q.RepoMask)
		}
		if cand.FromSource && bSrc != nil && bSrc.UnaffectedCount > 0 {
			unaffectedRepos |= sc.lookupUnaffectedRepos(bSrc, cand.CVEID, pkgArchBit, TargetSource, q.RepoMask)
		}
		effective := cand.EffectiveRepos &^ unaffectedRepos
		if effective != 0 {
			cand.EffectiveRepos = effective
			scratch.out = append(scratch.out, cand)
		}
	}

	return scratch.out
}

func bucketIndex(idx *Index, b *PkgBucket) uint32 {
	base := uintptr(unsafe.Pointer(unsafe.SliceData(idx.buckets)))
	cur := uintptr(unsafe.Pointer(b))
	return uint32((cur - base) / unsafe.Sizeof(PkgBucket{}))
}

func (sc *ScanContext) probeBucketPositive(
	b *PkgBucket,
	bIdx uint32,
	installedEVR []byte,
	pkgArchBit uint16,
	targetBit uint8,
	fromSource bool,
	pkgRepoMask uint64,
	scratch *EvalScratch,
) {
	idx := sc.idx

	// 1. FixedRules: O(log K) binary search jumping straight to FixedEVR > installedEVR.
	if b.FixedCount > 0 && targetBit == TargetBinary {
		fixedSlice := idx.fixed[b.FixedOff : b.FixedOff+b.FixedCount]
		lo, hi := 0, len(fixedSlice)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			fr := &fixedSlice[mid]
			ruleEVR := idx.hotArena[fr.FixedEVROff : fr.FixedEVROff+uint32(fr.FixedEVRLen)]
			if CompareEVR(ruleEVR, installedEVR) <= 0 {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		for i := lo; i < len(fixedSlice); i++ {
			fr := &fixedSlice[i]
			if (fr.Flags & targetBit) == 0 {
				continue
			}
			if !ArchMaskMatches(fr.ArchMask, pkgArchBit) {
				continue
			}
			vulnRepos := sc.evalCPESet(fr.CPESetRef, pkgRepoMask)
			if vulnRepos != 0 {
				scratch.raw = append(scratch.raw, MatchedCandidate{
					CVEID:          fr.CVEID,
					RuleGlobalIdx:  b.FixedOff + uint32(i),
					BucketIdx:      bIdx,
					EffectiveRepos: vulnRepos,
					IsFixed:        true,
					FromSource:     fromSource,
				})
			}
		}
	}

	// 2. UnpatchedRules (known_affected).
	if b.UnpatchedCount > 0 {
		unpSlice := idx.unpatched[b.UnpatchedOff : b.UnpatchedOff+b.UnpatchedCount]
		for i := range unpSlice {
			ur := &unpSlice[i]
			if (ur.Flags & targetBit) == 0 {
				continue
			}
			if !ArchMaskMatches(ur.ArchMask, pkgArchBit) {
				continue
			}
			vulnRepos := sc.evalCPESet(ur.CPESetRef, pkgRepoMask)
			if vulnRepos != 0 {
				scratch.raw = append(scratch.raw, MatchedCandidate{
					CVEID:          ur.CVEID,
					RuleGlobalIdx:  b.UnpatchedOff + uint32(i),
					BucketIdx:      bIdx,
					EffectiveRepos: vulnRepos,
					IsFixed:        false,
					FromSource:     fromSource,
				})
			}
		}
	}
}

func (sc *ScanContext) lookupUnaffectedRepos(
	b *PkgBucket,
	cveID uint32,
	pkgArchBit uint16,
	targetBit uint8,
	pkgRepoMask uint64,
) uint64 {
	slice := sc.idx.unaffect[b.UnaffectedOff : b.UnaffectedOff+b.UnaffectedCount]
	// Binary search first UnaffectedRule with CVEID >= cveID.
	lo, hi := 0, len(slice)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if slice[mid].CVEID < cveID {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	var mask uint64
	for i := lo; i < len(slice) && slice[i].CVEID == cveID; i++ {
		nr := &slice[i]
		if (nr.Flags & targetBit) == 0 {
			continue
		}
		if !ArchMaskMatches(nr.ArchMask, pkgArchBit) {
			continue
		}
		mask |= sc.evalCPESet(nr.CPESetRef, pkgRepoMask)
	}
	return mask
}

func stringToReadOnlyBytes(s string) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

// Scan evaluates a claircore.IndexReport against the memory-mapped .vexidx
// index and materializes a standard claircore.VulnerabilityReport compatible
// with all veseer output formatters (plain, clair, quay, sarif).
func (idx *Index) Scan(ctx context.Context, ir *claircore.IndexReport) (*claircore.VulnerabilityReport, error) {
	vr := &claircore.VulnerabilityReport{
		Hash:                   ir.Hash,
		Packages:               ir.Packages,
		Environments:           ir.Environments,
		Distributions:          ir.Distributions,
		Repositories:           ir.Repositories,
		Vulnerabilities:        map[string]*claircore.Vulnerability{},
		PackageVulnerabilities: map[string][]string{},
		PackageNotVulnerable:   map[string][]string{},
	}
	if len(ir.Packages) == 0 || len(ir.Repositories) == 0 || len(idx.buckets) == 0 {
		return vr, nil
	}

	// Collect distinct RHEL CPEs across ir.Repositories.
	var distinctCPEs []cpe.WFN
	cpeSlotByStr := make(map[string]int, len(ir.Repositories))
	repoIDToSlot := make(map[string]int, len(ir.Repositories))

	for repoID, repo := range ir.Repositories {
		if repo == nil || repo.Key != rhelRepoKey {
			continue
		}
		wfn := repo.CPE
		if err := wfn.Valid(); err != nil && repo.Name != "" {
			if parsed, pErr := cpe.Unbind(repo.Name); pErr == nil {
				wfn = parsed
			} else {
				continue
			}
		}
		cpeKey := wfn.String()
		if cpeKey == "" {
			continue
		}
		slot, ok := cpeSlotByStr[cpeKey]
		if !ok {
			slot = len(distinctCPEs)
			distinctCPEs = append(distinctCPEs, wfn)
			cpeSlotByStr[cpeKey] = slot
		}
		repoIDToSlot[repoID] = slot
	}
	if len(distinctCPEs) == 0 {
		return vr, nil
	}

	type vulnMatKey struct {
		ruleGlobalIdx uint32
		cpeID         uint32
		isFixed       bool
	}
	vulnCache := make(map[vulnMatKey]*claircore.Vulnerability)

	type pkgDedupKey struct {
		cveID       uint32
		cpeID       uint32
		fixedEVROff uint32
		fixedEVRLen uint16
		rhsaOff     uint32
		rhsaLen     uint16
		severity    uint8
		isFixed     bool
	}

	var scratch EvalScratch

	// Process in 64-CPE chunks (typically a single pass since len(distinctCPEs) <= 64).
	for chunkStart := 0; chunkStart < len(distinctCPEs); chunkStart += 64 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		chunkEnd := chunkStart + 64
		if chunkEnd > len(distinctCPEs) {
			chunkEnd = len(distinctCPEs)
		}
		sc, err := idx.PrepareScan(distinctCPEs[chunkStart:chunkEnd])
		if err != nil {
			return nil, err
		}

		for pkgID, pkg := range ir.Packages {
			if pkg == nil || pkg.NormalizedVersion.Kind == claircore.UnmatchableKind {
				continue
			}
			var pkgRepoMask uint64
			for _, env := range ir.Environments[pkgID] {
				if env == nil {
					continue
				}
				for _, rID := range env.RepositoryIDs {
					slot, ok := repoIDToSlot[rID]
					if ok && slot >= chunkStart && slot < chunkEnd {
						pkgRepoMask |= uint64(1) << (slot - chunkStart)
					}
				}
			}
			if pkgRepoMask == 0 {
				continue
			}

			var srcName, srcVer string
			if pkg.Source != nil {
				srcName = pkg.Source.Name
				srcVer = pkg.Source.Version
			}

			matches := sc.EvaluatePackage(PackageQuery{
				Name:          pkg.Name,
				Version:       pkg.Version,
				Arch:          pkg.Arch,
				Module:        pkg.Module,
				SourceName:    srcName,
				SourceVersion: srcVer,
				RepoMask:      pkgRepoMask,
			}, &scratch)
			if len(matches) == 0 {
				continue
			}

			seenForPkg := make(map[pkgDedupKey]struct{}, len(matches))
			for _, m := range matches {
				var cpeSetRef uint32
				var fixedEVROff, rhsaOff uint32
				var fixedEVRLen, rhsaLen uint16
				var sev uint8
				if m.IsFixed {
					fr := &idx.fixed[m.RuleGlobalIdx]
					cpeSetRef = fr.CPESetRef
					fixedEVROff = fr.FixedEVROff
					fixedEVRLen = fr.FixedEVRLen
					rhsaOff = fr.RHSAOff
					rhsaLen = fr.RHSALen
					sev = fr.Severity
				} else {
					ur := &idx.unpatched[m.RuleGlobalIdx]
					cpeSetRef = ur.CPESetRef
					sev = ur.Severity
				}

				idx.expandCPESet(cpeSetRef, func(cpeID uint32) {
					if (sc.vexCPEToRepoMask[cpeID] & m.EffectiveRepos) == 0 {
						return
					}
					dk := pkgDedupKey{
						cveID:       m.CVEID,
						cpeID:       cpeID,
						fixedEVROff: fixedEVROff,
						fixedEVRLen: fixedEVRLen,
						rhsaOff:     rhsaOff,
						rhsaLen:     rhsaLen,
						severity:    sev,
						isFixed:     m.IsFixed,
					}
					if _, dup := seenForPkg[dk]; dup {
						return
					}
					seenForPkg[dk] = struct{}{}

					vk := vulnMatKey{
						ruleGlobalIdx: m.RuleGlobalIdx,
						cpeID:         cpeID,
						isFixed:       m.IsFixed,
					}
					vuln, cached := vulnCache[vk]
					if !cached {
						vuln = idx.materializeVuln(m, cpeID)
						vulnCache[vk] = vuln
						vr.Vulnerabilities[vuln.ID] = vuln
					}
					if !containsStr(vr.PackageVulnerabilities[pkgID], vuln.ID) {
						vr.PackageVulnerabilities[pkgID] = append(vr.PackageVulnerabilities[pkgID], vuln.ID)
					}
				})
			}
		}
	}

	return vr, nil
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// materializeVuln reads ColdTextArena prose, links, and CVSS vector ONLY for
// matched vulnerabilities.
func (idx *Index) materializeVuln(m MatchedCandidate, cpeID uint32) *claircore.Vulnerability {
	b := &idx.buckets[m.BucketIdx]
	pkgName := idx.hotString(b.PkgName)
	modStream := idx.hotString(b.ModuleStream)
	cpeName := idx.hotString(idx.cpes[cpeID].CPE)

	var (
		cveID          uint32
		fixedInVersion string
		links          string
		cvssVec        string
		normSev        claircore.Severity
		archMask       uint16
		pkgKind        types.PackageKind
		idPrefix       string
	)

	if m.IsFixed {
		fr := &idx.fixed[m.RuleGlobalIdx]
		cveID = fr.CVEID
		cveRec := &idx.cves[cveID]
		fixedInVersion = idx.hotStringShort(fr.FixedEVROff, fr.FixedEVRLen)
		baseLinks := idx.coldString(cveRec.LinksCold)
		if fr.RHSALen > 0 {
			rhsaStr := idx.hotStringShort(fr.RHSAOff, fr.RHSALen)
			if (fr.Flags & RuleFlagRHSAErrataPrefix) != 0 {
				rhsaStr = errataPrefix + rhsaStr
			}
			if baseLinks != "" {
				links = baseLinks + " " + rhsaStr
			} else {
				links = rhsaStr
			}
		} else {
			links = baseLinks
		}
		if (fr.Flags & RuleFlagHasCustomCVSS) != 0 {
			cvssVec = idx.coldString(StrRef{Off: fr.CVSSColdOff, Len: fr.CVSSColdLen})
		} else {
			cvssVec = idx.coldString(cveRec.DefaultCVSSCold)
		}
		normSev = claircore.Severity(fr.Severity)
		archMask = fr.ArchMask
		pkgKind = types.BinaryPackage
		idPrefix = "vexidx:f:"
	} else {
		ur := &idx.unpatched[m.RuleGlobalIdx]
		cveID = ur.CVEID
		cveRec := &idx.cves[cveID]
		links = idx.coldString(cveRec.LinksCold)
		if (ur.Flags & RuleFlagHasCustomCVSS) != 0 {
			cvssVec = idx.coldString(StrRef{Off: ur.CVSSColdOff, Len: ur.CVSSColdLen})
		} else {
			cvssVec = idx.coldString(cveRec.DefaultCVSSCold)
		}
		normSev = claircore.Severity(ur.Severity)
		archMask = ur.ArchMask
		if m.FromSource {
			pkgKind = types.SourcePackage
		} else {
			pkgKind = types.BinaryPackage
		}
		idPrefix = "vexidx:u:"
	}

	cveRec := &idx.cves[cveID]
	var issued time.Time
	if (cveRec.Flags & CVEFlagIssuedZero) == 0 {
		issued = time.Unix(cveRec.IssuedUnix, 0).UTC()
	}

	var archStr string
	var archOp claircore.ArchOp
	if archMask != ArchAny {
		archStr = FormatArchMask(archMask)
		archOp = claircore.OpPatternMatch
	}

	vulnID := idPrefix + strconv.FormatUint(uint64(m.RuleGlobalIdx), 10) + ":" + strconv.FormatUint(uint64(cpeID), 10)

	return &claircore.Vulnerability{
		ID:                 vulnID,
		Updater:            "rhel-vex",
		Name:               idx.hotStringShort(cveRec.NameOff, cveRec.NameLen),
		Description:        idx.coldString(cveRec.DescCold),
		Issued:             issued,
		Links:              links,
		Severity:           cvssVec,
		NormalizedSeverity: normSev,
		FixedInVersion:     fixedInVersion,
		ArchOperation:      archOp,
		Package: &claircore.Package{
			Name:   pkgName,
			Module: modStream,
			Arch:   archStr,
			Kind:   pkgKind,
		},
		Dist: &claircore.Distribution{},
		Repo: &claircore.Repository{
			Name: cpeName,
			Key:  rhelRepoKey,
		},
	}
}
