package vexidx

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"fmt"
	"hash"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/quay/claircore/rhel"
	"github.com/quay/claircore/toolkit/types/cpe"
)

// BuildMetadata stores feed state in the .vexidx header / ColdTextArena for
// reproducible builds and incremental updates.
type BuildMetadata struct {
	FeedTimestamp        time.Time
	ChangesETag          string
	DeletionsETag        string
	BaseURL              string
	IgnoreKernelPackages bool
}

type stringInterner struct {
	buf   []byte
	index map[string]StrRef
}

func newStringInterner(initCap int) *stringInterner {
	return &stringInterner{
		buf:   make([]byte, 0, initCap),
		index: make(map[string]StrRef, 16384),
	}
}

func (si *stringInterner) internBytes(b []byte) (StrRef, error) {
	if len(b) == 0 {
		return StrRef{}, nil
	}
	if ref, ok := si.index[string(b)]; ok {
		return ref, nil
	}
	if len(si.buf)+len(b) > math.MaxUint32 {
		return StrRef{}, fmt.Errorf("vexidx: string arena exceeded 4GiB")
	}
	off := uint32(len(si.buf))
	si.buf = append(si.buf, b...)
	s := string(b)
	ref := StrRef{Off: off, Len: uint32(len(b))}
	si.index[s] = ref
	return ref, nil
}

func (si *stringInterner) internString(s string) (StrRef, error) {
	if len(s) == 0 {
		return StrRef{}, nil
	}
	if ref, ok := si.index[s]; ok {
		return ref, nil
	}
	if len(si.buf)+len(s) > math.MaxUint32 {
		return StrRef{}, fmt.Errorf("vexidx: string arena exceeded 4GiB")
	}
	off := uint32(len(si.buf))
	si.buf = append(si.buf, s...)
	ref := StrRef{Off: off, Len: uint32(len(s))}
	si.index[s] = ref
	return ref, nil
}

func (si *stringInterner) getBytes(ref StrRef) []byte {
	if ref.Len == 0 {
		return nil
	}
	return si.buf[ref.Off : ref.Off+ref.Len]
}

type coldWriter struct {
	buf   []byte
	dedup map[string]StrRef
}

func newColdWriter(initCap int) *coldWriter {
	return &coldWriter{
		buf:   make([]byte, 0, initCap),
		dedup: make(map[string]StrRef, 8192),
	}
}

func (cw *coldWriter) appendRaw(b []byte) (StrRef, error) {
	if len(b) == 0 {
		return StrRef{}, nil
	}
	if len(cw.buf)+len(b) > math.MaxUint32 {
		return StrRef{}, fmt.Errorf("vexidx: cold text arena exceeded 4GiB")
	}
	off := uint32(len(cw.buf))
	cw.buf = append(cw.buf, b...)
	return StrRef{Off: off, Len: uint32(len(b))}, nil
}

func (cw *coldWriter) internShort(b []byte) (StrRef, error) {
	if len(b) == 0 {
		return StrRef{}, nil
	}
	if ref, ok := cw.dedup[string(b)]; ok {
		return ref, nil
	}
	ref, err := cw.appendRaw(b)
	if err != nil {
		return StrRef{}, err
	}
	cw.dedup[string(b)] = ref
	return ref, nil
}

type bucketKey struct {
	pkgRef StrRef
	modRef StrRef
}

// Pointer-free intermediate rule structs stored in flat noscan arenas so Go's
// garbage collector never traverses millions of rule nodes during archive ingestion.
type tempFixed struct {
	bucket   bucketKey
	fixedEVR StrRef
	cveID    uint32
	rhsa     StrRef
	cvssCold StrRef
	cpeOff   uint32
	cpeLen   uint32
	archMask uint16
	severity uint8
	flags    uint8
}

type tempUnpatched struct {
	bucket   bucketKey
	cveID    uint32
	cvssCold StrRef
	cpeOff   uint32
	cpeLen   uint32
	archMask uint16
	severity uint8
	remKind  RemediationKind
	flags    uint8
}

type tempUnaffected struct {
	bucket   bucketKey
	cveID    uint32
	cpeOff   uint32
	cpeLen   uint32
	archMask uint16
	flags    uint8
}

type docSpan struct {
	active     bool
	cveOff     uint32
	cveCount   uint32
	fixedOff   uint32
	fixedCount uint32
	unpOff     uint32
	unpCount   uint32
	unaffOff   uint32
	unaffCount uint32
}

type btKey struct {
	bk     bucketKey
	target uint8
}

type fixedPerCPEKey struct {
	bk       bucketKey
	evr      StrRef
	rawCPE   uint32
	rhsa     StrRef
	cvssCold StrRef
	sev      uint8
	flags    uint8
}

type fixedGroupKey struct {
	bk       bucketKey
	evr      StrRef
	archMask uint16
	rhsa     StrRef
	cvssCold StrRef
	sev      uint8
	flags    uint8
}

type unpPerCPEKey struct {
	bk       bucketKey
	rawCPE   uint32
	cvssCold StrRef
	sev      uint8
	remKind  RemediationKind
	flags    uint8
}

type unpGroupKey struct {
	bk       bucketKey
	archMask uint16
	cvssCold StrRef
	sev      uint8
	remKind  RemediationKind
	flags    uint8
}

type unaffPerCPEKey struct {
	bk     bucketKey
	rawCPE uint32
	flags  uint8
}

type unaffGroupKey struct {
	bk       bucketKey
	archMask uint16
	flags    uint8
}

// Builder streams CSAF 2.0 VEX documents (and optional carried-forward entries
// from an existing Index) and serializes a single-file CSR .vexidx binary index.
type Builder struct {
	meta   BuildMetadata
	parser *StreamParser

	hot  *stringInterner
	cold *coldWriter

	rawCPEs   []string
	rawCPEWFN []cpe.WFN
	rawCPEMap map[string]uint32

	// Flat pointer-free noscan arenas for ingested rules.
	cpeArena   []uint32
	cveArena   []CVERecord
	fixedArena []tempFixed
	unpArena   []tempUnpatched
	unaffArena []tempUnaffected

	docs map[string]docSpan

	// Reusable per-CVE scratch maps/slices to avoid per-document map allocations.
	activePkgRefs map[StrRef]struct{}
	posCPEPool    []uint32
	positiveCPEs  map[btKey]StrRef // Off/Len into posCPEPool
	fixedPerCPE   map[fixedPerCPEKey]uint16
	fixedOrder    []fixedPerCPEKey
	fixedGroups   map[fixedGroupKey]int
	unpPerCPE     map[unpPerCPEKey]uint16
	unpOrder      []unpPerCPEKey
	unpGroups     map[unpGroupKey]int
	unaffPerCPE   map[unaffPerCPEKey]uint16
	unaffOrder    []unaffPerCPEKey
	unaffGroups   map[unaffGroupKey]int
	groupCPELists [][]uint32
}

// NewBuilder initializes a streaming .vexidx Builder.
func NewBuilder(meta BuildMetadata) (*Builder, error) {
	if meta.BaseURL == "" {
		meta.BaseURL = DefaultBaseURL
	}
	sp, err := NewStreamParser(ParserConfig{
		BaseURL:              meta.BaseURL,
		IgnoreKernelPackages: meta.IgnoreKernelPackages,
	})
	if err != nil {
		return nil, err
	}
	return &Builder{
		meta:          meta,
		parser:        sp,
		hot:           newStringInterner(2 * 1024 * 1024),
		cold:          newColdWriter(8 * 1024 * 1024),
		rawCPEMap:     make(map[string]uint32, 2048),
		cpeArena:      make([]uint32, 0, 64*1024),
		cveArena:      make([]CVERecord, 0, 16384),
		fixedArena:    make([]tempFixed, 0, 64*1024),
		unpArena:      make([]tempUnpatched, 0, 32*1024),
		unaffArena:    make([]tempUnaffected, 0, 32*1024),
		docs:          make(map[string]docSpan, 16384),
		activePkgRefs: make(map[StrRef]struct{}, 64),
		positiveCPEs:  make(map[btKey]StrRef, 64),
		fixedPerCPE:   make(map[fixedPerCPEKey]uint16, 128),
		fixedGroups:   make(map[fixedGroupKey]int, 64),
		unpPerCPE:     make(map[unpPerCPEKey]uint16, 128),
		unpGroups:     make(map[unpGroupKey]int, 64),
		unaffPerCPE:   make(map[unaffPerCPEKey]uint16, 128),
		unaffGroups:   make(map[unaffGroupKey]int, 64),
	}, nil
}

func (b *Builder) internRawCPE(norm string, wfn cpe.WFN) uint32 {
	if id, ok := b.rawCPEMap[norm]; ok {
		return id
	}
	if wfn == (cpe.WFN{}) {
		parsed, err := cpe.Unbind(norm)
		if err == nil {
			wfn = parsed
			norm = parsed.String()
			if id, ok := b.rawCPEMap[norm]; ok {
				return id
			}
		}
	}
	id := uint32(len(b.rawCPEs))
	b.rawCPEs = append(b.rawCPEs, norm)
	b.rawCPEWFN = append(b.rawCPEWFN, wfn)
	b.rawCPEMap[norm] = id
	return id
}

func (b *Builder) appendCPEArena(list []uint32) (off, length uint32) {
	off = uint32(len(b.cpeArena))
	b.cpeArena = append(b.cpeArena, list...)
	return off, uint32(len(list))
}

func (b *Builder) allocGroupCPEList(initial uint32) int {
	idx := len(b.groupCPELists)
	if idx < cap(b.groupCPELists) {
		b.groupCPELists = b.groupCPELists[:idx+1]
		s := b.groupCPELists[idx][:0]
		b.groupCPELists[idx] = append(s, initial)
		return idx
	}
	b.groupCPELists = append(b.groupCPELists, []uint32{initial})
	return idx
}

// DeleteDocument marks a tracking ID (e.g. "CVE-2024-0001") as deleted.
func (b *Builder) DeleteDocument(docID string) {
	if prev, ok := b.docs[docID]; ok {
		prev.active = false
		b.docs[docID] = prev
	}
}

// AddDocument parses a single CSAF 2.0 VEX JSON document and records its rules,
// replacing any earlier contribution with the same tracking ID.
func (b *Builder) AddDocument(rawJSON []byte) error {
	docID, deleted, vulns, err := b.parser.ParseDocument(rawJSON)
	if err != nil {
		return err
	}
	if docID == "" {
		return nil
	}
	if prev, ok := b.docs[docID]; ok {
		prev.active = false
		b.docs[docID] = prev
	}
	if deleted || len(vulns) == 0 {
		return nil
	}

	span := docSpan{
		active:   true,
		cveOff:   uint32(len(b.cveArena)),
		fixedOff: uint32(len(b.fixedArena)),
		unpOff:   uint32(len(b.unpArena)),
		unaffOff: uint32(len(b.unaffArena)),
	}
	for i := range vulns {
		if err := b.ingestParsedVuln(&vulns[i]); err != nil {
			return err
		}
	}
	span.cveCount = uint32(len(b.cveArena)) - span.cveOff
	span.fixedCount = uint32(len(b.fixedArena)) - span.fixedOff
	span.unpCount = uint32(len(b.unpArena)) - span.unpOff
	span.unaffCount = uint32(len(b.unaffArena)) - span.unaffOff

	if span.fixedCount > 0 || span.unpCount > 0 {
		b.docs[docID] = span
	}
	return nil
}

func (b *Builder) ingestParsedVuln(pv *ParsedVuln) error {
	nameRef, err := b.hot.internString(pv.DocID)
	if err != nil {
		return err
	}
	if nameRef.Len > math.MaxUint16 {
		return fmt.Errorf("vexidx: CVE ID too long: %q", pv.DocID)
	}
	descCold, err := b.cold.appendRaw(pv.Description)
	if err != nil {
		return err
	}
	linksCold, err := b.cold.appendRaw(pv.Links)
	if err != nil {
		return err
	}
	defCVSSCold, err := b.cold.internShort(pv.DefaultCVSS)
	if err != nil {
		return err
	}

	var cveFlags uint8
	var issuedUnix int64
	if pv.Issued.IsZero() {
		cveFlags |= CVEFlagIssuedZero
	} else {
		issuedUnix = pv.Issued.UTC().Unix()
	}

	cveID := uint32(len(b.cveArena))
	b.cveArena = append(b.cveArena, CVERecord{
		NameOff:         nameRef.Off,
		NameLen:         uint16(nameRef.Len),
		DefaultSeverity: uint8(pv.DefaultSev),
		Flags:           cveFlags,
		IssuedUnix:      issuedUnix,
		DescCold:        descCold,
		LinksCold:       linksCold,
		DefaultCVSSCold: defCVSSCold,
	})

	clear(b.activePkgRefs)
	clear(b.positiveCPEs)
	b.posCPEPool = b.posCPEPool[:0]

	// Record positive CPEs per (bucket, targetBit); since lists are small (typically 1-8),
	// pack contiguously when grouping completes.
	posTemp := make(map[btKey][]uint32, 8)
	addPosCPE := func(bk bucketKey, targetMask uint8, rawCPE uint32) {
		for _, bit := range [2]uint8{TargetBinary, TargetSource} {
			if (targetMask & bit) != 0 {
				k := btKey{bk: bk, target: bit}
				if !slices.Contains(posTemp[k], rawCPE) {
					posTemp[k] = append(posTemp[k], rawCPE)
				}
			}
		}
	}

	// Step 1: Fixed items.
	clear(b.fixedPerCPE)
	b.fixedOrder = b.fixedOrder[:0]

	for i := range pv.Fixed {
		it := &pv.Fixed[i]
		pkgRef, err := b.hot.internBytes(it.PkgName)
		if err != nil {
			return err
		}
		modRef, err := b.hot.internBytes(it.ModStream)
		if err != nil {
			return err
		}
		evrRef, err := b.hot.internBytes(it.FixedEVR)
		if err != nil {
			return err
		}
		if evrRef.Len > math.MaxUint16 {
			return fmt.Errorf("vexidx: FixedEVR too long")
		}

		flags := TargetBinary
		var rhsaRef StrRef
		if len(it.RHSAURL) > 0 {
			rhsaBytes := it.RHSAURL
			if bytes.HasPrefix(rhsaBytes, []byte(errataPrefix)) {
				rhsaBytes = rhsaBytes[len(errataPrefix):]
				flags |= RuleFlagRHSAErrataPrefix
			}
			rhsaRef, err = b.hot.internBytes(rhsaBytes)
			if err != nil {
				return err
			}
			if rhsaRef.Len > math.MaxUint16 {
				return fmt.Errorf("vexidx: RHSA URL too long")
			}
		}

		var cvssRef StrRef
		if !bytes.Equal(it.CVSSVec, pv.DefaultCVSS) {
			flags |= RuleFlagHasCustomCVSS
			cvssRef, err = b.cold.internShort(it.CVSSVec)
			if err != nil {
				return err
			}
		}

		rawCPE := b.internRawCPE(it.CPE, it.CPEWFN)
		bk := bucketKey{pkgRef: pkgRef, modRef: modRef}
		b.activePkgRefs[pkgRef] = struct{}{}
		addPosCPE(bk, TargetBinary|TargetSource, rawCPE)
		if len(it.UpstreamName) > 0 {
			upRef, err := b.hot.internBytes(it.UpstreamName)
			if err != nil {
				return err
			}
			b.activePkgRefs[upRef] = struct{}{}
			addPosCPE(bucketKey{pkgRef: upRef, modRef: modRef}, TargetSource, rawCPE)
		}

		k := fixedPerCPEKey{
			bk:       bk,
			evr:      evrRef,
			rawCPE:   rawCPE,
			rhsa:     rhsaRef,
			cvssCold: cvssRef,
			sev:      uint8(it.Severity),
			flags:    flags,
		}
		prevMask, exists := b.fixedPerCPE[k]
		if !exists {
			b.fixedOrder = append(b.fixedOrder, k)
		}
		if it.ArchMask != ArchAny {
			prevMask |= it.ArchMask
		}
		b.fixedPerCPE[k] = prevMask
	}

	clear(b.fixedGroups)
	b.groupCPELists = b.groupCPELists[:0]
	fixedStart := len(b.fixedArena)
	for _, k := range b.fixedOrder {
		specMask := b.fixedPerCPE[k]
		mask := ArchAny
		if specMask != 0 {
			mask = specMask
		}
		gk := fixedGroupKey{
			bk:       k.bk,
			evr:      k.evr,
			archMask: mask,
			rhsa:     k.rhsa,
			cvssCold: k.cvssCold,
			sev:      k.sev,
			flags:    k.flags,
		}
		if listIdx, exists := b.fixedGroups[gk]; exists {
			b.groupCPELists[listIdx] = appendUniqueU32(b.groupCPELists[listIdx], k.rawCPE)
		} else {
			listIdx := b.allocGroupCPEList(k.rawCPE)
			b.fixedGroups[gk] = listIdx
			b.fixedArena = append(b.fixedArena, tempFixed{
				bucket:   k.bk,
				fixedEVR: k.evr,
				cveID:    cveID,
				rhsa:     k.rhsa,
				cvssCold: k.cvssCold,
				cpeOff:   uint32(listIdx), // patched below
				archMask: mask,
				severity: k.sev,
				flags:    k.flags,
			})
		}
	}
	for i := fixedStart; i < len(b.fixedArena); i++ {
		listIdx := b.fixedArena[i].cpeOff
		off, n := b.appendCPEArena(b.groupCPELists[listIdx])
		b.fixedArena[i].cpeOff = off
		b.fixedArena[i].cpeLen = n
	}

	// Step 2: Unpatched items.
	clear(b.unpPerCPE)
	b.unpOrder = b.unpOrder[:0]

	for i := range pv.Unpatched {
		it := &pv.Unpatched[i]
		pkgRef, err := b.hot.internBytes(it.PkgName)
		if err != nil {
			return err
		}
		modRef, err := b.hot.internBytes(it.ModStream)
		if err != nil {
			return err
		}
		flags := it.Target & TargetMask
		var cvssRef StrRef
		if !bytes.Equal(it.CVSSVec, pv.DefaultCVSS) {
			flags |= RuleFlagHasCustomCVSS
			cvssRef, err = b.cold.internShort(it.CVSSVec)
			if err != nil {
				return err
			}
		}

		rawCPE := b.internRawCPE(it.CPE, it.CPEWFN)
		bk := bucketKey{pkgRef: pkgRef, modRef: modRef}
		b.activePkgRefs[pkgRef] = struct{}{}
		addPosCPE(bk, it.Target&TargetMask, rawCPE)

		k := unpPerCPEKey{
			bk:       bk,
			rawCPE:   rawCPE,
			cvssCold: cvssRef,
			sev:      uint8(it.Severity),
			remKind:  it.RemediationKind,
			flags:    flags,
		}
		prevMask, exists := b.unpPerCPE[k]
		if !exists {
			b.unpOrder = append(b.unpOrder, k)
		}
		if it.ArchMask != ArchAny {
			prevMask |= it.ArchMask
		}
		b.unpPerCPE[k] = prevMask
	}

	clear(b.unpGroups)
	b.groupCPELists = b.groupCPELists[:0]
	unpStart := len(b.unpArena)
	for _, k := range b.unpOrder {
		specMask := b.unpPerCPE[k]
		mask := ArchAny
		if specMask != 0 {
			mask = specMask
		}
		gk := unpGroupKey{
			bk:       k.bk,
			archMask: mask,
			cvssCold: k.cvssCold,
			sev:      k.sev,
			remKind:  k.remKind,
			flags:    k.flags,
		}
		if listIdx, exists := b.unpGroups[gk]; exists {
			b.groupCPELists[listIdx] = appendUniqueU32(b.groupCPELists[listIdx], k.rawCPE)
		} else {
			listIdx := b.allocGroupCPEList(k.rawCPE)
			b.unpGroups[gk] = listIdx
			b.unpArena = append(b.unpArena, tempUnpatched{
				bucket:   k.bk,
				cveID:    cveID,
				cvssCold: k.cvssCold,
				cpeOff:   uint32(listIdx),
				archMask: mask,
				severity: k.sev,
				remKind:  k.remKind,
				flags:    k.flags,
			})
		}
	}
	for i := unpStart; i < len(b.unpArena); i++ {
		listIdx := b.unpArena[i].cpeOff
		off, n := b.appendCPEArena(b.groupCPELists[listIdx])
		b.unpArena[i].cpeOff = off
		b.unpArena[i].cpeLen = n
	}

	// Step 3: Unaffected items with standalone pruning + umbrella-CPE conflict guard.
	if len(pv.Unaffected) > 0 {
		clear(b.unaffPerCPE)
		b.unaffOrder = b.unaffOrder[:0]

		for i := range pv.Unaffected {
			it := &pv.Unaffected[i]
			pkgKnown := false
			if pkgRef, ok := b.hot.index[string(it.PkgName)]; ok {
				if _, active := b.activePkgRefs[pkgRef]; active {
					pkgKnown = true
				}
			}
			if !pkgKnown && len(it.UpstreamName) > 0 {
				if upRef, ok := b.hot.index[string(it.UpstreamName)]; ok {
					if _, active := b.activePkgRefs[upRef]; active {
						pkgKnown = true
					}
				}
			}
			if !pkgKnown {
				continue
			}

			pkgRef, err := b.hot.internBytes(it.PkgName)
			if err != nil {
				return err
			}
			modRef, err := b.hot.internBytes(it.ModStream)
			if err != nil {
				return err
			}
			bk := bucketKey{pkgRef: pkgRef, modRef: modRef}
			rawCPE := b.internRawCPE(it.CPE, it.CPEWFN)

			effTarget := uint8(0)
			unaffWFN := b.rawCPEWFN[rawCPE]
			for _, bit := range [2]uint8{TargetBinary, TargetSource} {
				if (it.Target & bit) == 0 {
					continue
				}
				conflicts := false
				for _, posCPE := range posTemp[btKey{bk: bk, target: bit}] {
					if posCPE == rawCPE || rhel.IsCPESubstringMatch(b.rawCPEWFN[posCPE], unaffWFN) {
						conflicts = true
						break
					}
				}
				if !conflicts {
					effTarget |= bit
				}
			}
			if effTarget == 0 {
				continue
			}

			k := unaffPerCPEKey{
				bk:     bk,
				rawCPE: rawCPE,
				flags:  effTarget,
			}
			prevMask, exists := b.unaffPerCPE[k]
			if !exists {
				b.unaffOrder = append(b.unaffOrder, k)
			}
			if it.ArchMask != ArchAny {
				prevMask |= it.ArchMask
			}
			b.unaffPerCPE[k] = prevMask
		}

		clear(b.unaffGroups)
		b.groupCPELists = b.groupCPELists[:0]
		unaffStart := len(b.unaffArena)
		for _, k := range b.unaffOrder {
			specMask := b.unaffPerCPE[k]
			mask := ArchAny
			if specMask != 0 {
				mask = specMask
			}
			gk := unaffGroupKey{
				bk:       k.bk,
				archMask: mask,
				flags:    k.flags,
			}
			if listIdx, exists := b.unaffGroups[gk]; exists {
				b.groupCPELists[listIdx] = appendUniqueU32(b.groupCPELists[listIdx], k.rawCPE)
			} else {
				listIdx := b.allocGroupCPEList(k.rawCPE)
				b.unaffGroups[gk] = listIdx
				b.unaffArena = append(b.unaffArena, tempUnaffected{
					bucket:   k.bk,
					cveID:    cveID,
					cpeOff:   uint32(listIdx),
					archMask: mask,
					flags:    k.flags,
				})
			}
		}
		for i := unaffStart; i < len(b.unaffArena); i++ {
			listIdx := b.unaffArena[i].cpeOff
			off, n := b.appendCPEArena(b.groupCPELists[listIdx])
			b.unaffArena[i].cpeOff = off
			b.unaffArena[i].cpeLen = n
		}
	}

	return nil
}

// ImportFromIndex carries forward all rules from an existing mmap'd Index whose
// CVE document IDs are NOT in skipDocIDs. Used for copy-on-write incremental updates.
func (b *Builder) ImportFromIndex(old *Index, skipDocIDs map[string]bool) error {
	oldCPEToRaw := make([]uint32, len(old.cpes))
	for i, ce := range old.cpes {
		s := old.hotString(ce.CPE)
		oldCPEToRaw[i] = b.internRawCPE(s, cpe.WFN{})
	}

	keepOldCVE := make([]bool, len(old.cves))
	newCVEByOld := make([]uint32, len(old.cves))
	cveNames := make([]string, len(old.cves))

	for oldID, rec := range old.cves {
		cveName := old.hotStringShort(rec.NameOff, rec.NameLen)
		cveNames[oldID] = cveName
		if skipDocIDs[cveName] {
			continue
		}
		if prev, exists := b.docs[cveName]; exists && prev.active {
			continue
		}
		nameRef, err := b.hot.internString(cveName)
		if err != nil {
			return err
		}
		descCold, err := b.cold.appendRaw(old.coldBytes(rec.DescCold))
		if err != nil {
			return err
		}
		linksCold, err := b.cold.appendRaw(old.coldBytes(rec.LinksCold))
		if err != nil {
			return err
		}
		defCVSSCold, err := b.cold.internShort(old.coldBytes(rec.DefaultCVSSCold))
		if err != nil {
			return err
		}
		newID := uint32(len(b.cveArena))
		b.cveArena = append(b.cveArena, CVERecord{
			NameOff:         nameRef.Off,
			NameLen:         uint16(nameRef.Len),
			DefaultSeverity: rec.DefaultSeverity,
			Flags:           rec.Flags,
			IssuedUnix:      rec.IssuedUnix,
			DescCold:        descCold,
			LinksCold:       linksCold,
			DefaultCVSSCold: defCVSSCold,
		})
		keepOldCVE[oldID] = true
		newCVEByOld[oldID] = newID
	}

	// Group carried-forward rules by oldCVEID so each kept CVE forms a clean docSpan.
	fixedByOld := make([][]tempFixed, len(old.cves))
	unpByOld := make([][]tempUnpatched, len(old.cves))
	unaffByOld := make([][]tempUnaffected, len(old.cves))

	var cpeScratch []uint32
	expandToArena := func(ref uint32) (uint32, uint32) {
		cpeScratch = cpeScratch[:0]
		old.expandCPESet(ref, func(oldCPEID uint32) {
			cpeScratch = append(cpeScratch, oldCPEToRaw[oldCPEID])
		})
		return b.appendCPEArena(cpeScratch)
	}

	for bi := range old.buckets {
		ob := &old.buckets[bi]
		var bk bucketKey
		var bkInit bool
		ensureBK := func() error {
			if bkInit {
				return nil
			}
			pRef, err := b.hot.internBytes(old.hotBytes(ob.PkgName))
			if err != nil {
				return err
			}
			mRef, err := b.hot.internBytes(old.hotBytes(ob.ModuleStream))
			if err != nil {
				return err
			}
			bk = bucketKey{pkgRef: pRef, modRef: mRef}
			bkInit = true
			return nil
		}

		for _, fr := range old.fixed[ob.FixedOff : ob.FixedOff+ob.FixedCount] {
			if !keepOldCVE[fr.CVEID] {
				continue
			}
			if err := ensureBK(); err != nil {
				return err
			}
			evrRef, err := b.hot.internBytes(old.hotBytesShort(fr.FixedEVROff, fr.FixedEVRLen))
			if err != nil {
				return err
			}
			rhsaRef, err := b.hot.internBytes(old.hotBytesShort(fr.RHSAOff, fr.RHSALen))
			if err != nil {
				return err
			}
			var cvssRef StrRef
			if (fr.Flags & RuleFlagHasCustomCVSS) != 0 {
				cvssRef, err = b.cold.internShort(old.coldBytes(StrRef{Off: fr.CVSSColdOff, Len: fr.CVSSColdLen}))
				if err != nil {
					return err
				}
			}
			cOff, cLen := expandToArena(fr.CPESetRef)
			fixedByOld[fr.CVEID] = append(fixedByOld[fr.CVEID], tempFixed{
				bucket:   bk,
				fixedEVR: evrRef,
				cveID:    newCVEByOld[fr.CVEID],
				rhsa:     rhsaRef,
				cvssCold: cvssRef,
				cpeOff:   cOff,
				cpeLen:   cLen,
				archMask: fr.ArchMask,
				severity: fr.Severity,
				flags:    fr.Flags,
			})
		}

		for _, ur := range old.unpatched[ob.UnpatchedOff : ob.UnpatchedOff+ob.UnpatchedCount] {
			if !keepOldCVE[ur.CVEID] {
				continue
			}
			if err := ensureBK(); err != nil {
				return err
			}
			var cvssRef StrRef
			var err error
			if (ur.Flags & RuleFlagHasCustomCVSS) != 0 {
				cvssRef, err = b.cold.internShort(old.coldBytes(StrRef{Off: ur.CVSSColdOff, Len: ur.CVSSColdLen}))
				if err != nil {
					return err
				}
			}
			cOff, cLen := expandToArena(ur.CPESetRef)
			unpByOld[ur.CVEID] = append(unpByOld[ur.CVEID], tempUnpatched{
				bucket:   bk,
				cveID:    newCVEByOld[ur.CVEID],
				cvssCold: cvssRef,
				cpeOff:   cOff,
				cpeLen:   cLen,
				archMask: ur.ArchMask,
				severity: ur.Severity,
				remKind:  RemediationKind(ur.RemediationKind),
				flags:    ur.Flags,
			})
		}

		for _, nr := range old.unaffect[ob.UnaffectedOff : ob.UnaffectedOff+ob.UnaffectedCount] {
			if !keepOldCVE[nr.CVEID] {
				continue
			}
			if err := ensureBK(); err != nil {
				return err
			}
			cOff, cLen := expandToArena(nr.CPESetRef)
			unaffByOld[nr.CVEID] = append(unaffByOld[nr.CVEID], tempUnaffected{
				bucket:   bk,
				cveID:    newCVEByOld[nr.CVEID],
				cpeOff:   cOff,
				cpeLen:   cLen,
				archMask: nr.ArchMask,
				flags:    nr.Flags,
			})
		}
	}

	for oldID := range old.cves {
		if !keepOldCVE[oldID] {
			continue
		}
		fOff := uint32(len(b.fixedArena))
		b.fixedArena = append(b.fixedArena, fixedByOld[oldID]...)
		uOff := uint32(len(b.unpArena))
		b.unpArena = append(b.unpArena, unpByOld[oldID]...)
		nOff := uint32(len(b.unaffArena))
		b.unaffArena = append(b.unaffArena, unaffByOld[oldID]...)

		b.docs[cveNames[oldID]] = docSpan{
			active:     true,
			cveOff:     newCVEByOld[oldID],
			cveCount:   1,
			fixedOff:   fOff,
			fixedCount: uint32(len(fixedByOld[oldID])),
			unpOff:     uOff,
			unpCount:   uint32(len(unpByOld[oldID])),
			unaffOff:   nOff,
			unaffCount: uint32(len(unaffByOld[oldID])),
		}
	}

	return nil
}

// WriteFile compiles all active rules into CSR arrays, writes to outPath+".tmp",
// fsyncs, and atomically renames over outPath.
func (b *Builder) WriteFile(outPath string) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}

	docIDs := make([]string, 0, len(b.docs))
	for id, sp := range b.docs {
		if sp.active && (sp.fixedCount > 0 || sp.unpCount > 0) {
			docIDs = append(docIDs, id)
		}
	}
	slices.Sort(docIDs)

	// 1. Compact CVE IDs densely [0..N_cve) and collect active raw CPEs.
	cveRemap := make([]uint32, len(b.cveArena))
	cveTable := make([]CVERecord, 0, len(docIDs))
	usedRawCPE := make([]bool, len(b.rawCPEs))

	markSpanCPEs := func(off, count uint32) {
		for _, r := range b.cpeArena[off : off+count] {
			usedRawCPE[r] = true
		}
	}

	for _, id := range docIDs {
		sp := b.docs[id]
		for c := uint32(0); c < sp.cveCount; c++ {
			oldTmpID := sp.cveOff + c
			cveRemap[oldTmpID] = uint32(len(cveTable))
			cveTable = append(cveTable, b.cveArena[oldTmpID])
		}
		for _, tf := range b.fixedArena[sp.fixedOff : sp.fixedOff+sp.fixedCount] {
			markSpanCPEs(tf.cpeOff, tf.cpeLen)
		}
		for _, tu := range b.unpArena[sp.unpOff : sp.unpOff+sp.unpCount] {
			markSpanCPEs(tu.cpeOff, tu.cpeLen)
		}
		for _, tn := range b.unaffArena[sp.unaffOff : sp.unaffOff+sp.unaffCount] {
			markSpanCPEs(tn.cpeOff, tn.cpeLen)
		}
	}

	// 2. Build sorted CPETable & rawCPE -> sorted CPE_ID mapping.
	var activeRawIDs []uint32
	for r, used := range usedRawCPE {
		if used {
			activeRawIDs = append(activeRawIDs, uint32(r))
		}
	}
	slices.SortFunc(activeRawIDs, func(a, c uint32) int {
		return strings.Compare(b.rawCPEs[a], b.rawCPEs[c])
	})

	rawToSortedCPE := make([]uint32, len(b.rawCPEs))
	cpeTable := make([]CPEEntry, len(activeRawIDs))
	for sortedID, rawID := range activeRawIDs {
		if sortedID >= int(CPESetPooledBit) {
			return fmt.Errorf("vexidx: CPE count %d exceeds 31-bit inline limit", sortedID)
		}
		ref, err := b.hot.internString(b.rawCPEs[rawID])
		if err != nil {
			return err
		}
		cpeTable[sortedID] = CPEEntry{CPE: ref}
		rawToSortedCPE[rawID] = uint32(sortedID)
	}

	wordsPerMask := uint32((len(cpeTable) + 63) / 64)
	var maskPool []uint64
	maskDedup := make(map[string]uint32, 4096)
	var scratchWords []uint64
	if wordsPerMask > 0 {
		scratchWords = make([]uint64, wordsPerMask)
	}

	encodeCPESet := func(off, count uint32) (uint32, error) {
		rawIndices := b.cpeArena[off : off+count]
		if len(rawIndices) == 1 {
			return rawToSortedCPE[rawIndices[0]], nil
		}
		clear(scratchWords)
		uniqueCount := 0
		var singleID uint32
		for _, r := range rawIndices {
			cid := rawToSortedCPE[r]
			w := cid / 64
			bit := uint64(1) << (cid % 64)
			if (scratchWords[w] & bit) == 0 {
				scratchWords[w] |= bit
				singleID = cid
				uniqueCount++
			}
		}
		if uniqueCount == 1 {
			return singleID, nil
		}
		keyBytes := unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(scratchWords))), len(scratchWords)*8)
		if poolIdx, ok := maskDedup[string(keyBytes)]; ok {
			return CPESetPooledBit | poolIdx, nil
		}
		poolIdx := uint32(len(maskPool)) / wordsPerMask
		if poolIdx >= CPESetPooledBit {
			return 0, fmt.Errorf("vexidx: CPEMaskPool exceeded 2^31 sets")
		}
		maskDedup[string(keyBytes)] = poolIdx
		maskPool = append(maskPool, scratchWords...)
		return CPESetPooledBit | poolIdx, nil
	}

	// 3. Two-pass CSR construction (count per bucket, then fill exact CSR slices!)
	// to avoid thousands of per-bucket slice growth allocations.
	type bucketCounts struct {
		fixedCount uint32
		unpCount   uint32
		unaffCount uint32
	}
	bCounts := make(map[bucketKey]bucketCounts, 4096)
	var totalFixed, totalUnp, totalUnaff uint32

	for _, id := range docIDs {
		sp := b.docs[id]
		for _, tf := range b.fixedArena[sp.fixedOff : sp.fixedOff+sp.fixedCount] {
			bc := bCounts[tf.bucket]
			bc.fixedCount++
			bCounts[tf.bucket] = bc
			totalFixed++
		}
		for _, tu := range b.unpArena[sp.unpOff : sp.unpOff+sp.unpCount] {
			bc := bCounts[tu.bucket]
			bc.unpCount++
			bCounts[tu.bucket] = bc
			totalUnp++
		}
		for _, tn := range b.unaffArena[sp.unaffOff : sp.unaffOff+sp.unaffCount] {
			bc := bCounts[tn.bucket]
			bc.unaffCount++
			bCounts[tn.bucket] = bc
			totalUnaff++
		}
	}

	sortedKeys := make([]bucketKey, 0, len(bCounts))
	for k := range bCounts {
		sortedKeys = append(sortedKeys, k)
	}
	slices.SortFunc(sortedKeys, func(a, c bucketKey) int {
		if d := bytes.Compare(b.hot.getBytes(a.pkgRef), b.hot.getBytes(c.pkgRef)); d != 0 {
			return d
		}
		return bytes.Compare(b.hot.getBytes(a.modRef), b.hot.getBytes(c.modRef))
	})

	buckets := make([]PkgBucket, len(sortedKeys))
	bucketIdxByKey := make(map[bucketKey]uint32, len(sortedKeys))
	fixedCursor := make([]uint32, len(sortedKeys))
	unpCursor := make([]uint32, len(sortedKeys))
	unaffCursor := make([]uint32, len(sortedKeys))

	var fOff, uOff, nOff uint32
	for i, k := range sortedKeys {
		bc := bCounts[k]
		bucketIdxByKey[k] = uint32(i)
		buckets[i] = PkgBucket{
			PkgName:         k.pkgRef,
			ModuleStream:    k.modRef,
			FixedOff:        fOff,
			FixedCount:      bc.fixedCount,
			UnpatchedOff:    uOff,
			UnpatchedCount:  bc.unpCount,
			UnaffectedOff:   nOff,
			UnaffectedCount: bc.unaffCount,
		}
		fixedCursor[i] = fOff
		unpCursor[i] = uOff
		unaffCursor[i] = nOff
		fOff += bc.fixedCount
		uOff += bc.unpCount
		nOff += bc.unaffCount
	}

	fixedCSR := make([]FixedRule, totalFixed)
	unpCSR := make([]UnpatchedRule, totalUnp)
	unaffCSR := make([]UnaffectedRule, totalUnaff)

	for _, id := range docIDs {
		sp := b.docs[id]
		for _, tf := range b.fixedArena[sp.fixedOff : sp.fixedOff+sp.fixedCount] {
			cpeRef, err := encodeCPESet(tf.cpeOff, tf.cpeLen)
			if err != nil {
				return err
			}
			bi := bucketIdxByKey[tf.bucket]
			pos := fixedCursor[bi]
			fixedCursor[bi]++
			fixedCSR[pos] = FixedRule{
				FixedEVROff: tf.fixedEVR.Off,
				FixedEVRLen: uint16(tf.fixedEVR.Len),
				ArchMask:    tf.archMask,
				CVEID:       cveRemap[tf.cveID],
				CPESetRef:   cpeRef,
				RHSAOff:     tf.rhsa.Off,
				RHSALen:     uint16(tf.rhsa.Len),
				Severity:    tf.severity,
				Flags:       tf.flags,
				CVSSColdOff: tf.cvssCold.Off,
				CVSSColdLen: tf.cvssCold.Len,
			}
		}
		for _, tu := range b.unpArena[sp.unpOff : sp.unpOff+sp.unpCount] {
			cpeRef, err := encodeCPESet(tu.cpeOff, tu.cpeLen)
			if err != nil {
				return err
			}
			bi := bucketIdxByKey[tu.bucket]
			pos := unpCursor[bi]
			unpCursor[bi]++
			unpCSR[pos] = UnpatchedRule{
				CVEID:           cveRemap[tu.cveID],
				CPESetRef:       cpeRef,
				ArchMask:        tu.archMask,
				Severity:        tu.severity,
				RemediationKind: uint8(tu.remKind),
				Flags:           tu.flags,
				CVSSColdOff:     tu.cvssCold.Off,
				CVSSColdLen:     tu.cvssCold.Len,
			}
		}
		for _, tn := range b.unaffArena[sp.unaffOff : sp.unaffOff+sp.unaffCount] {
			cpeRef, err := encodeCPESet(tn.cpeOff, tn.cpeLen)
			if err != nil {
				return err
			}
			bi := bucketIdxByKey[tn.bucket]
			pos := unaffCursor[bi]
			unaffCursor[bi]++
			unaffCSR[pos] = UnaffectedRule{
				CVEID:     cveRemap[tn.cveID],
				CPESetRef: cpeRef,
				ArchMask:  tn.archMask,
				Flags:     tn.flags,
			}
		}
	}

	// 4. Sort each bucket's CSR sub-slices in-place!
	for i := range buckets {
		bk := &buckets[i]
		if bk.FixedCount > 1 {
			slices.SortFunc(fixedCSR[bk.FixedOff:bk.FixedOff+bk.FixedCount], func(x, y FixedRule) int {
				bx := b.hot.buf[x.FixedEVROff : x.FixedEVROff+uint32(x.FixedEVRLen)]
				by := b.hot.buf[y.FixedEVROff : y.FixedEVROff+uint32(y.FixedEVRLen)]
				if c := CompareEVR(bx, by); c != 0 {
					return c
				}
				if c := cmp.Compare(x.CVEID, y.CVEID); c != 0 {
					return c
				}
				return cmp.Compare(x.CPESetRef, y.CPESetRef)
			})
		}
		if bk.UnpatchedCount > 1 {
			slices.SortFunc(unpCSR[bk.UnpatchedOff:bk.UnpatchedOff+bk.UnpatchedCount], func(x, y UnpatchedRule) int {
				if c := cmp.Compare(x.CVEID, y.CVEID); c != 0 {
					return c
				}
				return cmp.Compare(x.CPESetRef, y.CPESetRef)
			})
		}
		if bk.UnaffectedCount > 1 {
			slices.SortFunc(unaffCSR[bk.UnaffectedOff:bk.UnaffectedOff+bk.UnaffectedCount], func(x, y UnaffectedRule) int {
				if c := cmp.Compare(x.CVEID, y.CVEID); c != 0 {
					return c
				}
				return cmp.Compare(x.CPESetRef, y.CPESetRef)
			})
		}
	}

	// 5. Build open-addressed power-of-2 FNV-1a package hash table (load factor <= 0.5).
	hashCap := uint32(16)
	for hashCap < uint32(len(buckets))*2 {
		hashCap <<= 1
	}
	hashSlots := make([]PkgHashSlot, hashCap)
	for i := range hashSlots {
		hashSlots[i].BucketIdx = EmptyHashSlot
	}
	hashMask := uint64(hashCap - 1)
	for bi := range buckets {
		pBytes := b.hot.getBytes(buckets[bi].PkgName)
		mBytes := b.hot.getBytes(buckets[bi].ModuleStream)
		h := HashPkgKeyBytes(pBytes, mBytes)
		slot := h & hashMask
		for hashSlots[slot].BucketIdx != EmptyHashSlot {
			slot = (slot + 1) & hashMask
		}
		hashSlots[slot] = PkgHashSlot{
			Hash:      h,
			BucketIdx: uint32(bi),
		}
	}

	// 6. Store feed metadata strings in ColdTextArena.
	changesETagRef, err := b.cold.appendRaw([]byte(b.meta.ChangesETag))
	if err != nil {
		return err
	}
	deletionsETagRef, err := b.cold.appendRaw([]byte(b.meta.DeletionsETag))
	if err != nil {
		return err
	}
	baseURLRef, err := b.cold.appendRaw([]byte(b.meta.BaseURL))
	if err != nil {
		return err
	}

	// 7. Compute 64-byte aligned section layout (hot sections first, ColdTextArena last).
	var hdr FileHeader
	hdr.Magic = MagicBytes
	hdr.FormatVersion = FormatVersion
	hdr.EndianSentinel = EndianSentinelNative
	if b.meta.IgnoreKernelPackages {
		hdr.Flags |= HeaderFlagIgnoreKernel
	}
	hdr.WordsPerCPEMask = wordsPerMask
	hdr.HashTableMask = hashMask
	if !b.meta.FeedTimestamp.IsZero() {
		hdr.FeedTimestampUnix = b.meta.FeedTimestamp.UTC().Unix()
	}
	hdr.CreatedUnix = time.Now().UTC().Unix()
	hdr.ChangesETagCold = changesETagRef
	hdr.DeletionsETagCold = deletionsETagRef
	hdr.BaseURLCold = baseURLRef

	rawSections := [NumSections]struct {
		bytes  []byte
		count  uint32
		stride uint32
	}{
		SecCPETable:        asRawSection(cpeTable),
		SecCPEMaskPool:     asRawSection(maskPool),
		SecPkgHash:         asRawSection(hashSlots),
		SecPkgBuckets:      asRawSection(buckets),
		SecFixedRules:      asRawSection(fixedCSR),
		SecUnpatchedRules:  asRawSection(unpCSR),
		SecUnaffectedRules: asRawSection(unaffCSR),
		SecCVETable:        asRawSection(cveTable),
		SecHotStrings:      {bytes: b.hot.buf, count: uint32(len(b.hot.buf)), stride: 1},
		SecColdText:        {bytes: b.cold.buf, count: uint32(len(b.cold.buf)), stride: 1},
	}

	curOff := uint64(HeaderSize)
	for i := 0; i < NumSections; i++ {
		curOff = AlignUp64(curOff)
		secLen := uint64(len(rawSections[i].bytes))
		hdr.Sections[i] = SectionMeta{
			Offset: curOff,
			Length: secLen,
			Count:  rawSections[i].count,
			Stride: rawSections[i].stride,
		}
		curOff += secLen
	}
	hdr.FileSize = AlignUp64(curOff)

	// 8. Write atomically via outPath+".tmp", streaming SHA-256 over payload [HeaderSize..FileSize),
	// then write Header at offset 0, fsync, and os.Rename.
	tmpPath := outPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	success := false
	defer func() {
		if !success {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	bw := bufio.NewWriterSize(f, 256*1024)
	var zeroPad [SectionAlign]byte

	for written := 0; written < HeaderSize; written += SectionAlign {
		if _, err := bw.Write(zeroPad[:]); err != nil {
			return err
		}
	}

	hasher := sha256.New()
	payloadWriter := io.MultiWriter(bw, hasher)
	pos := uint64(HeaderSize)

	writeZeros := func(w io.Writer, n uint64) error {
		for n > 0 {
			chunk := n
			if chunk > SectionAlign {
				chunk = SectionAlign
			}
			if _, err := w.Write(zeroPad[:chunk]); err != nil {
				return err
			}
			n -= chunk
		}
		return nil
	}

	for i := 0; i < NumSections; i++ {
		sec := hdr.Sections[i]
		if sec.Offset > pos {
			if err := writeZeros(payloadWriter, sec.Offset-pos); err != nil {
				return err
			}
			pos = sec.Offset
		}
		if len(rawSections[i].bytes) > 0 {
			if _, err := payloadWriter.Write(rawSections[i].bytes); err != nil {
				return err
			}
			pos += uint64(len(rawSections[i].bytes))
		}
	}
	if hdr.FileSize > pos {
		if err := writeZeros(payloadWriter, hdr.FileSize-pos); err != nil {
			return err
		}
	}

	if err := bw.Flush(); err != nil {
		return err
	}

	copyWithHash(&hdr.PayloadSHA256, hasher)

	hdrBytes := unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), HeaderSize)
	if _, err := f.WriteAt(hdrBytes, 0); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return err
	}
	success = true
	return nil
}

func copyWithHash(dst *[32]byte, h hash.Hash) {
	sum := h.Sum(nil)
	copy(dst[:], sum)
}

func asRawSection[T any](s []T) struct {
	bytes  []byte
	count  uint32
	stride uint32
} {
	stride := uint32(unsafe.Sizeof(*new(T)))
	if len(s) == 0 {
		return struct {
			bytes  []byte
			count  uint32
			stride uint32
		}{bytes: nil, count: 0, stride: stride}
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(s))), len(s)*int(stride))
	return struct {
		bytes  []byte
		count  uint32
		stride uint32
	}{bytes: raw, count: uint32(len(s)), stride: stride}
}

func appendUniqueU32(s []uint32, v uint32) []uint32 {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}
