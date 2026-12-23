package vexidx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/quay/claircore"
	"github.com/quay/claircore/toolkit/types/cpe"
	"github.com/quay/claircore/toolkit/types/cvss"
)

const (
	DefaultBaseURL = "https://security.access.redhat.com/data/csaf/v2/vex-feed/"
	errataPrefix   = "https://access.redhat.com/errata/"
)

var allowedKernelPackages = []string{
	"kernel",
	"kernel-core",
	"kernel-modules",
	"kernel-modules-core",
	"kernel-modules-extra",
	"kernel-uki-virt",
	"kernel-uki-virt-addons",
	"kernel-rt",
	"kernel-rt-core",
	"kernel-rt-kvm",
	"kernel-rt-modules",
	"kernel-rt-modules-core",
	"kernel-rt-modules-extra",
	"kernel-64k",
	"kernel-64k-core",
	"kernel-64k-modules",
	"kernel-64k-modules-core",
	"kernel-64k-modules-extra",
	"kernel-rt-64k",
	"kernel-rt-64k-core",
	"kernel-rt-64k-kvm",
	"kernel-rt-64k-modules",
	"kernel-rt-64k-modules-core",
	"kernel-rt-64k-modules-extra",
}

func checkKernelPackage(name []byte, ignoreKernel bool) bool {
	if !bytes.HasPrefix(name, []byte("kernel")) {
		return true
	}
	if ignoreKernel {
		return false
	}
	for _, allowed := range allowedKernelPackages {
		if len(name) == len(allowed) && string(name) == allowed {
			return true
		}
	}
	return false
}

func normalizeThreatSeverity(details []byte) claircore.Severity {
	switch {
	case asciiEqualFold(details, "low"):
		return claircore.Low
	case asciiEqualFold(details, "moderate"):
		return claircore.Medium
	case asciiEqualFold(details, "important"):
		return claircore.High
	case asciiEqualFold(details, "critical"):
		return claircore.Critical
	default:
		return claircore.Unknown
	}
}

func asciiEqualFold(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// genHashMap is a zero-allocation, generation-indexed open-addressed hash table
// mapping []byte keys (backed by the current document buffer) to uint32 values.
type genHashSlot struct {
	gen  uint32
	val  uint32
	hash uint64
}

type genHashMap struct {
	slots []genHashSlot
	keys  [][]byte
	gen   uint32
	count int
}

func (m *genHashMap) reset() {
	if m.slots == nil {
		m.slots = make([]genHashSlot, 1024)
		m.keys = make([][]byte, 1024)
	}
	m.gen++
	if m.gen == 0 {
		clear(m.slots)
		m.gen = 1
	}
	m.count = 0
}

func (m *genHashMap) grow() {
	newCap := len(m.slots) * 2
	oldSlots := m.slots
	oldKeys := m.keys
	oldGen := m.gen

	m.slots = make([]genHashSlot, newCap)
	m.keys = make([][]byte, newCap)
	m.gen = 1
	mask := uint64(newCap - 1)

	for i := range oldSlots {
		if oldSlots[i].gen != oldGen {
			continue
		}
		h := oldSlots[i].hash
		pos := h & mask
		for m.slots[pos].gen == 1 {
			pos = (pos + 1) & mask
		}
		m.slots[pos] = genHashSlot{gen: 1, val: oldSlots[i].val, hash: h}
		m.keys[pos] = oldKeys[i]
	}
}

func hashBytes64(b []byte) uint64 {
	var h uint64 = fnvOffset64
	for _, c := range b {
		h ^= uint64(c)
		h *= fnvPrime64
	}
	if h == 0 {
		return 1
	}
	return h
}

func (m *genHashMap) put(key []byte, val uint32) {
	if (m.count+1)*2 > len(m.slots) {
		m.grow()
	}
	h := hashBytes64(key)
	mask := uint64(len(m.slots) - 1)
	pos := h & mask
	for {
		s := &m.slots[pos]
		if s.gen != m.gen {
			*s = genHashSlot{gen: m.gen, val: val, hash: h}
			m.keys[pos] = key
			m.count++
			return
		}
		if s.hash == h && bytes.Equal(m.keys[pos], key) {
			s.val = val
			return
		}
		pos = (pos + 1) & mask
	}
}

func (m *genHashMap) putIfAbsent(key []byte, val uint32) {
	if (m.count+1)*2 > len(m.slots) {
		m.grow()
	}
	h := hashBytes64(key)
	mask := uint64(len(m.slots) - 1)
	pos := h & mask
	for {
		s := &m.slots[pos]
		if s.gen != m.gen {
			*s = genHashSlot{gen: m.gen, val: val, hash: h}
			m.keys[pos] = key
			m.count++
			return
		}
		if s.hash == h && bytes.Equal(m.keys[pos], key) {
			return
		}
		pos = (pos + 1) & mask
	}
}

func (m *genHashMap) get(key []byte) (uint32, bool) {
	if m.count == 0 {
		return 0, false
	}
	h := hashBytes64(key)
	mask := uint64(len(m.slots) - 1)
	pos := h & mask
	for {
		s := &m.slots[pos]
		if s.gen != m.gen {
			return 0, false
		}
		if s.hash == h && bytes.Equal(m.keys[pos], key) {
			return s.val, true
		}
		pos = (pos + 1) & mask
	}
}

type rawProduct struct {
	id   []byte
	cpe  []byte
	purl []byte
}

type rawRel struct {
	id        []byte
	prodRef   []byte
	relatesTo []byte
}

type rawScore struct {
	baseScore float64
	vector    []byte
	version   uint8 // 4, 3, or 2
	valid     bool
	products  [][]byte
}

type rawThreat struct {
	severity claircore.Severity
	products [][]byte
}

type rawRemediation struct {
	kind     RemediationKind
	url      []byte
	products [][]byte
}

type rawVuln struct {
	cve        []byte
	releaseRaw []byte
	desc       []byte
	refs       [][]byte
	fixed      [][]byte
	affected   [][]byte
	unaffected [][]byte
	scores     []rawScore
	threats    []rawThreat
	rems       []rawRemediation
}

// ParsedFixedItem is a resolved fixed assertion from a CSAF document.
type ParsedFixedItem struct {
	PkgName      []byte
	UpstreamName []byte
	ModStream    []byte
	FixedEVR     []byte
	CPE          string
	CPEWFN       cpe.WFN
	RHSAURL      []byte
	CVSSVec      []byte
	Severity     claircore.Severity
	ArchMask     uint16
}

// ParsedUnpatchedItem is a resolved known_affected assertion from a CSAF document.
type ParsedUnpatchedItem struct {
	PkgName         []byte
	ModStream       []byte
	CPE             string
	CPEWFN          cpe.WFN
	CVSSVec         []byte
	Severity        claircore.Severity
	RemediationKind RemediationKind
	ArchMask        uint16
	Target          uint8
}

// ParsedUnaffectedItem is a resolved known_not_affected assertion from a CSAF document.
type ParsedUnaffectedItem struct {
	PkgName      []byte
	UpstreamName []byte
	ModStream    []byte
	CPE          string
	CPEWFN       cpe.WFN
	ArchMask     uint16
	Target       uint8
}

// ParsedVuln holds resolved rules for a single CVE entry in a CSAF document.
type ParsedVuln struct {
	DocID       string
	Issued      time.Time
	Description []byte
	Links       []byte
	DefaultCVSS []byte
	DefaultSev  claircore.Severity
	Fixed       []ParsedFixedItem
	Unpatched   []ParsedUnpatchedItem
	Unaffected  []ParsedUnaffectedItem
}

type cachedCPE struct {
	norm string
	wfn  cpe.WFN
}

// StreamParser parses Red Hat CSAF 2.0 VEX JSON documents with minimal heap
// allocations by reusing scratch arenas and generation-indexed hash tables
// across documents. Not safe for concurrent use.
type StreamParser struct {
	baseURL      *url.URL
	ignoreKernel bool

	textSlab   []byte
	evrSlab    []byte
	linksBuf   []byte
	sliceSlab  [][]byte
	products   []rawProduct
	rels       []rawRel
	vulns      []rawVuln
	prodIndex  genHashMap
	relIndex   genHashMap
	scoreIndex genHashMap
	threatIdx  genHashMap
	vfixIdx    genHashMap
	remKindIdx genHashMap
	skipProd   genHashMap

	fixedOut      []ParsedFixedItem
	unpatchedOut  []ParsedUnpatchedItem
	unaffectedOut []ParsedUnaffectedItem
	parsedVulns   []ParsedVuln

	cpeCache  map[string]cachedCPE
	cvssCache map[string]bool
}

// ParserConfig configures a StreamParser.
type ParserConfig struct {
	BaseURL              string
	IgnoreKernelPackages bool
}

// NewStreamParser creates a reusable CSAF 2.0 VEX streaming parser.
func NewStreamParser(cfg ParserConfig) (*StreamParser, error) {
	uStr := DefaultBaseURL
	if cfg.BaseURL != "" {
		uStr = cfg.BaseURL
		if !strings.HasSuffix(uStr, "/") {
			uStr += "/"
		}
	}
	u, err := url.Parse(uStr)
	if err != nil {
		return nil, err
	}
	return &StreamParser{
		baseURL:      u,
		ignoreKernel: cfg.IgnoreKernelPackages,
		textSlab:     make([]byte, 0, 64*1024),
		evrSlab:      make([]byte, 0, 16*1024),
		linksBuf:     make([]byte, 0, 2048),
		sliceSlab:    make([][]byte, 0, 4096),
		cpeCache:     make(map[string]cachedCPE, 2048),
		cvssCache:    make(map[string]bool, 4096),
	}, nil
}

func (sp *StreamParser) resetDoc() {
	sp.textSlab = sp.textSlab[:0]
	sp.evrSlab = sp.evrSlab[:0]
	sp.sliceSlab = sp.sliceSlab[:0]
	sp.products = sp.products[:0]
	sp.rels = sp.rels[:0]
	sp.vulns = sp.vulns[:0]
	sp.parsedVulns = sp.parsedVulns[:0]
	sp.prodIndex.reset()
	sp.relIndex.reset()
}

// ParseDocument parses a single CSAF 2.0 JSON byte buffer.
// Returned slices in ParsedVuln borrow sp's internal buffers and remain valid
// until the next call to ParseDocument.
func (sp *StreamParser) ParseDocument(doc []byte) (docID string, deleted bool, vulns []ParsedVuln, err error) {
	sp.resetDoc()

	sc := jscanner{data: doc, sp: sp}
	sc.skipWS()
	if sc.eof() || sc.peek() != '{' {
		return "", false, nil, fmt.Errorf("csaf: expected JSON object")
	}
	sc.pos++

	var trackingID []byte
	var trackingStatus []byte
	var selfLink []byte

	for {
		key, done, err := sc.nextObjectKey()
		if err != nil {
			return "", false, nil, err
		}
		if done {
			break
		}
		switch string(key) {
		case "document":
			trackingID, trackingStatus, selfLink, err = sc.parseDocumentMeta()
			if err != nil {
				return "", false, nil, err
			}
			if string(trackingStatus) == "deleted" {
				return string(trackingID), true, nil, nil
			}
		case "product_tree":
			if err := sc.parseProductTree(); err != nil {
				return "", false, nil, err
			}
		case "vulnerabilities":
			if err := sc.parseVulnerabilities(); err != nil {
				return "", false, nil, err
			}
		default:
			if err := sc.skipValue(); err != nil {
				return "", false, nil, err
			}
		}
	}

	docID = string(trackingID)
	if string(trackingStatus) == "deleted" {
		return docID, true, nil, nil
	}
	if len(sp.vulns) == 0 {
		return docID, false, nil, nil
	}

	// Quick check: does ANY vulnerability in this document have fixed or known_affected?
	hasAnyPositive := false
	for i := range sp.vulns {
		if len(sp.vulns[i].fixed) > 0 || len(sp.vulns[i].affected) > 0 {
			hasAnyPositive = true
			break
		}
	}
	if !hasAnyPositive {
		// Entire document has only known_not_affected / under_investigation;
		// standalone known_not_affected assertions are pruned immediately.
		return docID, false, nil, nil
	}

	// Index products & default_component_of relationships for O(1) lookup.
	for i := range sp.products {
		if len(sp.products[i].id) > 0 {
			sp.prodIndex.put(sp.products[i].id, uint32(i))
		}
	}
	for i := range sp.rels {
		if len(sp.rels[i].id) > 0 {
			sp.relIndex.put(sp.rels[i].id, uint32(i))
		}
	}

	docSelfStr := string(selfLink)
	if docSelfStr == "" {
		docSelfStr = docLinkFromBase(sp.baseURL, docID)
	}

	for vi := range sp.vulns {
		rv := &sp.vulns[vi]
		if len(rv.fixed) == 0 && len(rv.affected) == 0 {
			continue
		}
		if len(rv.cve) > 0 && !bytes.HasPrefix(rv.cve, []byte("CVE-")) {
			return docID, false, nil, fmt.Errorf("vex: malformed CVE ID: %q", string(rv.cve))
		}

		pv, err := sp.resolveVuln(docID, docSelfStr, rv)
		if err != nil {
			return docID, false, nil, err
		}
		if len(pv.Fixed) > 0 || len(pv.Unpatched) > 0 {
			sp.parsedVulns = append(sp.parsedVulns, pv)
		}
	}

	return docID, false, sp.parsedVulns, nil
}

func docLinkFromBase(base *url.URL, name string) string {
	if base == nil {
		return ""
	}
	lower := strings.ToLower(name)
	parts := strings.SplitN(lower, "-", 3)
	if len(parts) != 3 || parts[0] != "cve" {
		return ""
	}
	return base.JoinPath(parts[1], lower+".json").String()
}

func (sp *StreamParser) resolveCPE(raw []byte) (string, cpe.WFN, error) {
	if c, ok := sp.cpeCache[string(raw)]; ok {
		return c.norm, c.wfn, nil
	}
	rawStr := string(raw)
	wfn, err := cpe.Unbind(rawStr)
	if err != nil {
		return "", cpe.WFN{}, err
	}
	norm := wfn.String()
	sp.cpeCache[rawStr] = cachedCPE{norm: norm, wfn: wfn}
	return norm, wfn, nil
}

func (sp *StreamParser) validateCVSS(ver uint8, vec []byte) bool {
	if len(vec) == 0 {
		return false
	}
	if ok, exists := sp.cvssCache[string(vec)]; exists {
		return ok
	}
	vecStr := string(vec)
	var err error
	switch ver {
	case 4:
		_, err = cvss.ParseV4(vecStr)
	case 3:
		_, err = cvss.ParseV3(vecStr)
	case 2:
		_, err = cvss.ParseV2(vecStr)
	default:
		err = errors.New("unknown cvss version")
	}
	valid := err == nil
	sp.cvssCache[vecStr] = valid
	return valid
}

func (sp *StreamParser) resolveVuln(docID, docSelf string, rv *rawVuln) (ParsedVuln, error) {
	sp.scoreIndex.reset()
	sp.threatIdx.reset()
	sp.vfixIdx.reset()
	sp.remKindIdx.reset()
	sp.skipProd.reset()

	var defaultCVSS []byte
	defaultSev := claircore.Unknown

	for si := range rv.scores {
		sc := &rv.scores[si]
		sc.valid = sp.validateCVSS(sc.version, sc.vector)
		if sc.valid && len(defaultCVSS) == 0 {
			defaultCVSS = sc.vector
		}
		for _, pid := range sc.products {
			sp.scoreIndex.put(pid, uint32(si))
		}
	}
	for ti := range rv.threats {
		th := &rv.threats[ti]
		if defaultSev == claircore.Unknown && th.severity != claircore.Unknown {
			defaultSev = th.severity
		}
		for _, pid := range th.products {
			sp.threatIdx.put(pid, uint32(ti))
		}
	}
	for ri := range rv.rems {
		rm := &rv.rems[ri]
		for _, pid := range rm.products {
			if rm.kind == RemediationVendorFix {
				sp.vfixIdx.putIfAbsent(pid, uint32(ri))
			}
			if rm.kind != RemediationUnspecified {
				sp.remKindIdx.putIfAbsent(pid, uint32(rm.kind))
			}
		}
	}

	var issued time.Time
	if len(rv.releaseRaw) > 0 {
		t, err := time.Parse(time.RFC3339, string(rv.releaseRaw))
		if err != nil {
			return ParsedVuln{}, fmt.Errorf("csaf: invalid release_date %q: %w", string(rv.releaseRaw), err)
		}
		issued = t
	}

	sp.linksBuf = sp.linksBuf[:0]
	for _, u := range rv.refs {
		if len(sp.linksBuf) > 0 {
			sp.linksBuf = append(sp.linksBuf, ' ')
		}
		sp.linksBuf = append(sp.linksBuf, u...)
	}
	if docSelf != "" {
		if len(sp.linksBuf) > 0 {
			sp.linksBuf = append(sp.linksBuf, ' ')
		}
		sp.linksBuf = append(sp.linksBuf, docSelf...)
	}
	linksCopy := sp.appendSlab(sp.linksBuf)

	sp.fixedOut = sp.fixedOut[:0]
	sp.unpatchedOut = sp.unpatchedOut[:0]
	sp.unaffectedOut = sp.unaffectedOut[:0]

	// Resolve fixed statuses.
	for _, pid := range rv.fixed {
		st, ok, err := sp.resolveStatus(pid, rv, false)
		if err != nil {
			return ParsedVuln{}, err
		}
		if !ok || st.purl.isSource {
			continue
		}
		if !st.hasScore || !st.scoreValid {
			// Match claircore/rhel/vex/parser.go:977 — fixed requires a valid Score.
			continue
		}
		fixedEVR := sp.buildFixedEVR(st.purl.epoch, st.purl.version)
		modStream, ok := parseModuleStream(st.purl.rpmmod)
		if !ok {
			continue
		}
		sp.fixedOut = append(sp.fixedOut, ParsedFixedItem{
			PkgName:      st.purl.name,
			UpstreamName: st.purl.upstream,
			ModStream:    modStream,
			FixedEVR:     fixedEVR,
			CPE:          st.cpeNorm,
			CPEWFN:       st.cpeWFN,
			RHSAURL:      st.vfixURL,
			CVSSVec:      st.cvssVec,
			Severity:     st.severity,
			ArchMask:     st.purl.archMask,
		})
	}

	// Resolve known_affected statuses.
	for _, pid := range rv.affected {
		st, ok, err := sp.resolveStatus(pid, rv, false)
		if err != nil {
			return ParsedVuln{}, err
		}
		if !ok {
			continue
		}
		if st.hasScore && !st.scoreValid {
			continue
		}
		modStream, ok := parseModuleStream(st.purl.rpmmod)
		if !ok {
			continue
		}
		target := TargetBinary | TargetSource
		if st.purl.isSource {
			target = TargetSource
		} else if len(st.purl.upstream) > 0 {
			target = TargetBinary
		}
		sp.unpatchedOut = append(sp.unpatchedOut, ParsedUnpatchedItem{
			PkgName:         st.purl.name,
			ModStream:       modStream,
			CPE:             st.cpeNorm,
			CPEWFN:          st.cpeWFN,
			CVSSVec:         st.cvssVec,
			Severity:        st.severity,
			RemediationKind: st.remKind,
			ArchMask:        st.purl.archMask,
			Target:          target,
		})
	}

	// Only resolve known_not_affected if this CVE has at least one Fixed or Unpatched rule!
	if len(sp.fixedOut) > 0 || len(sp.unpatchedOut) > 0 {
		for _, pid := range rv.unaffected {
			st, ok, err := sp.resolveStatus(pid, rv, true)
			if err != nil {
				return ParsedVuln{}, err
			}
			if !ok {
				continue
			}
			modStream, ok := parseModuleStream(st.purl.rpmmod)
			if !ok {
				continue
			}
			target := TargetBinary | TargetSource
			if st.purl.isSource {
				target = TargetSource
			} else if len(st.purl.upstream) > 0 {
				target = TargetBinary
			}
			sp.unaffectedOut = append(sp.unaffectedOut, ParsedUnaffectedItem{
				PkgName:      st.purl.name,
				UpstreamName: st.purl.upstream,
				ModStream:    modStream,
				CPE:          st.cpeNorm,
				CPEWFN:       st.cpeWFN,
				ArchMask:     st.purl.archMask,
				Target:       target,
			})
		}
	}

	fixedRes := sp.fixedOut
	unpRes := sp.unpatchedOut
	unaffRes := sp.unaffectedOut
	if len(sp.vulns) > 1 {
		fixedRes = slices.Clone(sp.fixedOut)
		unpRes = slices.Clone(sp.unpatchedOut)
		unaffRes = slices.Clone(sp.unaffectedOut)
	}

	return ParsedVuln{
		DocID:       docID,
		Issued:      issued,
		Description: rv.desc,
		Links:       linksCopy,
		DefaultCVSS: defaultCVSS,
		DefaultSev:  defaultSev,
		Fixed:       fixedRes,
		Unpatched:   unpRes,
		Unaffected:  unaffRes,
	}, nil
}

type resolvedStatus struct {
	purl       parsedPURL
	cpeNorm    string
	cpeWFN     cpe.WFN
	hasScore   bool
	scoreValid bool
	cvssVec    []byte
	severity   claircore.Severity
	vfixURL    []byte
	remKind    RemediationKind
}

func (sp *StreamParser) resolveStatus(id []byte, rv *rawVuln, isNotAffected bool) (resolvedStatus, bool, error) {
	if _, skipped := sp.skipProd.get(id); skipped {
		return resolvedStatus{}, false, nil
	}
	relIdx, ok := sp.relIndex.get(id)
	if !ok {
		sp.skipProd.put(id, 1)
		return resolvedStatus{}, false, nil
	}
	rel := &sp.rels[relIdx]

	const relMax = 5
	pkgID := rel.prodRef
	for depth := 0; depth < relMax; depth++ {
		nextIdx, exists := sp.relIndex.get(pkgID)
		if !exists {
			break
		}
		pkgID = sp.rels[nextIdx].prodRef
	}
	repoID := rel.relatesTo
	for depth := 0; depth < relMax; depth++ {
		nextIdx, exists := sp.relIndex.get(repoID)
		if !exists {
			break
		}
		repoID = sp.rels[nextIdx].relatesTo
	}

	if _, skipped := sp.skipProd.get(pkgID); skipped {
		return resolvedStatus{}, false, nil
	}
	if _, skipped := sp.skipProd.get(repoID); skipped {
		return resolvedStatus{}, false, nil
	}

	pkgProdIdx, pkgOK := sp.prodIndex.get(pkgID)
	repoProdIdx, repoOK := sp.prodIndex.get(repoID)
	if !pkgOK || !repoOK {
		if !pkgOK {
			sp.skipProd.put(pkgID, 1)
		}
		if !repoOK {
			sp.skipProd.put(repoID, 1)
		}
		return resolvedStatus{}, false, nil
	}

	pkgProd := &sp.products[pkgProdIdx]
	repoProd := &sp.products[repoProdIdx]
	if len(pkgProd.purl) == 0 || len(repoProd.cpe) == 0 {
		if len(pkgProd.purl) == 0 {
			sp.skipProd.put(pkgID, 1)
		}
		if len(repoProd.cpe) == 0 {
			sp.skipProd.put(repoID, 1)
		}
		return resolvedStatus{}, false, nil
	}

	cpeNorm, cpeWFN, err := sp.resolveCPE(repoProd.cpe)
	if err != nil {
		return resolvedStatus{}, false, err
	}

	purl, relevant, err := sp.parseRedHatRPMPURL(pkgProd.purl, isNotAffected)
	if err != nil {
		return resolvedStatus{}, false, err
	}
	if !relevant {
		return resolvedStatus{}, false, nil
	}
	if !checkKernelPackage(purl.name, sp.ignoreKernel) {
		return resolvedStatus{}, false, nil
	}

	var out resolvedStatus
	out.purl = purl
	out.cpeNorm = cpeNorm
	out.cpeWFN = cpeWFN

	var hasThreat bool
	if thIdx, ok := sp.threatIdx.get(id); ok {
		hasThreat = true
		out.severity = rv.threats[thIdx].severity
	}
	if scIdx, ok := sp.scoreIndex.get(id); ok {
		sc := &rv.scores[scIdx]
		out.hasScore = true
		out.scoreValid = sc.valid
		out.cvssVec = sc.vector
		if !hasThreat && sc.baseScore == 0.0 {
			// Match claircore/rhel/vex/parser.go:554.
			return resolvedStatus{}, false, nil
		}
	}
	if vfIdx, ok := sp.vfixIdx.get(id); ok {
		out.vfixURL = rv.rems[vfIdx].url
	}
	if rk, ok := sp.remKindIdx.get(id); ok {
		out.remKind = RemediationKind(rk)
	}
	return out, true, nil
}

type parsedPURL struct {
	name     []byte
	version  []byte
	epoch    []byte
	rpmmod   []byte
	upstream []byte
	archMask uint16
	isSource bool
}

func (sp *StreamParser) parseRedHatRPMPURL(raw []byte, stripVersion bool) (parsedPURL, bool, error) {
	if len(raw) < 4 || !asciiEqualFold(raw[:4], "pkg:") {
		return parsedPURL{}, false, fmt.Errorf("invalid purl scheme: %q", string(raw))
	}
	rem := raw[4:]
	for len(rem) > 0 && rem[0] == '/' {
		rem = rem[1:]
	}

	// Fast-path filter: veseer's rhel matcher only evaluates pkg:rpm/redhat/...
	// Still validate basic PURL syntax first if it starts with rpm/.
	slashIdx := bytes.IndexByte(rem, '/')
	if slashIdx <= 0 {
		return parsedPURL{}, false, fmt.Errorf("invalid purl missing type slash: %q", string(raw))
	}
	purlType := rem[:slashIdx]
	if !asciiEqualFold(purlType, "rpm") {
		return parsedPURL{}, false, nil
	}
	rem = rem[slashIdx+1:]

	// Strip #subpath if present.
	if hashIdx := bytes.IndexByte(rem, '#'); hashIdx >= 0 {
		rem = rem[:hashIdx]
	}

	// Split ?qualifiers.
	var rawQuery []byte
	if qIdx := bytes.IndexByte(rem, '?'); qIdx >= 0 {
		rawQuery = rem[qIdx+1:]
		rem = rem[:qIdx]
	}

	// Split @version.
	var rawVersion []byte
	if atIdx := bytes.IndexByte(rem, '@'); atIdx >= 0 {
		rawVersion = rem[atIdx+1:]
		rem = rem[:atIdx]
	}

	// Split namespace/name.
	nsSlash := bytes.LastIndexByte(rem, '/')
	if nsSlash <= 0 {
		// RPM not in "redhat" namespace.
		return parsedPURL{}, false, nil
	}
	ns := rem[:nsSlash]
	rawName := rem[nsSlash+1:]
	if len(rawName) == 0 {
		return parsedPURL{}, false, fmt.Errorf("empty purl name: %q", string(raw))
	}
	nsDecoded, err := sp.percentDecode(ns)
	if err != nil {
		return parsedPURL{}, false, err
	}
	if string(nsDecoded) != "redhat" {
		return parsedPURL{}, false, nil
	}

	name, err := sp.percentDecode(rawName)
	if err != nil {
		return parsedPURL{}, false, err
	}

	var version []byte
	if !stripVersion && len(rawVersion) > 0 {
		version, err = sp.percentDecode(rawVersion)
		if err != nil {
			return parsedPURL{}, false, err
		}
	}

	out := parsedPURL{
		name:     name,
		version:  version,
		archMask: ArchAny,
	}

	for len(rawQuery) > 0 {
		var pair []byte
		if amp := bytes.IndexByte(rawQuery, '&'); amp >= 0 {
			pair = rawQuery[:amp]
			rawQuery = rawQuery[amp+1:]
		} else {
			pair = rawQuery
			rawQuery = nil
		}
		if len(pair) == 0 {
			continue
		}
		eq := bytes.IndexByte(pair, '=')
		if eq <= 0 {
			return parsedPURL{}, false, fmt.Errorf("invalid purl qualifier %q", string(pair))
		}
		k := pair[:eq]
		vRaw := pair[eq+1:]
		if len(vRaw) == 0 {
			continue
		}
		v, err := sp.percentDecode(vRaw)
		if err != nil {
			return parsedPURL{}, false, err
		}
		switch {
		case asciiEqualFold(k, "arch"):
			if string(v) == "src" || string(v) == "nosrc" {
				out.isSource = true
			} else {
				out.archMask = ArchBitFromString(string(v))
			}
		case asciiEqualFold(k, "epoch"):
			if !stripVersion {
				out.epoch = v
			}
		case asciiEqualFold(k, "rpmmod"):
			out.rpmmod = v
		case asciiEqualFold(k, "upstream"):
			out.upstream = v
		}
	}

	return out, true, nil
}

func parseModuleStream(rpmmod []byte) ([]byte, bool) {
	if len(rpmmod) == 0 {
		return nil, true
	}
	c1 := bytes.IndexByte(rpmmod, ':')
	if c1 <= 0 || c1+1 >= len(rpmmod) {
		return nil, false
	}
	rest := rpmmod[c1+1:]
	c2 := bytes.IndexByte(rest, ':')
	if c2 == 0 {
		return nil, false
	}
	if c2 > 0 {
		return rpmmod[:c1+1+c2], true
	}
	return rpmmod, true
}

func (sp *StreamParser) buildFixedEVR(epoch, version []byte) []byte {
	if len(version) == 0 {
		return nil
	}
	if len(epoch) == 0 {
		epoch = zeroEpochBytes
	}
	start := len(sp.evrSlab)
	sp.evrSlab = append(sp.evrSlab, epoch...)
	sp.evrSlab = append(sp.evrSlab, ':')
	sp.evrSlab = append(sp.evrSlab, version...)
	return sp.evrSlab[start:]
}

func (sp *StreamParser) percentDecode(b []byte) ([]byte, error) {
	if bytes.IndexByte(b, '%') < 0 {
		return b, nil
	}
	start := len(sp.textSlab)
	for i := 0; i < len(b); i++ {
		if b[i] == '%' {
			if i+2 >= len(b) {
				return nil, fmt.Errorf("invalid percent encoding in %q", string(b))
			}
			hi, ok1 := fromHex(b[i+1])
			lo, ok2 := fromHex(b[i+2])
			if !ok1 || !ok2 {
				return nil, fmt.Errorf("invalid percent hex in %q", string(b))
			}
			sp.textSlab = append(sp.textSlab, (hi<<4)|lo)
			i += 2
		} else {
			sp.textSlab = append(sp.textSlab, b[i])
		}
	}
	return sp.textSlab[start:], nil
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func (sp *StreamParser) appendSlab(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	start := len(sp.textSlab)
	sp.textSlab = append(sp.textSlab, b...)
	return sp.textSlab[start:]
}

// jscanner is a minimal-allocation JSON cursor over a single CSAF document buffer.
type jscanner struct {
	data []byte
	pos  int
	sp   *StreamParser
}

func (s *jscanner) eof() bool { return s.pos >= len(s.data) }
func (s *jscanner) peek() byte {
	return s.data[s.pos]
}

func (s *jscanner) skipWS() {
	d := s.data
	p := s.pos
	for p < len(d) {
		switch d[p] {
		case ' ', '\t', '\n', '\r':
			p++
		default:
			s.pos = p
			return
		}
	}
	s.pos = p
}

// nextObjectKey reads the next key in a JSON object after '{' or ','.
// Returns done=true when '}' is consumed.
func (s *jscanner) nextObjectKey() ([]byte, bool, error) {
	s.skipWS()
	if s.eof() {
		return nil, false, errUnexpectedJSONEOF
	}
	c := s.data[s.pos]
	if c == '}' {
		s.pos++
		return nil, true, nil
	}
	if c == ',' {
		s.pos++
		s.skipWS()
		if s.eof() {
			return nil, false, errUnexpectedJSONEOF
		}
	}
	if s.data[s.pos] != '"' {
		return nil, false, fmt.Errorf("csaf json: expected '\"' at offset %d, got %q", s.pos, s.data[s.pos])
	}
	key, err := s.readString()
	if err != nil {
		return nil, false, err
	}
	s.skipWS()
	if s.eof() || s.data[s.pos] != ':' {
		return nil, false, fmt.Errorf("csaf json: expected ':' after key %q at offset %d", string(key), s.pos)
	}
	s.pos++
	return key, false, nil
}

// nextArrayElem advances to the next element in a JSON array after '[' or ','.
// Returns done=true when ']' is consumed.
func (s *jscanner) nextArrayElem() (bool, error) {
	s.skipWS()
	if s.eof() {
		return false, errUnexpectedJSONEOF
	}
	c := s.data[s.pos]
	if c == ']' {
		s.pos++
		return true, nil
	}
	if c == ',' {
		s.pos++
		s.skipWS()
		if s.eof() {
			return false, errUnexpectedJSONEOF
		}
	}
	return false, nil
}

func (s *jscanner) readStringOrNull() ([]byte, error) {
	s.skipWS()
	if s.eof() {
		return nil, errUnexpectedJSONEOF
	}
	if s.data[s.pos] == 'n' {
		if s.pos+4 <= len(s.data) && string(s.data[s.pos:s.pos+4]) == "null" {
			s.pos += 4
			return nil, nil
		}
		return nil, fmt.Errorf("csaf json: invalid literal at %d", s.pos)
	}
	return s.readString()
}

func (s *jscanner) readString() ([]byte, error) {
	if s.eof() || s.data[s.pos] != '"' {
		return nil, fmt.Errorf("csaf json: expected string at %d", s.pos)
	}
	s.pos++
	start := s.pos
	d := s.data
	hasEsc := false
	for s.pos < len(d) {
		c := d[s.pos]
		if c == '"' {
			raw := d[start:s.pos]
			s.pos++
			if !hasEsc {
				return raw, nil
			}
			var decoded string
			if err := json.Unmarshal(d[start-1:s.pos], &decoded); err != nil {
				return nil, err
			}
			return s.sp.appendSlab([]byte(decoded)), nil
		}
		if c == '\\' {
			hasEsc = true
			s.pos += 2
			continue
		}
		s.pos++
	}
	return nil, errUnexpectedJSONEOF
}

func (s *jscanner) readFloat64() (float64, error) {
	s.skipWS()
	start := s.pos
	d := s.data
	for s.pos < len(d) {
		c := d[s.pos]
		if (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '+' || c == 'e' || c == 'E' {
			s.pos++
		} else {
			break
		}
	}
	if s.pos == start {
		return 0, fmt.Errorf("csaf json: expected number at %d", start)
	}
	v, err := strconv.ParseFloat(string(d[start:s.pos]), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("csaf json: invalid float at %d: %w", start, err)
	}
	return v, nil
}

func (s *jscanner) skipValue() error {
	s.skipWS()
	if s.eof() {
		return errUnexpectedJSONEOF
	}
	switch s.data[s.pos] {
	case '"':
		s.pos++
		d := s.data
		for s.pos < len(d) {
			c := d[s.pos]
			if c == '"' {
				s.pos++
				return nil
			}
			if c == '\\' {
				s.pos += 2
				continue
			}
			s.pos++
		}
		return errUnexpectedJSONEOF
	case '{':
		s.pos++
		depth := 1
		d := s.data
		for s.pos < len(d) && depth > 0 {
			switch d[s.pos] {
			case '"':
				s.pos++
				for s.pos < len(d) {
					if d[s.pos] == '"' {
						s.pos++
						break
					}
					if d[s.pos] == '\\' {
						s.pos += 2
						continue
					}
					s.pos++
				}
			case '{':
				depth++
				s.pos++
			case '}':
				depth--
				s.pos++
			default:
				s.pos++
			}
		}
		if depth != 0 {
			return errUnexpectedJSONEOF
		}
		return nil
	case '[':
		s.pos++
		depth := 1
		d := s.data
		for s.pos < len(d) && depth > 0 {
			switch d[s.pos] {
			case '"':
				s.pos++
				for s.pos < len(d) {
					if d[s.pos] == '"' {
						s.pos++
						break
					}
					if d[s.pos] == '\\' {
						s.pos += 2
						continue
					}
					s.pos++
				}
			case '[':
				depth++
				s.pos++
			case ']':
				depth--
				s.pos++
			default:
				s.pos++
			}
		}
		if depth != 0 {
			return errUnexpectedJSONEOF
		}
		return nil
	default:
		start := s.pos
		d := s.data
		for s.pos < len(d) {
			c := d[s.pos]
			if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				break
			}
			s.pos++
		}
		if s.pos == start {
			return fmt.Errorf("csaf json: unexpected byte %q at %d", d[s.pos], s.pos)
		}
		return nil
	}
}

var errUnexpectedJSONEOF = errors.New("csaf json: unexpected EOF")

func (s *jscanner) parseDocumentMeta() (id, status, selfURL []byte, err error) {
	s.skipWS()
	if s.eof() || s.peek() != '{' {
		return nil, nil, nil, s.skipValue()
	}
	s.pos++
	for {
		key, done, err := s.nextObjectKey()
		if err != nil || done {
			return id, status, selfURL, err
		}
		switch string(key) {
		case "tracking":
			s.skipWS()
			if !s.eof() && s.peek() == '{' {
				s.pos++
				for {
					tk, tdone, terr := s.nextObjectKey()
					if terr != nil {
						return nil, nil, nil, terr
					}
					if tdone {
						break
					}
					switch string(tk) {
					case "id":
						id, err = s.readStringOrNull()
					case "status":
						status, err = s.readStringOrNull()
					default:
						err = s.skipValue()
					}
					if err != nil {
						return nil, nil, nil, err
					}
				}
			} else if err := s.skipValue(); err != nil {
				return nil, nil, nil, err
			}
		case "references":
			s.skipWS()
			if !s.eof() && s.peek() == '[' {
				s.pos++
				for {
					done, err := s.nextArrayElem()
					if err != nil {
						return nil, nil, nil, err
					}
					if done {
						break
					}
					cat, u, err := s.parseReferenceObj()
					if err != nil {
						return nil, nil, nil, err
					}
					if string(cat) == "self" {
						selfURL = u
					}
				}
			} else if err := s.skipValue(); err != nil {
				return nil, nil, nil, err
			}
		default:
			if err := s.skipValue(); err != nil {
				return nil, nil, nil, err
			}
		}
	}
}

func (s *jscanner) parseReferenceObj() (cat, u []byte, err error) {
	s.skipWS()
	if s.eof() || s.peek() != '{' {
		return nil, nil, s.skipValue()
	}
	s.pos++
	for {
		k, done, err := s.nextObjectKey()
		if err != nil || done {
			return cat, u, err
		}
		switch string(k) {
		case "category":
			cat, err = s.readStringOrNull()
		case "url":
			u, err = s.readStringOrNull()
		default:
			err = s.skipValue()
		}
		if err != nil {
			return nil, nil, err
		}
	}
}

func (s *jscanner) parseProductTree() error {
	s.skipWS()
	if s.eof() || s.peek() != '{' {
		return s.skipValue()
	}
	s.pos++
	for {
		k, done, err := s.nextObjectKey()
		if err != nil || done {
			return err
		}
		switch string(k) {
		case "branches":
			if err := s.parseBranchesArray(); err != nil {
				return err
			}
		case "product":
			p, err := s.parseProductObj()
			if err != nil {
				return err
			}
			if len(p.id) > 0 {
				s.sp.products = append(s.sp.products, p)
			}
		case "full_product_names":
			if err := s.parseFullProductNamesArray(); err != nil {
				return err
			}
		case "relationships":
			if err := s.parseRelationshipsArray(); err != nil {
				return err
			}
		default:
			if err := s.skipValue(); err != nil {
				return err
			}
		}
	}
}

func (s *jscanner) parseBranchesArray() error {
	s.skipWS()
	if s.eof() || s.peek() != '[' {
		return s.skipValue()
	}
	s.pos++
	for {
		done, err := s.nextArrayElem()
		if err != nil || done {
			return err
		}
		if err := s.parseBranchObj(); err != nil {
			return err
		}
	}
}

func (s *jscanner) parseBranchObj() error {
	s.skipWS()
	if s.eof() || s.peek() != '{' {
		return s.skipValue()
	}
	s.pos++
	for {
		k, done, err := s.nextObjectKey()
		if err != nil || done {
			return err
		}
		switch string(k) {
		case "branches":
			if err := s.parseBranchesArray(); err != nil {
				return err
			}
		case "product":
			p, err := s.parseProductObj()
			if err != nil {
				return err
			}
			if len(p.id) > 0 {
				s.sp.products = append(s.sp.products, p)
			}
		default:
			if err := s.skipValue(); err != nil {
				return err
			}
		}
	}
}

func (s *jscanner) parseFullProductNamesArray() error {
	s.skipWS()
	if s.eof() || s.peek() != '[' {
		return s.skipValue()
	}
	s.pos++
	for {
		done, err := s.nextArrayElem()
		if err != nil || done {
			return err
		}
		p, err := s.parseProductObj()
		if err != nil {
			return err
		}
		if len(p.id) > 0 {
			s.sp.products = append(s.sp.products, p)
		}
	}
}

func (s *jscanner) parseProductObj() (rawProduct, error) {
	var p rawProduct
	s.skipWS()
	if s.eof() || s.peek() != '{' {
		return p, s.skipValue()
	}
	s.pos++
	for {
		k, done, err := s.nextObjectKey()
		if err != nil || done {
			return p, err
		}
		switch string(k) {
		case "product_id":
			p.id, err = s.readStringOrNull()
		case "product_identification_helper":
			s.skipWS()
			if !s.eof() && s.peek() == '{' {
				s.pos++
				for {
					hk, hdone, herr := s.nextObjectKey()
					if herr != nil {
						return p, herr
					}
					if hdone {
						break
					}
					switch string(hk) {
					case "cpe":
						p.cpe, err = s.readStringOrNull()
					case "purl":
						p.purl, err = s.readStringOrNull()
					default:
						err = s.skipValue()
					}
					if err != nil {
						return p, err
					}
				}
			} else {
				err = s.skipValue()
			}
		default:
			err = s.skipValue()
		}
		if err != nil {
			return p, err
		}
	}
}

func (s *jscanner) parseRelationshipsArray() error {
	s.skipWS()
	if s.eof() || s.peek() != '[' {
		return s.skipValue()
	}
	s.pos++
	for {
		done, err := s.nextArrayElem()
		if err != nil || done {
			return err
		}
		s.skipWS()
		if s.eof() || s.peek() != '{' {
			if err := s.skipValue(); err != nil {
				return err
			}
			continue
		}
		s.pos++
		var cat []byte
		var rel rawRel
		var fpn rawProduct
		for {
			k, rdone, err := s.nextObjectKey()
			if err != nil {
				return err
			}
			if rdone {
				break
			}
			switch string(k) {
			case "category":
				cat, err = s.readStringOrNull()
			case "product_reference":
				rel.prodRef, err = s.readStringOrNull()
			case "relates_to_product_reference":
				rel.relatesTo, err = s.readStringOrNull()
			case "full_product_name":
				fpn, err = s.parseProductObj()
			default:
				err = s.skipValue()
			}
			if err != nil {
				return err
			}
		}
		if len(fpn.id) > 0 && (len(fpn.cpe) > 0 || len(fpn.purl) > 0) {
			s.sp.products = append(s.sp.products, fpn)
		}
		if string(cat) == "default_component_of" && len(fpn.id) > 0 {
			rel.id = fpn.id
			s.sp.rels = append(s.sp.rels, rel)
		}
	}
}

func (s *jscanner) parseVulnerabilities() error {
	s.skipWS()
	if s.eof() || s.peek() != '[' {
		return s.skipValue()
	}
	s.pos++
	for {
		done, err := s.nextArrayElem()
		if err != nil || done {
			return err
		}
		rv, err := s.parseVulnerabilityObj()
		if err != nil {
			return err
		}
		s.sp.vulns = append(s.sp.vulns, rv)
	}
}

func (s *jscanner) parseVulnerabilityObj() (rawVuln, error) {
	var rv rawVuln
	s.skipWS()
	if s.eof() || s.peek() != '{' {
		return rv, s.skipValue()
	}
	s.pos++
	for {
		k, done, err := s.nextObjectKey()
		if err != nil || done {
			return rv, err
		}
		switch string(k) {
		case "cve":
			rv.cve, err = s.readStringOrNull()
		case "release_date":
			rv.releaseRaw, err = s.readStringOrNull()
		case "notes":
			err = s.parseVulnNotes(&rv)
		case "references":
			err = s.parseVulnRefs(&rv)
		case "product_status":
			err = s.parseProductStatus(&rv)
		case "scores":
			err = s.parseScores(&rv)
		case "threats":
			err = s.parseThreats(&rv)
		case "remediations":
			err = s.parseRemediations(&rv)
		default:
			err = s.skipValue()
		}
		if err != nil {
			return rv, err
		}
	}
}

func (s *jscanner) parseVulnNotes(rv *rawVuln) error {
	s.skipWS()
	if s.eof() || s.peek() != '[' {
		return s.skipValue()
	}
	s.pos++
	for {
		done, err := s.nextArrayElem()
		if err != nil || done {
			return err
		}
		s.skipWS()
		if s.eof() || s.peek() != '{' {
			if err := s.skipValue(); err != nil {
				return err
			}
			continue
		}
		s.pos++
		var cat, txt []byte
		for {
			k, ndone, err := s.nextObjectKey()
			if err != nil {
				return err
			}
			if ndone {
				break
			}
			switch string(k) {
			case "category":
				cat, err = s.readStringOrNull()
			case "text":
				txt, err = s.readStringOrNull()
			default:
				err = s.skipValue()
			}
			if err != nil {
				return err
			}
		}
		if string(cat) == "description" {
			rv.desc = txt
		}
	}
}

func (s *jscanner) parseVulnRefs(rv *rawVuln) error {
	s.skipWS()
	if s.eof() || s.peek() != '[' {
		return s.skipValue()
	}
	s.pos++
	for {
		done, err := s.nextArrayElem()
		if err != nil || done {
			return err
		}
		_, u, err := s.parseReferenceObj()
		if err != nil {
			return err
		}
		if len(u) > 0 {
			rv.refs = append(rv.refs, u)
		}
	}
}

func (s *jscanner) parseProductStatus(rv *rawVuln) error {
	s.skipWS()
	if s.eof() || s.peek() != '{' {
		return s.skipValue()
	}
	s.pos++
	for {
		k, done, err := s.nextObjectKey()
		if err != nil || done {
			return err
		}
		switch string(k) {
		case "fixed":
			rv.fixed, err = s.readStringArray()
		case "known_affected":
			rv.affected, err = s.readStringArray()
		case "known_not_affected":
			rv.unaffected, err = s.readStringArray()
		default:
			err = s.skipValue()
		}
		if err != nil {
			return err
		}
	}
}

func (s *jscanner) readStringArray() ([][]byte, error) {
	s.skipWS()
	if s.eof() || s.peek() != '[' {
		return nil, s.skipValue()
	}
	s.pos++
	start := len(s.sp.sliceSlab)
	for {
		done, err := s.nextArrayElem()
		if err != nil || done {
			return s.sp.sliceSlab[start:], err
		}
		str, err := s.readStringOrNull()
		if err != nil {
			return nil, err
		}
		s.sp.sliceSlab = append(s.sp.sliceSlab, str)
	}
}

func (s *jscanner) parseScores(rv *rawVuln) error {
	s.skipWS()
	if s.eof() || s.peek() != '[' {
		return s.skipValue()
	}
	s.pos++
	for {
		done, err := s.nextArrayElem()
		if err != nil || done {
			return err
		}
		s.skipWS()
		if s.eof() || s.peek() != '{' {
			if err := s.skipValue(); err != nil {
				return err
			}
			continue
		}
		s.pos++
		var (
			v4Vec, v3Vec, v2Vec       []byte
			v4Score, v3Score, v2Score float64
			hasV4, hasV3, hasV2       bool
			prods                     [][]byte
		)
		for {
			k, sdone, err := s.nextObjectKey()
			if err != nil {
				return err
			}
			if sdone {
				break
			}
			switch string(k) {
			case "cvss_v4":
				hasV4, v4Score, v4Vec, err = s.parseCVSSObj()
			case "cvss_v3":
				hasV3, v3Score, v3Vec, err = s.parseCVSSObj()
			case "cvss_v2":
				hasV2, v2Score, v2Vec, err = s.parseCVSSObj()
			case "products":
				prods, err = s.readStringArray()
			default:
				err = s.skipValue()
			}
			if err != nil {
				return err
			}
		}
		var sc rawScore
		sc.products = prods
		switch {
		case hasV4:
			sc.version = 4
			sc.baseScore = v4Score
			sc.vector = v4Vec
		case hasV3:
			sc.version = 3
			sc.baseScore = v3Score
			sc.vector = v3Vec
		case hasV2:
			sc.version = 2
			sc.baseScore = v2Score
			sc.vector = v2Vec
		}
		rv.scores = append(rv.scores, sc)
	}
}

func (s *jscanner) parseCVSSObj() (present bool, baseScore float64, vector []byte, err error) {
	s.skipWS()
	if s.eof() || s.peek() != '{' {
		return false, 0, nil, s.skipValue()
	}
	s.pos++
	present = true
	for {
		k, done, err := s.nextObjectKey()
		if err != nil || done {
			return present, baseScore, vector, err
		}
		switch string(k) {
		case "baseScore":
			baseScore, err = s.readFloat64()
		case "vectorString":
			vector, err = s.readStringOrNull()
		default:
			err = s.skipValue()
		}
		if err != nil {
			return false, 0, nil, err
		}
	}
}

func (s *jscanner) parseThreats(rv *rawVuln) error {
	s.skipWS()
	if s.eof() || s.peek() != '[' {
		return s.skipValue()
	}
	s.pos++
	for {
		done, err := s.nextArrayElem()
		if err != nil || done {
			return err
		}
		s.skipWS()
		if s.eof() || s.peek() != '{' {
			if err := s.skipValue(); err != nil {
				return err
			}
			continue
		}
		s.pos++
		var cat, details []byte
		var prods [][]byte
		for {
			k, tdone, err := s.nextObjectKey()
			if err != nil {
				return err
			}
			if tdone {
				break
			}
			switch string(k) {
			case "category":
				cat, err = s.readStringOrNull()
			case "details":
				details, err = s.readStringOrNull()
			case "product_ids":
				prods, err = s.readStringArray()
			default:
				err = s.skipValue()
			}
			if err != nil {
				return err
			}
		}
		if string(cat) == "impact" {
			rv.threats = append(rv.threats, rawThreat{
				severity: normalizeThreatSeverity(details),
				products: prods,
			})
		}
	}
}

func (s *jscanner) parseRemediations(rv *rawVuln) error {
	s.skipWS()
	if s.eof() || s.peek() != '[' {
		return s.skipValue()
	}
	s.pos++
	for {
		done, err := s.nextArrayElem()
		if err != nil || done {
			return err
		}
		s.skipWS()
		if s.eof() || s.peek() != '{' {
			if err := s.skipValue(); err != nil {
				return err
			}
			continue
		}
		s.pos++
		var cat, u []byte
		var prods [][]byte
		for {
			k, rdone, err := s.nextObjectKey()
			if err != nil {
				return err
			}
			if rdone {
				break
			}
			switch string(k) {
			case "category":
				cat, err = s.readStringOrNull()
			case "url":
				u, err = s.readStringOrNull()
			case "product_ids":
				prods, err = s.readStringArray()
			default:
				err = s.skipValue()
			}
			if err != nil {
				return err
			}
		}
		kind := ParseRemediationKind(string(cat))
		if kind != RemediationUnspecified {
			rv.rems = append(rv.rems, rawRemediation{
				kind:     kind,
				url:      u,
				products: prods,
			})
		}
	}
}
