package vexidx

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/bits"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Index is a read-only, zero-deserialization memory-mapped .vexidx handle.
// All table views are unsafe.Slice projections directly over the kernel page
// cache with zero Go heap pointers. Safe for concurrent read/Scan calls.
type Index struct {
	data      []byte
	hdr       *FileHeader
	cpes      []CPEEntry
	maskPool  []uint64
	hashSlots []PkgHashSlot
	buckets   []PkgBucket
	fixed     []FixedRule
	unpatched []UnpatchedRule
	unaffect  []UnaffectedRule
	cves      []CVERecord
	hotArena  []byte
	coldArena []byte

	closeOnce sync.Once
	closeErr  error
}

// Open memory-maps a .vexidx file read-only with PROT_READ and MADV_RANDOM,
// validates header magic, format version, host endianness, 64-byte alignment,
// and section bounds, and constructs zero-copy POD slice views.
func Open(path string) (*Index, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", ErrCorruptIndex)
	}
	size := st.Size()
	if size < HeaderSize || size > int64(^uint(0)>>1) {
		return nil, fmt.Errorf("%w: invalid file size %d", ErrCorruptIndex, size)
	}

	data, err := unix.Mmap(int(f.Fd()), 0, int(size), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("vexidx: mmap %q: %w", path, err)
	}
	// Hint random access for hash table + binary search probes; ignore ENOSYS/EINVAL
	// on filesystems/kernels that disallow madvise.
	if advErr := unix.Madvise(data, unix.MADV_RANDOM); advErr != nil &&
		advErr != unix.ENOSYS && advErr != unix.EINVAL {
		_ = unix.Munmap(data)
		return nil, fmt.Errorf("vexidx: madvise: %w", advErr)
	}

	idx, err := bindMappedBytes(data)
	if err != nil {
		_ = unix.Munmap(data)
		return nil, err
	}
	return idx, nil
}

// HasMagicFile checks whether path begins with the .vexidx magic bytes.
func HasMagicFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var buf [8]byte
	n, err := f.Read(buf[:])
	return err == nil && n == 8 && buf == MagicBytes
}

func bindMappedBytes(data []byte) (*Index, error) {
	if len(data) < HeaderSize {
		return nil, ErrCorruptIndex
	}
	hdr := (*FileHeader)(unsafe.Pointer(unsafe.SliceData(data)))
	if hdr.Magic != MagicBytes {
		return nil, ErrBadMagic
	}
	switch hdr.EndianSentinel {
	case EndianSentinelNative:
	case EndianSentinelSwapped:
		return nil, ErrEndianMismatch
	default:
		return nil, fmt.Errorf("%w: bad endian sentinel 0x%08x", ErrCorruptIndex, hdr.EndianSentinel)
	}
	if hdr.FormatVersion != FormatVersion {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrBadVersion, hdr.FormatVersion, FormatVersion)
	}
	if hdr.FileSize != uint64(len(data)) {
		return nil, fmt.Errorf("%w: header file size %d != mapped size %d", ErrCorruptIndex, hdr.FileSize, len(data))
	}

	expectedStrides := [NumSections]uint32{
		SecCPETable:        uint32(unsafe.Sizeof(CPEEntry{})),
		SecCPEMaskPool:     uint32(unsafe.Sizeof(uint64(0))),
		SecPkgHash:         uint32(unsafe.Sizeof(PkgHashSlot{})),
		SecPkgBuckets:      uint32(unsafe.Sizeof(PkgBucket{})),
		SecFixedRules:      uint32(unsafe.Sizeof(FixedRule{})),
		SecUnpatchedRules:  uint32(unsafe.Sizeof(UnpatchedRule{})),
		SecUnaffectedRules: uint32(unsafe.Sizeof(UnaffectedRule{})),
		SecCVETable:        uint32(unsafe.Sizeof(CVERecord{})),
		SecHotStrings:      1,
		SecColdText:        1,
	}

	fileLen := uint64(len(data))
	for i := 0; i < NumSections; i++ {
		sec := hdr.Sections[i]
		if sec.Offset%SectionAlign != 0 {
			return nil, fmt.Errorf("%w: section %d offset %d not %dB-aligned", ErrCorruptIndex, i, sec.Offset, SectionAlign)
		}
		if sec.Offset < HeaderSize {
			return nil, fmt.Errorf("%w: section %d overlaps header", ErrCorruptIndex, i)
		}
		if sec.Stride != expectedStrides[i] {
			return nil, fmt.Errorf("%w: section %d stride %d != %d", ErrCorruptIndex, i, sec.Stride, expectedStrides[i])
		}
		wantLen := uint64(sec.Count) * uint64(sec.Stride)
		if sec.Length != wantLen {
			return nil, fmt.Errorf("%w: section %d length %d != count*stride %d", ErrCorruptIndex, i, sec.Length, wantLen)
		}
		if sec.Offset > fileLen || sec.Length > fileLen-sec.Offset {
			return nil, fmt.Errorf("%w: section %d out of file bounds", ErrCorruptIndex, i)
		}
	}

	hashCount := hdr.Sections[SecPkgHash].Count
	if hashCount == 0 || (hashCount&(hashCount-1)) != 0 || hdr.HashTableMask != uint64(hashCount-1) {
		return nil, fmt.Errorf("%w: invalid hash table geometry count=%d mask=0x%x", ErrCorruptIndex, hashCount, hdr.HashTableMask)
	}
	wantWords := (hdr.Sections[SecCPETable].Count + 63) / 64
	if hdr.WordsPerCPEMask != wantWords {
		return nil, fmt.Errorf("%w: WordsPerCPEMask=%d want %d", ErrCorruptIndex, hdr.WordsPerCPEMask, wantWords)
	}
	if wantWords > 0 && hdr.Sections[SecCPEMaskPool].Count%wantWords != 0 {
		return nil, fmt.Errorf("%w: CPEMaskPool count %d not divisible by %d", ErrCorruptIndex, hdr.Sections[SecCPEMaskPool].Count, wantWords)
	}

	idx := &Index{
		data:      data,
		hdr:       hdr,
		cpes:      sliceSection[CPEEntry](data, hdr.Sections[SecCPETable]),
		maskPool:  sliceSection[uint64](data, hdr.Sections[SecCPEMaskPool]),
		hashSlots: sliceSection[PkgHashSlot](data, hdr.Sections[SecPkgHash]),
		buckets:   sliceSection[PkgBucket](data, hdr.Sections[SecPkgBuckets]),
		fixed:     sliceSection[FixedRule](data, hdr.Sections[SecFixedRules]),
		unpatched: sliceSection[UnpatchedRule](data, hdr.Sections[SecUnpatchedRules]),
		unaffect:  sliceSection[UnaffectedRule](data, hdr.Sections[SecUnaffectedRules]),
		cves:      sliceSection[CVERecord](data, hdr.Sections[SecCVETable]),
		hotArena:  sliceSection[byte](data, hdr.Sections[SecHotStrings]),
		coldArena: sliceSection[byte](data, hdr.Sections[SecColdText]),
	}
	return idx, nil
}

func sliceSection[T any](data []byte, sec SectionMeta) []T {
	if sec.Count == 0 {
		return nil
	}
	ptr := (*T)(unsafe.Pointer(&data[sec.Offset]))
	return unsafe.Slice(ptr, int(sec.Count))
}

// VerifyDigest computes SHA-256 over the file payload (bytes [HeaderSize..FileSize))
// and verifies it against FileHeader.PayloadSHA256.
func (idx *Index) VerifyDigest() error {
	sum := sha256.Sum256(idx.data[HeaderSize:])
	if sum != idx.hdr.PayloadSHA256 {
		return ErrDigestMismatch
	}
	return nil
}

// Close unmaps the .vexidx memory region. Safe to call multiple times.
func (idx *Index) Close() error {
	if idx == nil {
		return nil
	}
	idx.closeOnce.Do(func() {
		if idx.data != nil {
			idx.closeErr = unix.Munmap(idx.data)
			idx.data = nil
		}
	})
	return idx.closeErr
}

// Stats summarizes table cardinalities and arena sizes of an open Index.
type Stats struct {
	FileSize         int64
	NumCPEs          int
	NumMaskPoolSets  int
	NumBuckets       int
	NumFixedRules    int
	NumUnpatched     int
	NumUnaffected    int
	NumCVEs          int
	HotArenaBytes    int
	ColdArenaBytes   int
	FeedTimestamp    time.Time
	ChangesETag      string
	DeletionsETag    string
	BaseURL          string
	IgnoreKernelPkgs bool
}

// Stats returns structural metadata for diagnostics, tests, and benchmarks.
func (idx *Index) Stats() Stats {
	var poolSets int
	if idx.hdr.WordsPerCPEMask > 0 {
		poolSets = len(idx.maskPool) / int(idx.hdr.WordsPerCPEMask)
	}
	var feedTime time.Time
	if idx.hdr.FeedTimestampUnix != 0 {
		feedTime = time.Unix(idx.hdr.FeedTimestampUnix, 0).UTC()
	}
	return Stats{
		FileSize:         int64(len(idx.data)),
		NumCPEs:          len(idx.cpes),
		NumMaskPoolSets:  poolSets,
		NumBuckets:       len(idx.buckets),
		NumFixedRules:    len(idx.fixed),
		NumUnpatched:     len(idx.unpatched),
		NumUnaffected:    len(idx.unaffect),
		NumCVEs:          len(idx.cves),
		HotArenaBytes:    len(idx.hotArena),
		ColdArenaBytes:   len(idx.coldArena),
		FeedTimestamp:    feedTime,
		ChangesETag:      idx.coldString(idx.hdr.ChangesETagCold),
		DeletionsETag:    idx.coldString(idx.hdr.DeletionsETagCold),
		BaseURL:          idx.coldString(idx.hdr.BaseURLCold),
		IgnoreKernelPkgs: (idx.hdr.Flags & HeaderFlagIgnoreKernel) != 0,
	}
}

// Header returns a copy of the binary FileHeader.
func (idx *Index) Header() FileHeader {
	return *idx.hdr
}

func (idx *Index) hotBytes(ref StrRef) []byte {
	if ref.Len == 0 {
		return nil
	}
	return idx.hotArena[ref.Off : ref.Off+ref.Len]
}

func (idx *Index) hotBytesShort(off uint32, length uint16) []byte {
	if length == 0 {
		return nil
	}
	return idx.hotArena[off : off+uint32(length)]
}

func (idx *Index) hotString(ref StrRef) string {
	if ref.Len == 0 {
		return ""
	}
	return string(idx.hotArena[ref.Off : ref.Off+ref.Len])
}

func (idx *Index) hotStringShort(off uint32, length uint16) string {
	if length == 0 {
		return ""
	}
	return string(idx.hotArena[off : off+uint32(length)])
}

func (idx *Index) coldString(ref StrRef) string {
	if ref.Len == 0 {
		return ""
	}
	return string(idx.coldArena[ref.Off : ref.Off+ref.Len])
}

func (idx *Index) coldBytes(ref StrRef) []byte {
	if ref.Len == 0 {
		return nil
	}
	return idx.coldArena[ref.Off : ref.Off+ref.Len]
}

// lookupBucket probes the open-addressed FNV-1a hash table with zero allocations.
func (idx *Index) lookupBucket(pkgName, moduleStream string) *PkgBucket {
	if len(idx.buckets) == 0 {
		return nil
	}
	h := HashPkgKey(pkgName, moduleStream)
	mask := idx.hdr.HashTableMask
	slot := h & mask
	for {
		entry := idx.hashSlots[slot]
		if entry.BucketIdx == EmptyHashSlot {
			return nil
		}
		if entry.Hash == h {
			b := &idx.buckets[entry.BucketIdx]
			if bytesEqualString(idx.hotBytes(b.PkgName), pkgName) &&
				bytesEqualString(idx.hotBytes(b.ModuleStream), moduleStream) {
				return b
			}
		}
		slot = (slot + 1) & mask
	}
}

func bytesEqualString(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	if len(s) == 0 {
		return true
	}
	return bytes.Equal(b, unsafe.Slice(unsafe.StringData(s), len(s)))
}

// expandCPESet calls fn for each VEX CPE_ID in ref.
func (idx *Index) expandCPESet(ref uint32, fn func(cpeID uint32)) {
	if (ref & CPESetPooledBit) == 0 {
		fn(ref)
		return
	}
	poolIdx := ref & CPESetIndexMask
	wordsPer := idx.hdr.WordsPerCPEMask
	base := poolIdx * wordsPer
	words := idx.maskPool[base : base+wordsPer]
	for wIdx, word := range words {
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			fn(uint32(wIdx*64 + bit))
			word &= word - 1
		}
	}
}
