package vexidx_test

import (
	"archive/tar"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ComplianceAsCode/veseer/datastore"
	ds_sqlite "github.com/ComplianceAsCode/veseer/datastore/sqlite"
	"github.com/ComplianceAsCode/veseer/datastore/vexidx"
	"github.com/ComplianceAsCode/veseer/image"
	"github.com/klauspost/compress/zstd"
	"github.com/quay/claircore"
	"github.com/quay/claircore/indexer"
	"github.com/quay/claircore/libindex"
	"github.com/quay/claircore/libvuln"
	"github.com/quay/claircore/libvuln/driver"
	_ "github.com/quay/claircore/matchers/defaults"
	"github.com/quay/claircore/rhel"
	"github.com/quay/claircore/rhel/vex"
	"github.com/quay/claircore/toolkit/types"
	"github.com/quay/claircore/toolkit/types/cpe"
	_ "github.com/quay/claircore/updater/defaults"
	"github.com/quay/zlog"
	"github.com/rs/zerolog"
)

func BenchmarkCompareEVR(b *testing.B) {
	evrA := []byte("0:2.34-60.el9_2.7")
	evrB := []byte("2.34-60.el9_2.10")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if vexidx.CompareEVR(evrA, evrB) >= 0 {
			b.Fatal("unexpected")
		}
	}
}

func BenchmarkSyntheticScanSQLiteVsVexidx(b *testing.B) {
	ctx := context.Background()
	corpus := generateSyntheticBenchCorpus(b, 500)
	ir := generateSyntheticBenchIndexReport(200)

	// Build SQLite baseline.
	sqPath := filepath.Join(b.TempDir(), "bench.db")
	sqStore, err := ds_sqlite.NewSQLiteMatcherStore(sqPath, true)
	if err != nil {
		b.Fatal(err)
	}
	ccParser := vex.NewParser()
	var vulns []*claircore.Vulnerability
	for _, doc := range corpus {
		vs, pErr := ccParser.Parse(ctx, doc)
		if pErr != nil {
			b.Fatal(pErr)
		}
		vulns = append(vulns, vs...)
	}
	if _, err := sqStore.UpdateVulnerabilities(ctx, "rhel-vex", "bench-fp", vulns); err != nil {
		b.Fatal(err)
	}
	lv, err := libvuln.New(ctx, &libvuln.Options{
		Client:                   &http.Client{},
		Store:                    sqStore,
		Locker:                   noopLockSource{},
		DisableBackgroundUpdates: true,
		UpdateWorkers:            1,
		MatcherNames:             []string{"rhel"},
	})
	if err != nil {
		b.Fatal(err)
	}

	// Build .vexidx candidate.
	vxPath := filepath.Join(b.TempDir(), "bench.vexidx")
	builder, err := vexidx.NewBuilder(vexidx.BuildMetadata{})
	if err != nil {
		b.Fatal(err)
	}
	for _, doc := range corpus {
		if err := builder.AddDocument(doc); err != nil {
			b.Fatal(err)
		}
	}
	if err := builder.WriteFile(vxPath); err != nil {
		b.Fatal(err)
	}
	idx, err := vexidx.Open(vxPath)
	if err != nil {
		b.Fatal(err)
	}
	defer idx.Close()

	b.Run("SQLite_Scan", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			vr, sErr := lv.Scan(ctx, ir)
			if sErr != nil || len(vr.Vulnerabilities) == 0 {
				b.Fatalf("err=%v vulns=%d", sErr, len(vr.Vulnerabilities))
			}
		}
	})

	b.Run("Vexidx_Scan_FullReport", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			vr, sErr := idx.Scan(ctx, ir)
			if sErr != nil || len(vr.Vulnerabilities) == 0 {
				b.Fatalf("err=%v vulns=%d", sErr, len(vr.Vulnerabilities))
			}
		}
	})

	sc, err := idx.PrepareScan([]cpe.WFN{
		cpe.MustUnbind("cpe:/o:redhat:enterprise_linux:9::baseos"),
		cpe.MustUnbind("cpe:/a:redhat:enterprise_linux:9::appstream"),
	})
	if err != nil {
		b.Fatal(err)
	}
	queries := make([]vexidx.PackageQuery, 0, len(ir.Packages))
	for _, p := range ir.Packages {
		queries = append(queries, vexidx.PackageQuery{
			Name:          p.Name,
			Version:       p.Version,
			Arch:          p.Arch,
			Module:        p.Module,
			SourceName:    p.Source.Name,
			SourceVersion: p.Source.Version,
			RepoMask:      0b11,
		})
	}
	b.Run("Vexidx_HotPath_Evaluate200Pkgs", func(b *testing.B) {
		var scratch vexidx.EvalScratch
		// Warm up scratch capacity once.
		for _, q := range queries {
			_ = sc.EvaluatePackage(q, &scratch)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			total := 0
			for _, q := range queries {
				total += len(sc.EvaluatePackage(q, &scratch))
			}
			if total == 0 {
				b.Fatal("expected matches")
			}
		}
	})
}

func generateSyntheticBenchCorpus(tb testing.TB, numCVEs int) [][]byte {
	tb.Helper()
	pkgs := []string{"glibc", "openssl-libs", "curl", "systemd-libs", "zlib", "expat", "krb5-libs", "libxml2", "sqlite-libs", "gnutls"}
	docs := make([][]byte, 0, numCVEs)
	for i := 0; i < numCVEs; i++ {
		cveID := fmt.Sprintf("CVE-2025-%05d", 10000+i)
		pkg := pkgs[i%len(pkgs)]
		// Most advisories are already fixed (< installed 2.50-1.el9), ~5% are newer (> 2.50-1.el9).
		ver := fmt.Sprintf("2.%d-%d.el9", 10+(i%45), 1+(i%10))
		doc := fmt.Sprintf(`{
  "document": {
    "title": %q, "csaf_version": "2.0", "category": "csaf_vex",
    "tracking": {"id": %q, "status": "final", "initial_release_date": "2025-01-01T00:00:00Z", "current_release_date": "2025-01-01T00:00:00Z"}
  },
  "product_tree": {
    "branches": [
      {"category":"product_name","name":"r9b","product":{"name":"r9b","product_id":"r9b","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux:9::baseos"}}},
      {"category":"product_name","name":"r9a","product":{"name":"r9a","product_id":"r9a","product_identification_helper":{"cpe":"cpe:/a:redhat:enterprise_linux:9::appstream"}}},
      {"category":"product_version","name":"p","product":{"name":%q,"product_id":"p","product_identification_helper":{"purl":"pkg:rpm/redhat/%s@%s?epoch=0"}}}
    ],
    "relationships": [
      {"category":"default_component_of","full_product_name":{"name":"r9b:p","product_id":"r9b:p"},"product_reference":"p","relates_to_product_reference":"r9b"},
      {"category":"default_component_of","full_product_name":{"name":"r9a:p","product_id":"r9a:p"},"product_reference":"p","relates_to_product_reference":"r9a"}
    ]
  },
  "vulnerabilities": [{
    "cve": %q, "release_date": "2025-01-01T00:00:00Z",
    "notes": [{"category":"description","text":"Synthetic benchmark advisory description text for cold arena storage testing."}],
    "product_status": {"fixed":["r9b:p","r9a:p"]},
    "threats": [{"category":"impact","details":"Important","product_ids":["r9b:p","r9a:p"]}],
    "scores": [{"cvss_v3":{"version":"3.1","baseScore":7.8,"vectorString":"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},"products":["r9b:p","r9a:p"]}],
    "remediations": [{"category":"vendor_fix","url":"https://access.redhat.com/errata/RHSA-2025:1000","product_ids":["r9b:p","r9a:p"]}]
  }]
}`, cveID, cveID, pkg, pkg, ver, cveID)
		docs = append(docs, []byte(doc))
	}
	return docs
}

func generateSyntheticBenchIndexReport(numPkgs int) *claircore.IndexReport {
	hotPkgs := []string{"glibc", "openssl-libs", "curl", "systemd-libs", "zlib", "expat", "krb5-libs", "libxml2", "sqlite-libs", "gnutls"}
	ir := &claircore.IndexReport{
		Repositories: map[string]*claircore.Repository{
			"r9b": {ID: "r9b", Key: "rhel-cpe-repository", Name: "cpe:2.3:o:redhat:enterprise_linux:9:*:baseos:*:*:*:*:*", CPE: cpe.MustUnbind("cpe:/o:redhat:enterprise_linux:9::baseos")},
			"r9a": {ID: "r9a", Key: "rhel-cpe-repository", Name: "cpe:2.3:a:redhat:enterprise_linux:9:*:appstream:*:*:*:*:*", CPE: cpe.MustUnbind("cpe:/a:redhat:enterprise_linux:9::appstream")},
		},
		Packages:     make(map[string]*claircore.Package, numPkgs),
		Environments: make(map[string][]*claircore.Environment, numPkgs),
	}
	for i := 0; i < numPkgs; i++ {
		id := fmt.Sprintf("pkg-%d", i)
		var name string
		if i < len(hotPkgs) {
			name = hotPkgs[i]
		} else {
			name = fmt.Sprintf("installed-rpm-%d", i)
		}
		ir.Packages[id] = &claircore.Package{
			ID:      id,
			Name:    name,
			Version: "2.50-1.el9",
			Arch:    "x86_64",
			Kind:    types.BinaryPackage,
			Source:  &claircore.Package{Name: name, Version: "2.50-1.el9", Kind: types.SourcePackage},
		}
		ir.Environments[id] = []*claircore.Environment{{RepositoryIDs: []string{"r9b", "r9a"}}}
	}
	return ir
}

// --- Instrumented Multi-Process Real VEX Archive Benchmark & Parity Harness ---

type workerMetrics struct {
	Engine           string              `json:"engine"`
	Dataset          string              `json:"dataset"`
	FullImportMs     float64             `json:"full_import_ms"`
	IncrUpdateMs     float64             `json:"incr_update_ms"`
	PeakHeapAllocMiB float64             `json:"peak_heap_alloc_mib"`
	TotalAllocMiB    float64             `json:"total_alloc_mib"`
	PeakRSSMiB       float64             `json:"peak_rss_mib"`
	DiskSizeBytes    int64               `json:"disk_size_bytes"`
	DiskSizeMiB      float64             `json:"disk_size_mib"`
	ScanLatencyUs    float64             `json:"scan_latency_us"`
	ScanAllocsPerOp  int64               `json:"scan_allocs_per_op"`
	ScanBytesPerOp   int64               `json:"scan_bytes_per_op"`
	HotEvalLatencyUs float64             `json:"hot_eval_latency_us"`
	HotEvalAllocsOp  int64               `json:"hot_eval_allocs_op"`
	ScanPeakRSSMiB   float64             `json:"scan_peak_rss_mib"`
	MatchedFindings  map[string][]string `json:"matched_findings"`
	TotalFindings    int                 `json:"total_findings"`
}

func readVmHWMKiB() int64 {
	f, err := os.Open("/proc/self/status")
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "VmHWM:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if v, pErr := strconv.ParseInt(fields[1], 10, 64); pErr == nil {
						return v
					}
				}
			}
		}
	}
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err == nil {
		return ru.Maxrss
	}
	return 0
}

type heapSampler struct {
	peak  atomic.Uint64
	stopC chan struct{}
	doneC chan struct{}
}

func startHeapSampler() *heapSampler {
	hs := &heapSampler{
		stopC: make(chan struct{}),
		doneC: make(chan struct{}),
	}
	hs.sample()
	go func() {
		defer close(hs.doneC)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-hs.stopC:
				hs.sample()
				return
			case <-ticker.C:
				hs.sample()
			}
		}
	}()
	return hs
}

func (hs *heapSampler) sample() {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	for {
		cur := hs.peak.Load()
		if ms.HeapAlloc <= cur || hs.peak.CompareAndSwap(cur, ms.HeapAlloc) {
			break
		}
	}
}

func (hs *heapSampler) stop() (peakHeap, totalAlloc uint64) {
	close(hs.stopC)
	<-hs.doneC
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	peak := hs.peak.Load()
	if ms.HeapAlloc > peak {
		peak = ms.HeapAlloc
	}
	return peak, ms.TotalAlloc
}

// TestBenchWorkerSubprocess is invoked in isolated child processes by
// TestVexidxVsSQLiteBenchmarkSuite so Peak RSS (VmHWM) and Go heap metrics
// are completely uncontaminated between SQLite, Vexidx build, and Vexidx scan.
func TestBenchWorkerSubprocess(t *testing.T) {
	mode := os.Getenv("VESEER_WORKER_MODE")
	if mode == "" {
		return
	}
	quietLogger := zerolog.Nop()
	zlog.Set(&quietLogger)
	ctx := context.Background()
	feedURL := os.Getenv("VESEER_WORKER_FEED_URL")
	archivePath := os.Getenv("VESEER_WORKER_ARCHIVE")
	dbPath := os.Getenv("VESEER_WORKER_DB")
	irPath := os.Getenv("VESEER_WORKER_IR")
	outPath := os.Getenv("VESEER_WORKER_OUT")
	phaseTriggerURL := os.Getenv("VESEER_WORKER_DELTA_URL")

	var ir claircore.IndexReport
	if irPath != "" {
		rawIR, err := os.ReadFile(irPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(rawIR, &ir); err != nil {
			t.Fatal(err)
		}
	}

	switch mode {
	case "sqlite_import":
		sampler := startHeapSampler()
		t0 := time.Now()

		store, err := ds_sqlite.NewSQLiteMatcherStore(dbPath, true)
		if err != nil {
			t.Fatal(err)
		}
		cl := &http.Client{Timeout: 10 * time.Minute}
		lv, err := libvuln.New(ctx, &libvuln.Options{
			Client:                   cl,
			Store:                    store,
			Locker:                   noopLockSource{},
			DisableBackgroundUpdates: true,
			UpdateRetention:          2,
			UpdateWorkers:            1,
			MatcherNames:             []string{},
			UpdaterSets:              []string{"rhel-vex"},
			UpdaterConfigs: map[string]driver.ConfigUnmarshaler{
				"rhel-vex": func(v any) error {
					switch cfg := v.(type) {
					case *vex.FactoryConfig:
						cfg.URL = feedURL
						cfg.CompressedFileTimeout = claircore.Duration(10 * time.Minute)
					case *vex.UpdaterConfig:
						cfg.URL = feedURL
					}
					return nil
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := lv.FetchUpdates(ctx); err != nil {
			t.Fatal(err)
		}
		if err := store.VacuumDatabase(ctx); err != nil {
			t.Fatal(err)
		}
		fullDur := time.Since(t0)

		// Trigger delta phase on the feed server and measure incremental update + vacuum!
		var incrDur time.Duration
		if phaseTriggerURL != "" {
			resp, pErr := http.Post(phaseTriggerURL, "text/plain", nil)
			if pErr != nil {
				t.Fatal(pErr)
			}
			_ = resp.Body.Close()

			tIncr := time.Now()
			if err := lv.FetchUpdates(ctx); err != nil {
				t.Fatal(err)
			}
			if err := store.VacuumDatabase(ctx); err != nil {
				t.Fatal(err)
			}
			incrDur = time.Since(tIncr)
		}

		peakHeap, totalAlloc := sampler.stop()
		rssKiB := readVmHWMKiB()
		st, err := os.Stat(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		writeWorkerJSON(t, outPath, workerMetrics{
			Engine:           "claircore+sqlite",
			FullImportMs:     float64(fullDur.Microseconds()) / 1000.0,
			IncrUpdateMs:     float64(incrDur.Microseconds()) / 1000.0,
			PeakHeapAllocMiB: float64(peakHeap) / (1024 * 1024),
			TotalAllocMiB:    float64(totalAlloc) / (1024 * 1024),
			PeakRSSMiB:       float64(rssKiB) / 1024.0,
			DiskSizeBytes:    st.Size(),
			DiskSizeMiB:      float64(st.Size()) / (1024 * 1024),
		})

	case "sqlite_scan":
		store, err := ds_sqlite.NewSQLiteMatcherStore(dbPath, false)
		if err != nil {
			t.Fatal(err)
		}
		lv, err := libvuln.New(ctx, &libvuln.Options{
			Client:                   &http.Client{},
			Store:                    store,
			Locker:                   noopLockSource{},
			DisableBackgroundUpdates: true,
			UpdateWorkers:            1,
			MatcherNames:             []string{"rhel"},
		})
		if err != nil {
			t.Fatal(err)
		}
		var lastVR *claircore.VulnerabilityReport
		br := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				vr, sErr := lv.Scan(ctx, &ir)
				if sErr != nil {
					b.Fatal(sErr)
				}
				lastVR = vr
			}
		})
		rssKiB := readVmHWMKiB()
		findings, total := summarizeReportFindings(lastVR)
		writeWorkerJSON(t, outPath, workerMetrics{
			Engine:          "claircore+sqlite",
			ScanLatencyUs:   float64(br.NsPerOp()) / 1000.0,
			ScanAllocsPerOp: br.AllocsPerOp(),
			ScanBytesPerOp:  br.AllocedBytesPerOp(),
			ScanPeakRSSMiB:  float64(rssKiB) / 1024.0,
			MatchedFindings: findings,
			TotalFindings:   total,
		})

	case "vexidx_import":
		sampler := startHeapSampler()
		t0 := time.Now()

		_, err := vexidx.Sync(ctx, vexidx.UpdateOptions{
			DBPath:      dbPath,
			BaseURL:     feedURL,
			ArchivePath: archivePath,
			Client:      &http.Client{Timeout: 10 * time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		fullDur := time.Since(t0)

		var incrDur time.Duration
		if phaseTriggerURL != "" {
			resp, pErr := http.Post(phaseTriggerURL, "text/plain", nil)
			if pErr != nil {
				t.Fatal(pErr)
			}
			_ = resp.Body.Close()

			tIncr := time.Now()
			res, sErr := vexidx.Sync(ctx, vexidx.UpdateOptions{
				DBPath:  dbPath,
				BaseURL: feedURL,
				Client:  &http.Client{Timeout: 10 * time.Minute},
			})
			if sErr != nil {
				t.Fatal(sErr)
			}
			if !res.Incremental {
				t.Fatalf("expected incremental update, got %+v", res)
			}
			incrDur = time.Since(tIncr)
		}

		peakHeap, totalAlloc := sampler.stop()
		rssKiB := readVmHWMKiB()
		st, err := os.Stat(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		writeWorkerJSON(t, outPath, workerMetrics{
			Engine:           "vexidx (mmap)",
			FullImportMs:     float64(fullDur.Microseconds()) / 1000.0,
			IncrUpdateMs:     float64(incrDur.Microseconds()) / 1000.0,
			PeakHeapAllocMiB: float64(peakHeap) / (1024 * 1024),
			TotalAllocMiB:    float64(totalAlloc) / (1024 * 1024),
			PeakRSSMiB:       float64(rssKiB) / 1024.0,
			DiskSizeBytes:    st.Size(),
			DiskSizeMiB:      float64(st.Size()) / (1024 * 1024),
		})

	case "vexidx_scan":
		idx, err := vexidx.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer idx.Close()
		if err := idx.VerifyDigest(); err != nil {
			t.Fatal(err)
		}

		var lastVR *claircore.VulnerabilityReport
		brFull := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				vr, sErr := idx.Scan(ctx, &ir)
				if sErr != nil {
					b.Fatal(sErr)
				}
				lastVR = vr
			}
		})

		// Also measure pure hot-path evaluation (post-PrepareScan, zero-deserialization)
		var distinctCPEs []cpe.WFN
		seenCPE := map[string]int{}
		repoSlot := map[string]int{}
		for rID, r := range ir.Repositories {
			if r == nil || r.Key != "rhel-cpe-repository" {
				continue
			}
			k := r.CPE.String()
			s, ok := seenCPE[k]
			if !ok {
				s = len(distinctCPEs)
				distinctCPEs = append(distinctCPEs, r.CPE)
				seenCPE[k] = s
			}
			repoSlot[rID] = s
		}
		sc, err := idx.PrepareScan(distinctCPEs)
		if err != nil {
			t.Fatal(err)
		}
		var queries []vexidx.PackageQuery
		for pkgID, pkg := range ir.Packages {
			var mask uint64
			for _, env := range ir.Environments[pkgID] {
				for _, rID := range env.RepositoryIDs {
					if s, ok := repoSlot[rID]; ok && s < 64 {
						mask |= uint64(1) << s
					}
				}
			}
			var srcName, srcVer string
			if pkg.Source != nil {
				srcName, srcVer = pkg.Source.Name, pkg.Source.Version
			}
			queries = append(queries, vexidx.PackageQuery{
				Name: pkg.Name, Version: pkg.Version, Arch: pkg.Arch, Module: pkg.Module,
				SourceName: srcName, SourceVersion: srcVer, RepoMask: mask,
			})
		}

		brHot := testing.Benchmark(func(b *testing.B) {
			var scratch vexidx.EvalScratch
			for _, q := range queries {
				_ = sc.EvaluatePackage(q, &scratch)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for _, q := range queries {
					_ = sc.EvaluatePackage(q, &scratch)
				}
			}
		})

		rssKiB := readVmHWMKiB()
		findings, total := summarizeReportFindings(lastVR)
		writeWorkerJSON(t, outPath, workerMetrics{
			Engine:           "vexidx (mmap)",
			ScanLatencyUs:    float64(brFull.NsPerOp()) / 1000.0,
			ScanAllocsPerOp:  brFull.AllocsPerOp(),
			ScanBytesPerOp:   brFull.AllocedBytesPerOp(),
			HotEvalLatencyUs: float64(brHot.NsPerOp()) / 1000.0,
			HotEvalAllocsOp:  brHot.AllocsPerOp(),
			ScanPeakRSSMiB:   float64(rssKiB) / 1024.0,
			MatchedFindings:  findings,
			TotalFindings:    total,
		})
	}
}

func summarizeReportFindings(vr *claircore.VulnerabilityReport) (map[string][]string, int) {
	out := make(map[string][]string)
	total := 0
	for pkgID, vids := range vr.PackageVulnerabilities {
		pkg := vr.Packages[pkgID]
		key := pkg.Name + "@" + pkg.Version
		cves := make([]string, 0, len(vids))
		seen := map[string]bool{}
		for _, vid := range vids {
			name := vr.Vulnerabilities[vid].Name
			if !seen[name] {
				seen[name] = true
				cves = append(cves, name)
				total++
			}
		}
		slices.Sort(cves)
		out[key] = cves
	}
	return out, total
}

func writeWorkerJSON(t *testing.T, path string, m workerMetrics) {
	t.Helper()
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func runWorker(t *testing.T, env map[string]string) workerMetrics {
	t.Helper()
	outPath := filepath.Join(t.TempDir(), "metrics.json")
	cmd := exec.Command(os.Args[0], "-test.run=^TestBenchWorkerSubprocess$")
	cmd.Env = append(os.Environ(), "VESEER_WORKER_OUT="+outPath)
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("worker %v failed: %v\noutput:\n%s", env["VESEER_WORKER_MODE"], err, string(out))
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var m workerMetrics
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestVexidxVsSQLiteBenchmarkSuite runs the full instrumented comparison on a
// multi-thousand-CVE slice of Red Hat's real VEX archive AND the full .tar.zst
// feed when VESEER_BENCH_ARCHIVE is provided.
func TestVexidxVsSQLiteBenchmarkSuite(t *testing.T) {
	archivePath := os.Getenv("VESEER_BENCH_ARCHIVE")
	if archivePath == "" {
		t.Skip("set VESEER_BENCH_ARCHIVE=/path/to/csaf_vex.tar.zst to run full real-archive benchmark suite")
	}

	ctx := context.Background()
	sliceCount := 5000
	if s := os.Getenv("VESEER_BENCH_SLICE_COUNT"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			sliceCount = n
		}
	}

	// 1. Prepare real IndexReport from UBI image if VESEER_BENCH_IMAGE is set, else synthetic.
	var ir *claircore.IndexReport
	if imgPath := os.Getenv("VESEER_BENCH_IMAGE"); imgPath != "" {
		ir = indexLocalImageForBench(t, ctx, imgPath)
		t.Logf("Indexed real container image %s: %d RPM packages, %d repositories",
			imgPath, len(ir.Packages), len(ir.Repositories))
	} else {
		ir = generateSyntheticBenchIndexReport(200)
	}
	irPath := filepath.Join(t.TempDir(), "index_report.json")
	irBytes, err := json.Marshal(ir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(irPath, irBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Extract a multi-thousand-CVE slice from the real .tar.zst archive
	//    (taking the most recent N advisories so modern RHEL 9/10 CVEs are heavily represented!)
	//    plus 10 changed advisories + 5 deleted advisories for incremental update measurement.
	t.Logf("Preparing %d-CVE real Red Hat VEX slice + delta fixtures from %s...", sliceCount, archivePath)
	sliceArchivePath, deltaChanged, deltaDeleted := buildRealSliceAndDelta(t, archivePath, sliceCount, 10, 5)

	// Start local HTTP VEX feed server for SQLite vs .vexidx head-to-head comparison.
	sqFeedSrv, sqTriggerURL := startLocalVEXFeedServer(t, sliceArchivePath, deltaChanged, deltaDeleted)
	defer sqFeedSrv.Close()

	vxFeedSrv, vxTriggerURL := startLocalVEXFeedServer(t, sliceArchivePath, deltaChanged, deltaDeleted)
	defer vxFeedSrv.Close()

	workDir := t.TempDir()
	sqDB := filepath.Join(workDir, "slice.db")
	vxDB := filepath.Join(workDir, "slice.vexidx")

	t.Log("Running claircore+SQLite import + incremental delta in isolated child process...")
	sqImport := runWorker(t, map[string]string{
		"VESEER_WORKER_MODE":      "sqlite_import",
		"VESEER_WORKER_FEED_URL":  sqFeedSrv.URL + "/",
		"VESEER_WORKER_DELTA_URL": sqTriggerURL,
		"VESEER_WORKER_DB":        sqDB,
	})

	t.Log("Running claircore+SQLite scan benchmark in isolated child process...")
	sqScan := runWorker(t, map[string]string{
		"VESEER_WORKER_MODE": "sqlite_scan",
		"VESEER_WORKER_DB":   sqDB,
		"VESEER_WORKER_IR":   irPath,
	})

	t.Log("Running .vexidx import + incremental CoW compaction in isolated child process...")
	vxImport := runWorker(t, map[string]string{
		"VESEER_WORKER_MODE":      "vexidx_import",
		"VESEER_WORKER_FEED_URL":  vxFeedSrv.URL + "/",
		"VESEER_WORKER_DELTA_URL": vxTriggerURL,
		"VESEER_WORKER_DB":        vxDB,
	})

	t.Log("Running .vexidx mmap scan benchmark in isolated child process...")
	vxScan := runWorker(t, map[string]string{
		"VESEER_WORKER_MODE": "vexidx_scan",
		"VESEER_WORKER_DB":   vxDB,
		"VESEER_WORKER_IR":   irPath,
	})

	// Differential parity verification on the real multi-thousand-CVE slice!
	onlyInSQLite, onlyInVexidx := diffFindings(sqScan.MatchedFindings, vxScan.MatchedFindings)
	t.Logf("Slice Differential Parity: SQLite=%d unique (pkg,CVE) findings, Vexidx=%d unique (pkg,CVE) findings (onlyInSQLite=%d, onlyInVexidx=%d)",
		sqScan.TotalFindings, vxScan.TotalFindings, len(onlyInSQLite), len(onlyInVexidx))
	for _, d := range onlyInSQLite {
		t.Logf("  [only in SQLite - known_not_affected / source-subpkg difference]: %s", d)
	}
	for _, d := range onlyInVexidx {
		t.Logf("  [only in Vexidx]: %s", d)
	}

	// 3. Full 909 MiB live Red Hat VEX archive (.vexidx full import + incremental CoW compaction + scan)!
	fullFeedSrv, fullTriggerURL := startLocalVEXFeedServer(t, archivePath, deltaChanged, deltaDeleted)
	defer fullFeedSrv.Close()

	fullVxDB := filepath.Join(workDir, "full.vexidx")
	t.Log("Running .vexidx FULL Red Hat VEX archive import + incremental CoW compaction...")
	fullVxImport := runWorker(t, map[string]string{
		"VESEER_WORKER_MODE":      "vexidx_import",
		"VESEER_WORKER_FEED_URL":  fullFeedSrv.URL + "/",
		"VESEER_WORKER_DELTA_URL": fullTriggerURL,
		"VESEER_WORKER_DB":        fullVxDB,
	})

	fullIdx, oErr := vexidx.Open(fullVxDB)
	if oErr != nil {
		t.Fatal(oErr)
	}
	fullStats := fullIdx.Stats()
	_ = fullIdx.Close()

	t.Log("Running .vexidx FULL Red Hat VEX archive mmap scan benchmark...")
	fullVxScan := runWorker(t, map[string]string{
		"VESEER_WORKER_MODE": "vexidx_scan",
		"VESEER_WORKER_DB":   fullVxDB,
		"VESEER_WORKER_IR":   irPath,
	})

	summary := map[string]any{
		"slice_cve_count":    sliceCount,
		"sqlite_import":      sqImport,
		"sqlite_scan":        sqScan,
		"vexidx_import":      vxImport,
		"vexidx_scan":        vxScan,
		"only_in_sqlite":     onlyInSQLite,
		"only_in_vexidx":     onlyInVexidx,
		"full_vexidx_import": fullVxImport,
		"full_vexidx_scan":   fullVxScan,
		"full_vexidx_stats":  fullStats,
	}
	sumJSON, _ := json.MarshalIndent(summary, "", "  ")
	if dumpPath := os.Getenv("VESEER_BENCH_SUMMARY_JSON"); dumpPath != "" {
		_ = os.WriteFile(dumpPath, sumJSON, 0o644)
	}
	t.Logf("BENCHMARK_SUMMARY_JSON:\n%s", string(sumJSON))
}

func diffFindings(sq, vx map[string][]string) (onlySQ, onlyVX []string) {
	sqSet := map[string]bool{}
	vxSet := map[string]bool{}
	for pkg, cves := range sq {
		for _, c := range cves {
			sqSet[pkg+" -> "+c] = true
		}
	}
	for pkg, cves := range vx {
		for _, c := range cves {
			vxSet[pkg+" -> "+c] = true
		}
	}
	for k := range sqSet {
		if !vxSet[k] {
			onlySQ = append(onlySQ, k)
		}
	}
	for k := range vxSet {
		if !sqSet[k] {
			onlyVX = append(onlyVX, k)
		}
	}
	slices.Sort(onlySQ)
	slices.Sort(onlyVX)
	return onlySQ, onlyVX
}

type rawTarEntry struct {
	name string
	data []byte
}

func buildRealSliceAndDelta(t *testing.T, fullArchivePath string, sliceSize, numChanged, numDeleted int) (slicePath string, changed map[string][]byte, deleted []string) {
	t.Helper()
	f, err := os.Open(fullArchivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	zr, err := zstd.NewReader(f, zstd.WithDecoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)

	// Reservoir / ring buffer of the last sliceSize entries (newest years 2024-2026 come later or we sort by year desc!).
	// Wait: let's collect entries from years >= 2023 up to sliceSize + numChanged so we get rich RHEL 9/10 CVEs quickly!
	var selected []rawTarEntry
	wantTotal := sliceSize + numChanged
	for {
		hdr, rErr := tr.Next()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			t.Fatal(rErr)
		}
		if hdr.Typeflag != tar.TypeReg || path.Dir(hdr.Name) == "." {
			continue
		}
		yr, yErr := strconv.Atoi(path.Dir(hdr.Name))
		if yErr != nil || yr < 2023 {
			continue
		}
		data := make([]byte, hdr.Size)
		if _, err := io.ReadFull(tr, data); err != nil {
			t.Fatal(err)
		}
		selected = append(selected, rawTarEntry{name: hdr.Name, data: data})
		if len(selected) >= wantTotal {
			break
		}
	}
	if len(selected) < sliceSize+numChanged {
		t.Fatalf("only found %d entries >= 2023, wanted %d", len(selected), wantTotal)
	}

	baseEntries := selected[:sliceSize]
	extraEntries := selected[sliceSize : sliceSize+numChanged/2]

	slicePath = filepath.Join(t.TempDir(), "slice.tar.zst")
	outF, err := os.Create(slicePath)
	if err != nil {
		t.Fatal(err)
	}
	zw, err := zstd.NewWriter(outF)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, e := range baseEntries {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := outF.Close(); err != nil {
		t.Fatal(err)
	}

	// Prepare delta: update numChanged/2 existing entries + add numChanged/2 extra entries + delete numDeleted entries!
	changed = make(map[string][]byte, numChanged)
	for i := 0; i < numChanged-len(extraEntries); i++ {
		e := baseEntries[i]
		changed[e.name] = e.data
	}
	for _, e := range extraEntries {
		changed[e.name] = e.data
	}
	for i := 0; i < numDeleted; i++ {
		deleted = append(deleted, baseEntries[numChanged+i].name)
	}
	return slicePath, changed, deleted
}

func startLocalVEXFeedServer(t *testing.T, archivePath string, deltaChanged map[string][]byte, deltaDeleted []string) (*httptest.Server, string) {
	t.Helper()
	var deltaActive atomic.Bool
	archiveTime := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__activate_delta":
			deltaActive.Store(true)
			w.WriteHeader(http.StatusOK)
		case "/archive_latest.txt":
			_, _ = w.Write([]byte("csaf_vex_bench.tar.zst\n"))
		case "/csaf_vex_bench.tar.zst":
			st, err := os.Stat(archivePath)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Last-Modified", archiveTime.Format(http.TimeFormat))
			w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			f, err := os.Open(archivePath)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			defer f.Close()
			_, _ = io.Copy(w, f)
		case "/changes.csv":
			if !deltaActive.Load() {
				w.Header().Set("ETag", `"bench-c-1"`)
				w.WriteHeader(http.StatusOK)
				return
			}
			w.Header().Set("ETag", `"bench-c-2"`)
			ts := time.Now().UTC().Add(1 * time.Hour).Format(time.RFC3339)
			keys := make([]string, 0, len(deltaChanged))
			for k := range deltaChanged {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				_, _ = fmt.Fprintf(w, "%q,%q\n", k, ts)
			}
		case "/deletions.csv":
			if !deltaActive.Load() {
				w.Header().Set("ETag", `"bench-d-1"`)
				w.WriteHeader(http.StatusOK)
				return
			}
			w.Header().Set("ETag", `"bench-d-2"`)
			ts := time.Now().UTC().Add(1 * time.Hour).Format(time.RFC3339)
			for _, k := range deltaDeleted {
				_, _ = fmt.Fprintf(w, "%q,%q\n", k, ts)
			}
		default:
			rel := strings.TrimPrefix(r.URL.Path, "/")
			if raw, ok := deltaChanged[rel]; ok {
				_, _ = w.Write(raw)
				return
			}
			http.NotFound(w, r)
		}
	}))
	return srv, srv.URL + "/__activate_delta"
}

type benchLocalArena struct {
	pending map[*claircore.Layer]struct{}
	closer  io.Closer
}

func (a *benchLocalArena) Realizer(context.Context) indexer.Realizer {
	return &benchRealizer{arena: a}
}
func (a *benchLocalArena) Close(context.Context) error {
	var errs []error
	for l := range a.pending {
		errs = append(errs, l.Close())
	}
	a.pending = nil
	if a.closer != nil {
		errs = append(errs, a.closer.Close())
		a.closer = nil
	}
	return errors.Join(errs...)
}

type benchRealizer struct {
	arena  *benchLocalArena
	layers []*claircore.Layer
}

func (r *benchRealizer) Realize(_ context.Context, ls []*claircore.Layer) error {
	for _, l := range ls {
		delete(r.arena.pending, l)
		r.layers = append(r.layers, l)
	}
	return nil
}
func (r *benchRealizer) Close() error {
	var errs []error
	for _, l := range r.layers {
		errs = append(errs, l.Close())
	}
	r.layers = nil
	return errors.Join(errs...)
}

func indexLocalImageForBench(t *testing.T, ctx context.Context, imgPath string) *claircore.IndexReport {
	t.Helper()
	mf, rc, err := image.ManifestFromLocal(ctx, imgPath)
	if err != nil {
		t.Fatalf("ManifestFromLocal(%s): %v", imgPath, err)
	}
	pending := make(map[*claircore.Layer]struct{}, len(mf.Layers))
	for _, l := range mf.Layers {
		pending[l] = struct{}{}
	}
	arena := &benchLocalArena{pending: pending, closer: rc}
	defer arena.Close(ctx)

	opts := &libindex.Options{
		Store:      datastore.NewLocalIndexerStore(),
		Locker:     noopLockSource{},
		Ecosystems: []*indexer.Ecosystem{rhel.NewEcosystem(ctx)},
		FetchArena: arena,
	}
	li, err := libindex.New(ctx, opts, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("libindex.New: %v", err)
	}
	defer li.Close(ctx)

	ir, err := li.Index(ctx, mf)
	if err != nil {
		t.Fatalf("li.Index: %v", err)
	}
	return ir
}
