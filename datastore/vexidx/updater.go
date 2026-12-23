package vexidx

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	latestArchiveFile = "archive_latest.txt"
	changesCSVFile    = "changes.csv"
	deletionsCSVFile  = "deletions.csv"
	lookBackToYear    = 2015
)

var cvePathPattern = regexp.MustCompile(`^\d{4}/(cve-\d{4}-\d{4,})\.json$`)

// UpdateOptions configures full or incremental .vexidx updates.
type UpdateOptions struct {
	DBPath               string
	BaseURL              string
	ArchivePath          string // optional local .tar.zst file for offline builds
	Client               *http.Client
	ArchiveTimeout       time.Duration
	IgnoreKernelPackages bool
	ForceFullRebuild     bool
}

// UpdateResult reports metrics from a full or incremental .vexidx update.
type UpdateResult struct {
	Incremental    bool
	NoChanges      bool
	DocsAdded      int
	DocsDeleted    int
	PreviousUpdate time.Time
}

// CheckWritable verifies that dbPath's parent directory exists (creating it if
// needed) and allows creating dbPath+".tmp" before expensive network I/O begins.
func CheckWritable(dbPath string) error {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	probe, err := os.CreateTemp(dir, ".vexidx-writecheck-*")
	if err != nil {
		return err
	}
	name := probe.Name()
	_ = probe.Close()
	return os.Remove(name)
}

// BuildFromTarZstFile builds a .vexidx file directly from a local .tar.zst CSAF VEX archive.
func BuildFromTarZstFile(ctx context.Context, archivePath, outPath string, meta BuildMetadata) (int, error) {
	if err := CheckWritable(outPath); err != nil {
		return 0, err
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	if meta.FeedTimestamp.IsZero() {
		if st, sErr := f.Stat(); sErr == nil {
			meta.FeedTimestamp = st.ModTime().UTC()
		} else {
			meta.FeedTimestamp = time.Now().UTC()
		}
	}
	b, err := NewBuilder(meta)
	if err != nil {
		return 0, err
	}
	count, err := streamTarZstIntoBuilder(ctx, f, b, nil)
	if err != nil {
		return count, err
	}
	if err := b.WriteFile(outPath); err != nil {
		return count, err
	}
	return count, nil
}

// Sync updates or creates a .vexidx file from either a local ArchivePath or a
// remote Red Hat VEX CSAF feed (using incremental changes.csv/deletions.csv
// copy-on-write compaction when a compatible index already exists).
func Sync(ctx context.Context, opts UpdateOptions) (UpdateResult, error) {
	var res UpdateResult
	if opts.DBPath == "" {
		return res, errors.New("vexidx: DBPath is required")
	}
	if err := CheckWritable(opts.DBPath); err != nil {
		return res, err
	}

	baseURLStr := DefaultBaseURL
	if opts.BaseURL != "" {
		baseURLStr = opts.BaseURL
	}
	if !strings.HasSuffix(baseURLStr, "/") {
		baseURLStr += "/"
	}
	baseURL, err := url.Parse(baseURLStr)
	if err != nil {
		return res, fmt.Errorf("vexidx: invalid base URL %q: %w", baseURLStr, err)
	}

	if opts.ArchivePath != "" {
		n, err := BuildFromTarZstFile(ctx, opts.ArchivePath, opts.DBPath, BuildMetadata{
			BaseURL:              baseURL.String(),
			IgnoreKernelPackages: opts.IgnoreKernelPackages,
		})
		res.DocsAdded = n
		return res, err
	}

	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Minute}
	}
	archiveTimeout := opts.ArchiveTimeout
	if archiveTimeout <= 0 {
		archiveTimeout = 10 * time.Minute
	}

	// Attempt to open an existing .vexidx for incremental copy-on-write compaction.
	var oldIdx *Index
	if !opts.ForceFullRebuild {
		if existing, openErr := Open(opts.DBPath); openErr == nil {
			st := existing.Stats()
			res.PreviousUpdate = st.FeedTimestamp
			if !st.FeedTimestamp.IsZero() &&
				st.IgnoreKernelPkgs == opts.IgnoreKernelPackages &&
				(st.BaseURL == "" || st.BaseURL == baseURL.String()) {
				oldIdx = existing
			} else {
				_ = existing.Close()
			}
		}
	}
	defer func() {
		if oldIdx != nil {
			_ = oldIdx.Close()
		}
	}()

	if oldIdx != nil {
		return syncIncremental(ctx, oldIdx, opts, baseURL, client)
	}
	return syncFull(ctx, opts, baseURL, client, archiveTimeout)
}

func syncIncremental(
	ctx context.Context,
	oldIdx *Index,
	opts UpdateOptions,
	baseURL *url.URL,
	client *http.Client,
) (UpdateResult, error) {
	oldStats := oldIdx.Stats()
	res := UpdateResult{
		Incremental:    true,
		PreviousUpdate: oldStats.FeedTimestamp,
	}

	requestStart := time.Now().UTC()
	meta := BuildMetadata{
		FeedTimestamp:        requestStart,
		ChangesETag:          oldStats.ChangesETag,
		DeletionsETag:        oldStats.DeletionsETag,
		BaseURL:              baseURL.String(),
		IgnoreKernelPackages: opts.IgnoreKernelPackages,
	}
	b, err := NewBuilder(meta)
	if err != nil {
		return res, err
	}

	skipDocIDs := make(map[string]bool)
	changedFiles := make(map[string]bool)

	newChangesETag, changesModified, nChanged, err := applyChangesCSV(
		ctx, client, baseURL, oldStats.ChangesETag, oldStats.FeedTimestamp, b, changedFiles, skipDocIDs,
	)
	if err != nil {
		return res, err
	}
	b.meta.ChangesETag = newChangesETag

	newDeletionsETag, deletionsModified, nDeleted, err := applyDeletionsCSV(
		ctx, client, baseURL, oldStats.DeletionsETag, oldStats.FeedTimestamp, b, changedFiles, skipDocIDs,
	)
	if err != nil {
		return res, err
	}
	b.meta.DeletionsETag = newDeletionsETag

	res.DocsAdded = nChanged
	res.DocsDeleted = nDeleted

	if !changesModified && !deletionsModified {
		res.NoChanges = true
		return res, nil
	}
	if nChanged == 0 && nDeleted == 0 &&
		newChangesETag == oldStats.ChangesETag &&
		newDeletionsETag == oldStats.DeletionsETag {
		res.NoChanges = true
		return res, nil
	}

	if err := b.ImportFromIndex(oldIdx, skipDocIDs); err != nil {
		return res, fmt.Errorf("vexidx: carry-forward compaction: %w", err)
	}
	if err := oldIdx.Close(); err != nil {
		return res, err
	}

	if err := b.WriteFile(opts.DBPath); err != nil {
		return res, err
	}
	return res, nil
}

func syncFull(
	ctx context.Context,
	opts UpdateOptions,
	baseURL *url.URL,
	client *http.Client,
	archiveTimeout time.Duration,
) (UpdateResult, error) {
	var res UpdateResult

	archiveURL, archiveModTime, err := discoverArchive(ctx, client, baseURL)
	if err != nil {
		return res, err
	}

	requestStart := time.Now().UTC()
	meta := BuildMetadata{
		FeedTimestamp:        requestStart,
		BaseURL:              baseURL.String(),
		IgnoreKernelPackages: opts.IgnoreKernelPackages,
	}
	b, err := NewBuilder(meta)
	if err != nil {
		return res, err
	}

	changedFiles := make(map[string]bool)
	skipDocIDs := make(map[string]bool)

	changesETag, _, nChanged, err := applyChangesCSV(
		ctx, client, baseURL, "", archiveModTime, b, changedFiles, skipDocIDs,
	)
	if err != nil {
		return res, err
	}
	b.meta.ChangesETag = changesETag

	deletionsETag, _, nDeleted, err := applyDeletionsCSV(
		ctx, client, baseURL, "", archiveModTime, b, changedFiles, skipDocIDs,
	)
	if err != nil {
		return res, err
	}
	b.meta.DeletionsETag = deletionsETag

	rctx, cancel := context.WithTimeout(ctx, archiveTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(rctx, http.MethodGet, archiveURL.String(), nil)
	if err != nil {
		return res, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return res, fmt.Errorf("vexidx: archive GET %s returned %s", archiveURL, resp.Status)
	}

	nArchive, err := streamTarZstIntoBuilder(rctx, resp.Body, b, changedFiles)
	if err != nil {
		return res, err
	}

	res.DocsAdded = nChanged + nArchive
	res.DocsDeleted = nDeleted

	if err := b.WriteFile(opts.DBPath); err != nil {
		return res, err
	}
	return res, nil
}

func discoverArchive(ctx context.Context, client *http.Client, baseURL *url.URL) (*url.URL, time.Time, error) {
	latestURL, err := baseURL.Parse(latestArchiveFile)
	if err != nil {
		return nil, time.Time{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, latestURL.String(), nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("vexidx: %s returned %s", latestURL, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return nil, time.Time{}, err
	}
	archiveName := strings.TrimSpace(string(body))
	if archiveName == "" {
		return nil, time.Time{}, errors.New("vexidx: empty archive_latest.txt")
	}
	archiveURL, err := baseURL.Parse(archiveName)
	if err != nil {
		return nil, time.Time{}, err
	}

	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, archiveURL.String(), nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	headResp, err := client.Do(headReq)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("vexidx: HEAD %s returned %s", archiveURL, headResp.Status)
	}
	var modTime time.Time
	if lm := headResp.Header.Get("Last-Modified"); lm != "" {
		modTime, err = time.Parse(http.TimeFormat, lm)
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("vexidx: parse Last-Modified %q: %w", lm, err)
		}
	}
	return archiveURL, modTime, nil
}

func applyChangesCSV(
	ctx context.Context,
	client *http.Client,
	baseURL *url.URL,
	prevETag string,
	since time.Time,
	b *Builder,
	changedFiles map[string]bool,
	skipDocIDs map[string]bool,
) (newETag string, modified bool, count int, err error) {
	u, err := baseURL.Parse(changesCSVFile)
	if err != nil {
		return prevETag, false, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return prevETag, false, 0, err
	}
	if prevETag != "" {
		req.Header.Set("If-None-Match", prevETag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return prevETag, false, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return prevETag, false, 0, nil
	}
	if resp.StatusCode != http.StatusOK {
		return prevETag, false, 0, fmt.Errorf("vexidx: changes.csv returned %s", resp.Status)
	}
	etag := resp.Header.Get("ETag")
	if prevETag != "" && etag == prevETag {
		return prevETag, false, 0, nil
	}

	csvBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return prevETag, false, 0, err
	}

	rd := csv.NewReader(bytes.NewReader(csvBytes))
	rd.FieldsPerRecord = 2
	rd.ReuseRecord = true

	var docBuf bytes.Buffer
	for {
		rec, rErr := rd.Read()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return prevETag, false, count, fmt.Errorf("vexidx: parse changes.csv: %w", rErr)
		}
		cvePath, uTime := rec[0], rec[1]
		year, yErr := strconv.ParseInt(path.Dir(cvePath), 10, 64)
		if yErr != nil {
			return prevETag, false, count, fmt.Errorf("vexidx: parse year in changes.csv %q: %w", cvePath, yErr)
		}
		if year < lookBackToYear {
			continue
		}
		updatedAt, tErr := time.Parse(time.RFC3339, uTime)
		if tErr != nil {
			return prevETag, false, count, fmt.Errorf("vexidx: parse timestamp in changes.csv %q: %w", uTime, tErr)
		}
		if !since.IsZero() && updatedAt.Before(since) {
			continue
		}

		changedFiles[path.Base(cvePath)] = true
		if cveID, ok := extractCVEIDFromPath(cvePath); ok {
			skipDocIDs[cveID] = true
		}

		advURL, uErr := baseURL.Parse(cvePath)
		if uErr != nil {
			return prevETag, false, count, uErr
		}
		docBuf.Reset()
		if err := fetchIntoBuffer(ctx, client, advURL.String(), &docBuf); err != nil {
			return prevETag, false, count, err
		}
		if err := b.AddDocument(docBuf.Bytes()); err != nil {
			return prevETag, false, count, fmt.Errorf("vexidx: parse advisory %s: %w", cvePath, err)
		}
		count++
	}

	return etag, true, count, nil
}

func applyDeletionsCSV(
	ctx context.Context,
	client *http.Client,
	baseURL *url.URL,
	prevETag string,
	since time.Time,
	b *Builder,
	changedFiles map[string]bool,
	skipDocIDs map[string]bool,
) (newETag string, modified bool, count int, err error) {
	u, err := baseURL.Parse(deletionsCSVFile)
	if err != nil {
		return prevETag, false, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return prevETag, false, 0, err
	}
	if prevETag != "" {
		req.Header.Set("If-None-Match", prevETag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return prevETag, false, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return prevETag, false, 0, nil
	}
	if resp.StatusCode != http.StatusOK {
		return prevETag, false, 0, fmt.Errorf("vexidx: deletions.csv returned %s", resp.Status)
	}
	etag := resp.Header.Get("ETag")
	if prevETag != "" && etag == prevETag {
		return prevETag, false, 0, nil
	}

	rd := csv.NewReader(resp.Body)
	rd.FieldsPerRecord = 2
	rd.ReuseRecord = true

	for {
		rec, rErr := rd.Read()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return prevETag, false, count, fmt.Errorf("vexidx: parse deletions.csv: %w", rErr)
		}
		cvePath, uTime := rec[0], rec[1]
		updatedAt, tErr := time.Parse(time.RFC3339, uTime)
		if tErr != nil {
			return prevETag, false, count, fmt.Errorf("vexidx: parse timestamp in deletions.csv %q: %w", uTime, tErr)
		}
		if !since.IsZero() && updatedAt.Before(since) {
			continue
		}

		changedFiles[path.Base(cvePath)] = true
		if cveID, ok := extractCVEIDFromPath(cvePath); ok {
			skipDocIDs[cveID] = true
			b.DeleteDocument(cveID)
			count++
		}
	}
	return etag, true, count, nil
}

func extractCVEIDFromPath(cvePath string) (string, bool) {
	ms := cvePathPattern.FindStringSubmatch(cvePath)
	if len(ms) != 2 {
		return "", false
	}
	return strings.ToUpper(ms[1]), true
}

func fetchIntoBuffer(ctx context.Context, client *http.Client, rawURL string, buf *bytes.Buffer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vexidx: GET %s returned %s", rawURL, resp.Status)
	}
	if resp.ContentLength > 0 {
		buf.Grow(int(resp.ContentLength))
	}
	_, err = buf.ReadFrom(resp.Body)
	return err
}

func streamTarZstIntoBuilder(ctx context.Context, r io.Reader, b *Builder, skipBaseNames map[string]bool) (int, error) {
	zr, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return 0, fmt.Errorf("vexidx: init zstd reader: %w", err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	var docBuf bytes.Buffer
	count := 0

	for {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return count, fmt.Errorf("vexidx: read tar entry: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		dir := path.Dir(hdr.Name)
		if dir == "." {
			continue
		}
		year, err := strconv.ParseInt(dir, 10, 64)
		if err != nil {
			return count, fmt.Errorf("vexidx: parse archive year %q: %w", hdr.Name, err)
		}
		if year < lookBackToYear {
			continue
		}
		if skipBaseNames != nil && skipBaseNames[path.Base(hdr.Name)] {
			continue
		}

		docBuf.Reset()
		if hdr.Size > 0 {
			docBuf.Grow(int(hdr.Size))
		}
		if _, err := docBuf.ReadFrom(tr); err != nil {
			return count, fmt.Errorf("vexidx: read %s: %w", hdr.Name, err)
		}
		if err := b.AddDocument(docBuf.Bytes()); err != nil {
			return count, fmt.Errorf("vexidx: parse %s: %w", hdr.Name, err)
		}
		count++
	}

	return count, nil
}
