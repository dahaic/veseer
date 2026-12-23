package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ComplianceAsCode/veseer/datastore/vexidx"
)

const (
	backendAuto   = "auto"
	backendSQLite = "sqlite"
	backendVexidx = "vexidx"
)

func resolveBackend(backendFlag, dbPath string) (string, error) {
	switch backendFlag {
	case "", backendAuto:
		if strings.HasSuffix(strings.ToLower(dbPath), ".vexidx") {
			return backendVexidx, nil
		}
		if dbPath != "" && vexidx.HasMagicFile(dbPath) {
			return backendVexidx, nil
		}
		return backendSQLite, nil
	case backendSQLite, backendVexidx:
		return backendFlag, nil
	default:
		return "", fmt.Errorf("unknown backend %q (allowed values: %s, %s, %s)", backendFlag, backendAuto, backendSQLite, backendVexidx)
	}
}

func getDefaultDBPathForBackend(backend string) (string, error) {
	homeFolder, err := os.UserHomeDir()
	if err != nil || homeFolder == "" {
		return "", fmt.Errorf("home folder not set, DB path must be specified")
	}
	filename := "matcher.db"
	if backend == backendVexidx {
		filename = "matcher.vexidx"
	}
	return filepath.Join(homeFolder, ".local", "share", "veseer", filename), nil
}
