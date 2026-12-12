package config

import (
	"path/filepath"
	"testing"
)

// TestExperimentFiles loads every experiment file in config/experiments: each must have a
// source for every value and resolve for every point and scheme.
func TestExperimentFiles(t *testing.T) {
	files, err := filepath.Glob("../../config/experiments/*.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if filepath.Base(f) == "pilot_m3.json" { // the M3 in-memory pilot's own format
			continue
		}
		if _, err := LoadExperiment(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}
