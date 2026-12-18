package lightgbm

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDataCollectorRotateKeepsMaxFiles(t *testing.T) {
	dataPath := filepath.Join(t.TempDir(), "smart.csv")
	write := func(path string, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string {
		t.Helper()
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	write(dataPath, "current")
	write(dataPath+".1", "previous")
	write(dataPath+".2", "oldest")

	collector := NewDataCollector(dataPath, 1, 3)
	defer collector.Close()
	if err := collector.rotate(); err != nil {
		t.Fatal(err)
	}
	if got := read(dataPath + ".1"); got != "current" {
		t.Fatalf("%s.1 = %q, want the rotated current file", dataPath, got)
	}
	if got := read(dataPath + ".2"); got != "previous" {
		t.Fatalf("%s.2 = %q, want the previous backup", dataPath, got)
	}
	if _, err := os.Stat(dataPath + ".3"); !os.IsNotExist(err) {
		t.Fatalf("%s.3 must not exist beyond max_files: %v", dataPath, err)
	}
	if _, err := os.Stat(dataPath); err != nil {
		t.Fatalf("a fresh data file must be created: %v", err)
	}
	if read(dataPath) == "current" {
		t.Fatal("the data file was not replaced")
	}
}

func TestDataCollectorRotateSingleFile(t *testing.T) {
	dataPath := filepath.Join(t.TempDir(), "smart.csv")
	if err := os.WriteFile(dataPath, []byte("current"), 0o644); err != nil {
		t.Fatal(err)
	}
	collector := NewDataCollector(dataPath, 1, 1)
	defer collector.Close()
	if err := collector.rotate(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dataPath + ".1"); !os.IsNotExist(err) {
		t.Fatalf("max_files=1 must keep no backup: %v", err)
	}
	content, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) == "current" {
		t.Fatal("the data file was not replaced")
	}
}
