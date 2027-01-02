package main

// main_test.go — CLI behaviour tests (the untrusted-input boundary).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIVersionAndHelp(t *testing.T) {
	if code := realMain([]string{"version"}); code != 0 {
		t.Errorf("version exit = %d, want 0", code)
	}
	if code := realMain([]string{"help"}); code != 0 {
		t.Errorf("help exit = %d, want 0", code)
	}
	if code := realMain([]string{"--version"}); code != 0 {
		t.Errorf("--version exit = %d, want 0", code)
	}
}

func TestCLIKeywords(t *testing.T) {
	if code := keywordsCmd(); code != 0 {
		t.Errorf("keywords exit = %d, want 0", code)
	}
}

func TestCLIUnknownCommand(t *testing.T) {
	if code := realMain([]string{"definitely-not-a-command"}); code != 2 {
		t.Errorf("unknown command exit = %d, want 2", code)
	}
}

func TestCLIRunGoodScript(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "ok.frd")
	os.WriteFile(script, []byte("log \"hello {{1+1}}\"\nscan \"s\" { log \"in scan\" }\n"), 0o600)
	if code := runCmd([]string{script}); code != 0 {
		t.Errorf("run exit = %d, want 0", code)
	}
}

func TestCLIRunBadExtension(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "ok.txt")
	os.WriteFile(script, []byte("get \"/x\"\n"), 0o600)
	if code := runCmd([]string{script}); code != 2 {
		t.Errorf("non-.frd exit = %d, want 2", code)
	}
}

func TestCLIRunParseErrorScript(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "bad.frd")
	os.WriteFile(script, []byte("scan \"x\" {\n"), 0o600)
	if code := runCmd([]string{script}); code != 2 {
		t.Errorf("parse error exit = %d, want 2", code)
	}
}

func TestCLIRunMissingFile(t *testing.T) {
	if code := runCmd([]string{filepath.Join(t.TempDir(), "nope.frd")}); code != 2 {
		t.Errorf("missing file exit = %d, want 2", code)
	}
}

func TestCLIShorthandFileInvocation(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fine.frd")
	os.WriteFile(script, []byte("log \"ok\"\n"), 0o600)
	if code := realMain([]string{script}); code != 0 {
		t.Errorf("shorthand exit = %d, want 0", code)
	}
}

func TestCLIReportFormats(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "rep.frd")
	report := filepath.Join(dir, "out.json")
	os.WriteFile(script, []byte("report \""+strings.ReplaceAll(report, "\\", "/")+"\"\nscan \"s\" {\n get \"/x\"\n warn \"w\"\n}\n"), 0o600)
	if code := runCmd([]string{script, "--report", report}); code != 0 {
		t.Fatalf("run exit = %d, want 0", code)
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatalf("report not written: %v", err)
	}
	if !strings.Contains(string(data), `"findings"`) {
		t.Error("json report missing findings")
	}
}
