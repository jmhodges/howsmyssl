package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCheck(t *testing.T) {
	const prBaseDir = "/pr-base"
	type result struct {
		report    string
		differing int
		err       error
	}
	upToDate := result{report: "Go 1.27.5 is the newest Go release.\n"}
	behind := result{report: "Go 1.27.5 changed crypto/tls since Go 1.27.4.\nThe Dockerfile builds with Go 1.27.5.\n", differing: 10}
	// As many differences as behind, so only the report's words tell them
	// apart.
	movedBack := result{report: "Go 1.27.5 changed crypto/tls since Go 1.27.3.\nThe Dockerfile builds with Go 1.27.5.\n", differing: 10}
	goBumped := result{report: "Go 1.27.5 changed crypto/tls since Go 1.27.4.\nThe Dockerfile builds with Go 1.27.6.\n", differing: 10}
	furtherBehind := result{report: "Go 1.27.5 changed crypto/tls since Go 1.27.2.\nThe Dockerfile builds with Go 1.27.5.\n", differing: 12}
	broken := result{err: errors.New("no go command")}
	const passesAsNotCaused = "\n**This pull request did not put the fork behind, so this run passes.** The commit it is to be merged into gets the same report, with the same 10 upstream differences listed above."
	const failsAsDifferent = "\nThe commit this pull request is to be merged into gets a different report, so this run fails as it would on the default branch. That commit's report:\n\n"
	tests := []struct {
		name string
		// What the comparison finds for the current directory, and for the
		// commit a pull request is to be merged into.
		here, prBase result
		base         string
		prBaseDir    string
		want         int
		// What follows the current directory's report on stdout.
		wantAfterReport string
	}{
		// Without -pr-base-dir, which is how the scheduled run and a run by
		// hand are made, being behind always fails.
		{name: "up to date", here: upToDate, want: 0},
		{name: "behind", here: behind, want: 1},
		{name: "behind with -base", here: behind, base: "1.27.4", want: 1},
		{name: "could not compare", here: broken, want: 2},

		{name: "pull request up to date", here: upToDate, prBase: upToDate, prBaseDir: prBaseDir, want: 0},
		{name: "pull request catches the fork up", here: upToDate, prBase: behind, prBaseDir: prBaseDir, want: 0},
		{name: "pull request as far behind as its base", here: behind, prBase: behind, prBaseDir: prBaseDir, want: 0, wantAfterReport: passesAsNotCaused + " The scheduled run on the default branch is the one that fails for them.\n"},
		{name: "pull request puts the fork behind", here: behind, prBase: upToDate, prBaseDir: prBaseDir, want: 1, wantAfterReport: failsAsDifferent + upToDate.report},
		{name: "pull request puts the fork further behind", here: furtherBehind, prBase: behind, prBaseDir: prBaseDir, want: 1, wantAfterReport: failsAsDifferent + behind.report},
		{name: "pull request moves the fork back to a version as many files behind", here: movedBack, prBase: behind, prBaseDir: prBaseDir, want: 1, wantAfterReport: failsAsDifferent + behind.report},
		{name: "pull request catches the fork up part of the way", here: behind, prBase: furtherBehind, prBaseDir: prBaseDir, want: 1, wantAfterReport: failsAsDifferent + furtherBehind.report},
		{name: "pull request moves the Dockerfile's Go while the fork is behind", here: goBumped, prBase: behind, prBaseDir: prBaseDir, want: 1, wantAfterReport: failsAsDifferent + behind.report},
		{name: "pull request could not compare", here: broken, prBase: behind, prBaseDir: prBaseDir, want: 2},
		{name: "pull request behind, base could not compare", here: behind, prBase: broken, prBaseDir: prBaseDir, want: 2},
	}
	for _, tt := range tests {
		var compared [][2]string
		compare := func(dir, base string, out io.Writer) (int, error) {
			compared = append(compared, [2]string{dir, base})
			res := tt.here
			if dir != "" {
				res = tt.prBase
			}
			io.WriteString(out, res.report)
			return res.differing, res.err
		}
		var stdout, stderr bytes.Buffer
		got := check(tt.base, tt.prBaseDir, &stdout, &stderr, compare)
		if got != tt.want {
			t.Errorf("%s: exit code %d, want %d", tt.name, got, tt.want)
		}
		if want := tt.here.report + tt.wantAfterReport; stdout.String() != want {
			t.Errorf("%s: stdout is %q, want %q", tt.name, &stdout, want)
		}
		if (got == 2) != (stderr.Len() > 0) {
			t.Errorf("%s: exit code %d with %q on stderr, want an error there only with exit code 2", tt.name, got, &stderr)
		}
		// The current directory is compared first, with -base. The pull
		// request's base is compared only when the current directory is
		// behind, and by its own fork's version.
		wantCompared := [][2]string{{"", tt.base}}
		if tt.prBaseDir != "" && tt.here.differing > 0 {
			wantCompared = append(wantCompared, [2]string{tt.prBaseDir, ""})
		}
		if !slices.Equal(compared, wantCompared) {
			t.Errorf("%s: compared (directory, -base) %q, want %q", tt.name, compared, wantCompared)
		}
	}

	var stdout, stderr bytes.Buffer
	got := check("1.27.4", prBaseDir, &stdout, &stderr, func(string, string, io.Writer) (int, error) {
		t.Error("-base with -pr-base-dir: compared, want an error before any comparison")
		return 0, nil
	})
	if got != 2 || stdout.Len() > 0 || stderr.Len() == 0 {
		t.Errorf("-base with -pr-base-dir: exit code %d, stdout %q, stderr %q; want 2 and only an error", got, &stdout, &stderr)
	}
}

func TestGoVersionFrom(t *testing.T) {
	tests := []struct {
		dockerfile string
		want       string
		wantErr    bool
	}{
		{"# syntax=docker/dockerfile:1\n\nFROM golang:1.27.5@sha256:6db9523e AS build\nFROM debian:13-slim\n", "1.27.5", false},
		{"FROM golang:1.28.0 AS build\n", "1.28.0", false},
		{"FROM golang:1.28\n", "1.28", false},
		// Only the digest differs from the first one.
		{"FROM golang:1.27.5@sha256:69a66737 AS build\n", "1.27.5", false},
		{"FROM debian:13-slim\n", "", true},
		{"# FROM golang:1.27.5\nFROM debian:13-slim\n", "", true},
		{"FROM golang:latest\n", "", true},
	}
	for _, tt := range tests {
		got, err := goVersionFrom("Dockerfile", []byte(tt.dockerfile))
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("goVersionFrom(%q) = %q, %v; want %q, error %t", tt.dockerfile, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestForkVersion(t *testing.T) {
	tests := []struct {
		imports []string
		want    string
		wantErr bool
	}{
		{[]string{"crypto/tls", "github.com/jmhodges/howsmyssl/tls1274", "net/http"}, "1.27.4", false},
		{[]string{"github.com/jmhodges/howsmyssl/tls12610"}, "1.26.10", false},
		{[]string{"github.com/jmhodges/howsmyssl/tls1300"}, "1.30.0", false},
		// Not the fork itself.
		{[]string{"github.com/jmhodges/howsmyssl/tls1274/internal/godebug"}, "", true},
		{[]string{"crypto/tls", "github.com/jmhodges/howsmyssl/howhttp"}, "", true},
		// Two forks coexist between the pull requests of a port, but the
		// main package should only ever import one.
		{[]string{"github.com/jmhodges/howsmyssl/tls1272", "github.com/jmhodges/howsmyssl/tls1274"}, "", true},
	}
	for _, tt := range tests {
		got, err := forkVersion(tt.imports)
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("forkVersion(%v) = %q, %v; want %q, error %t", tt.imports, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestNewerReleases(t *testing.T) {
	all := []string{"1.20", "1.20.1", "1.26.0", "1.26.9", "1.26.10", "1.27rc1", "1.27.0", "1.27.3", "1.27.4", "1.28rc1"}
	tests := []struct {
		base    string
		all     []string
		want    []string
		wantErr bool
	}{
		{"1.27.4", all, nil, false},
		{"1.27.3", all, []string{"1.27.4"}, false},
		// 10 is newer than 9, and the next minor line is compared too.
		{"1.26.9", all, []string{"1.26.10", "1.27.4"}, false},
		{"1.26.10", all, []string{"1.27.4"}, false},
		{"1.20", all, []string{"1.20.1", "1.27.4"}, false},
		// A release candidate is never a target.
		{"1.27.4", append(slices.Clone(all), "1.28rc2"), nil, false},
		{"1.27.4", append(slices.Clone(all), "1.28.0"), []string{"1.28.0"}, false},
		{"1.27.9", all, nil, true},
		{"1.27rc1", all, nil, true},
		{"tls1274", all, nil, true},
	}
	for _, tt := range tests {
		got, err := newerReleases(tt.base, tt.all)
		if !slices.Equal(got, tt.want) || (err != nil) != tt.wantErr {
			t.Errorf("newerReleases(%q) = %v, %v; want %v, error %t", tt.base, got, err, tt.want, tt.wantErr)
		}
	}
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestChangedFiles(t *testing.T) {
	base := map[string]string{
		"crypto/tls/common.go":                       "old",
		"crypto/tls/conn.go":                         "same",
		"crypto/tls/tls.go":                          "gone in target",
		"crypto/tls/internal/fips140tls/fipstls.go":  "old",
		"crypto/internal/fips140/tls12/tls12.go":     "old",
		"crypto/internal/fips140/tls13/tls13.go":     "same",
		"crypto/tls/conn_test.go":                    "old",
		"crypto/tls/testdata/Client-TLSv12-AES128":   "old",
		"crypto/tls/fipsonly/fipsonly.go":            "old",
		"crypto/tls/defaults_boring.go":              "old",
		"crypto/x509/verify.go":                      "old",
		"crypto/internal/fips140/tls12/cast_test.go": "old",
	}
	target := map[string]string{
		"crypto/tls/common.go":                       "new",
		"crypto/tls/conn.go":                         "same",
		"crypto/tls/new.go":                          "only in target",
		"crypto/tls/internal/fips140tls/fipstls.go":  "new",
		"crypto/internal/fips140/tls12/tls12.go":     "new",
		"crypto/internal/fips140/tls13/tls13.go":     "same",
		"crypto/tls/conn_test.go":                    "new",
		"crypto/tls/testdata/Client-TLSv12-AES128":   "new",
		"crypto/tls/fipsonly/fipsonly.go":            "new",
		"crypto/tls/defaults_boring.go":              "new",
		"crypto/x509/verify.go":                      "new",
		"crypto/internal/fips140/tls12/cast_test.go": "new",
	}
	got, err := changedFiles(writeTree(t, base), writeTree(t, target))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"crypto/internal/fips140/tls12/tls12.go",
		"crypto/tls/common.go",
		"crypto/tls/internal/fips140tls/fipstls.go",
		"crypto/tls/new.go (added)",
		"crypto/tls/tls.go (removed)",
	}
	if !slices.Equal(got, want) {
		t.Errorf("changedFiles = %q, want %q", got, want)
	}

	// What the fork doesn't keep can change without the fork being behind.
	target["crypto/tls/common.go"] = "old"
	target["crypto/tls/tls.go"] = "gone in target"
	target["crypto/tls/internal/fips140tls/fipstls.go"] = "old"
	target["crypto/internal/fips140/tls12/tls12.go"] = "old"
	delete(target, "crypto/tls/new.go")
	got, err = changedFiles(writeTree(t, base), writeTree(t, target))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("changedFiles = %q, want none", got)
	}

	if _, err := changedFiles(t.TempDir(), writeTree(t, target)); err == nil {
		t.Error("changedFiles with an empty base tree: want an error, got none")
	}
}
