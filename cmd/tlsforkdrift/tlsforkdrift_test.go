package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// madeUpGoroots names the environment variable that makes this test binary
// run as the tool itself: TestTool sets it to made-up Go releases and where
// their sources are, one release to a line, like "1.27.4=/tmp/a".
const madeUpGoroots = "TLSFORKDRIFT_TEST_MADE_UP_GOROOTS"

func TestMain(m *testing.M) {
	releases := os.Getenv(madeUpGoroots)
	if releases == "" {
		os.Exit(m.Run())
	}
	var versions []string
	roots := map[string]string{}
	for _, release := range strings.Split(releases, "\n") {
		version, root, _ := strings.Cut(release, "=")
		versions = append(versions, version)
		roots[version] = root
	}
	goVersions = func() ([]string, error) { return versions, nil }
	goroot = func(version string) (string, error) {
		root, ok := roots[version]
		if !ok {
			return "", fmt.Errorf("no made-up Go %s", version)
		}
		return root, nil
	}
	main()
	fmt.Fprintln(os.Stderr, "main returned, and it should always exit")
	os.Exit(3)
}

// writeModule makes a module that is like this repository in what the tool
// reads of it: a main package that imports the fork, and a Dockerfile.
func writeModule(t *testing.T, fork, dockerfile string) string {
	t.Helper()
	return writeTree(t, map[string]string{
		"go.mod":            "module github.com/jmhodges/howsmyssl\n\ngo 1.21\n",
		"howsmyssl.go":      "package main\n\nimport _ \"github.com/jmhodges/howsmyssl/" + fork + "\"\n\nfunc main() {}\n",
		fork + "/common.go": "package " + fork + "\n",
		"Dockerfile":        dockerfile,
	})
}

// wantChanged is the report's part for one newer release, Go `to`, in which
// the given upstream files differ from Go `from`.
func wantChanged(from, to, origin string, files ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Go %s changed crypto/tls since Go %s, %s. These upstream files differ:\n\n", to, from, origin)
	for _, f := range files {
		fmt.Fprintf(&b, "- `%s`\n", f)
	}
	fmt.Fprintf(&b, "\nSee what changed with:\n\n```sh\nold=$(GOTOOLCHAIN=go%s go env GOROOT)/src\nnew=$(GOTOOLCHAIN=go%s go env GOROOT)/src\n", from, to)
	b.WriteString("diff -ru -x testdata -x '*_test.go' $old/crypto/tls $new/crypto/tls\n")
	b.WriteString("diff -ru -x testdata -x '*_test.go' $old/crypto/internal/fips140/tls12 $new/crypto/internal/fips140/tls12\n")
	b.WriteString("diff -ru -x testdata -x '*_test.go' $old/crypto/internal/fips140/tls13 $new/crypto/internal/fips140/tls13\n")
	b.WriteString("```\n\n")
	return b.String()
}

// wantEnd is how the report of a fork that is behind ends. dockerfileGo is ""
// for a report made with -base, which doesn't read the Dockerfile.
func wantEnd(dockerfileGo string) string {
	end := "docs/FORKING_CRYPTO_TLS.md is the procedure for porting the fork to a newer Go.\n"
	if dockerfileGo != "" {
		end = "The Dockerfile builds with Go " + dockerfileGo + ".\n\n" + end
	}
	return end
}

// wantReport is the report for a fork copied from Go `from` when the only
// newer release to compare with is Go 1.27.5.
func wantReport(from, origin, dockerfileGo string, files ...string) string {
	return wantChanged(from, "1.27.5", origin, files...) + wantEnd(dockerfileGo)
}

// TestTool runs the tool whole, flags and exit code included, as the two
// steps of .github/workflows/tls_fork_drift.yml do: in one module, and in one
// module with -pr-base-dir naming another. The Go releases are made up, so it
// needs no network. The modules are real, and the go command reads them.
func TestTool(t *testing.T) {
	// Go 1.27.4 to 1.27.5 changes one file and adds one. Go 1.27.3 to
	// 1.27.5 changes one more.
	release1275 := writeTree(t, map[string]string{
		"src/crypto/tls/common.go":                   "5",
		"src/crypto/tls/conn.go":                     "same",
		"src/crypto/tls/policy.go":                   "new",
		"src/crypto/internal/fips140/tls12/tls12.go": "5",
	})
	releases := []string{
		"1.27.3=" + writeTree(t, map[string]string{
			"src/crypto/tls/common.go":                   "3",
			"src/crypto/tls/conn.go":                     "same",
			"src/crypto/internal/fips140/tls12/tls12.go": "3",
		}),
		"1.27.4=" + writeTree(t, map[string]string{
			"src/crypto/tls/common.go":                   "4",
			"src/crypto/tls/conn.go":                     "same",
			"src/crypto/internal/fips140/tls12/tls12.go": "5",
		}),
		"1.27.5=" + release1275,
		// Never a release to compare with.
		"1.28rc1=" + t.TempDir(),
	}
	// With Go 1.28.0 out as well, a fork has two releases to be compared
	// with: the newest of its own line and the newest of all.
	go1280 := "1.28.0=" + writeTree(t, map[string]string{
		"src/crypto/tls/common.go":                   "5",
		"src/crypto/tls/policy.go":                   "new",
		"src/crypto/internal/fips140/tls12/tls12.go": "5",
		"src/crypto/internal/fips140/tls13/tls13.go": "new",
	})
	const (
		copied  = "which the crypto/tls fork was copied from"
		go1275  = "FROM golang:1.27.5@sha256:6db9523e AS build\nRUN go build .\n\nFROM debian:13-slim@sha256:cdf304c9\nCOPY --from=build /out /bin\n"
		go1275b = "FROM golang:1.27.5@sha256:69a66737 AS build\nRUN go build .\n\nFROM debian:13-slim@sha256:cdf304c9\nCOPY --from=build /out /bin\n"
		go1276  = "FROM golang:1.27.6 AS build\n"
		// The same bump as go1276, made in a second golang stage.
		twoStages = "FROM golang:1.27.5@sha256:6db9523e AS unused\n\nFROM golang:1.27.6 AS build\n"

		notCaused = "\n**This pull request did not put the fork behind, so this run passes.** The commit it is to be merged into gets the same report, with the same 2 upstream differences listed above. The scheduled run on the default branch is the one that fails for them.\n"
		different = "\nThe commit this pull request is to be merged into gets a different report, so this run fails as it would on the default branch. That commit's report:\n\n"
		newest    = "Go 1.27.5, which the crypto/tls fork was copied from, is the newest Go release. Nothing to compare.\n"
	)
	behind := wantReport("1.27.4", copied, "1.27.5", "crypto/tls/common.go", "crypto/tls/policy.go (added)")
	movedBack := wantReport("1.27.3", copied, "1.27.5", "crypto/internal/fips140/tls12/tls12.go", "crypto/tls/common.go", "crypto/tls/policy.go (added)")
	goBumped := wantReport("1.27.4", copied, "1.27.6", "crypto/tls/common.go", "crypto/tls/policy.go (added)")

	tests := []struct {
		name string
		// The fork and the Dockerfile of the module the tool runs in, and
		// of the one -pr-base-dir names. No prBaseFork: no -pr-base-dir.
		fork, dockerfile             string
		prBaseFork, prBaseDockerfile string
		args                         []string
		// More made-up releases than Go 1.27.3 to 1.27.5.
		moreReleases []string
		want         int
		wantStdout   string
		// Part of what stderr says when want is 2.
		wantStderr string
	}{
		// The scheduled step and a run by hand.
		{name: "behind", fork: "tls1274", dockerfile: go1275, want: 1, wantStdout: behind},
		{name: "up to date", fork: "tls1275", dockerfile: go1275, want: 0, wantStdout: newest},
		{name: "behind with -base", fork: "tls1275", dockerfile: go1275, args: []string{"-base", "1.27.3"}, want: 1,
			wantStdout: wantReport("1.27.3", "given with -base", "", "crypto/internal/fips140/tls12/tls12.go", "crypto/tls/common.go", "crypto/tls/policy.go (added)")},
		{name: "behind two releases", fork: "tls1274", dockerfile: go1275, moreReleases: []string{go1280}, want: 1,
			wantStdout: wantChanged("1.27.4", "1.27.5", copied, "crypto/tls/common.go", "crypto/tls/policy.go (added)") +
				wantChanged("1.27.4", "1.28.0", copied, "crypto/internal/fips140/tls13/tls13.go (added)", "crypto/tls/common.go", "crypto/tls/conn.go (removed)", "crypto/tls/policy.go (added)") +
				wantEnd("1.27.5")},
		{name: "behind the second of two releases only", fork: "tls1275", dockerfile: go1275, moreReleases: []string{"1.27.6=" + release1275, go1280}, want: 1,
			wantStdout: "Go 1.27.6 leaves crypto/tls as it was in Go 1.27.5, which the crypto/tls fork was copied from. No re-fork is needed for it.\n\n" +
				wantChanged("1.27.5", "1.28.0", copied, "crypto/internal/fips140/tls13/tls13.go (added)", "crypto/tls/conn.go (removed)") +
				wantEnd("1.27.5")},
		{name: "two golang stages", fork: "tls1274", dockerfile: twoStages, want: 2, wantStderr: "want exactly one FROM line that names a golang image"},

		// The pull request step.
		{name: "pull request that moves nothing", fork: "tls1274", dockerfile: go1275, prBaseFork: "tls1274", prBaseDockerfile: go1275, want: 0, wantStdout: behind + notCaused},
		{name: "pull request that moves the image's digest", fork: "tls1274", dockerfile: go1275b, prBaseFork: "tls1274", prBaseDockerfile: go1275, want: 0, wantStdout: behind + notCaused},
		{name: "pull request that catches the fork up", fork: "tls1275", dockerfile: go1275, prBaseFork: "tls1274", prBaseDockerfile: go1275, want: 0, wantStdout: newest},
		{name: "pull request that puts the fork behind", fork: "tls1274", dockerfile: go1275, prBaseFork: "tls1275", prBaseDockerfile: go1275, want: 1, wantStdout: behind + different + newest},
		{name: "pull request that moves the fork back", fork: "tls1273", dockerfile: go1275, prBaseFork: "tls1274", prBaseDockerfile: go1275, want: 1, wantStdout: movedBack + different + behind},
		{name: "pull request that moves the fork forward, still behind", fork: "tls1274", dockerfile: go1275, prBaseFork: "tls1273", prBaseDockerfile: go1275, want: 1, wantStdout: behind + different + movedBack},
		{name: "pull request that moves the Dockerfile's Go", fork: "tls1274", dockerfile: go1276, prBaseFork: "tls1274", prBaseDockerfile: go1275, want: 1, wantStdout: goBumped + different + behind},
		{name: "pull request that moves the Dockerfile's Go in a second golang stage", fork: "tls1274", dockerfile: twoStages, prBaseFork: "tls1274", prBaseDockerfile: go1275, want: 2, wantStderr: "want exactly one FROM line that names a golang image"},
		{name: "pull request whose base has two golang stages", fork: "tls1274", dockerfile: go1275, prBaseFork: "tls1274", prBaseDockerfile: twoStages, want: 2, wantStdout: behind, wantStderr: "for the pull request's base in "},
		{name: "-base with -pr-base-dir", fork: "tls1274", dockerfile: go1275, prBaseFork: "tls1274", prBaseDockerfile: go1275, args: []string{"-base", "1.27.4"}, want: 2, wantStderr: "can't be used together"},
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, dir string, moreReleases []string, args ...string) (exit int, stdout, stderr string) {
		t.Helper()
		cmd := exec.Command(self, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), madeUpGoroots+"="+strings.Join(slices.Concat(releases, moreReleases), "\n"))
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		var exitErr *exec.ExitError
		if err != nil && !errors.As(err, &exitErr) {
			t.Fatal(err)
		}
		return cmd.ProcessState.ExitCode(), out.String(), errOut.String()
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeModule(t, tt.fork, tt.dockerfile)
			args := tt.args
			if tt.prBaseFork != "" {
				args = append(args, "-pr-base-dir", writeModule(t, tt.prBaseFork, tt.prBaseDockerfile))
			}
			got, stdout, stderr := run(t, dir, tt.moreReleases, args...)
			if got != tt.want {
				t.Errorf("exit code %d, want %d. stderr: %s", got, tt.want, stderr)
			}
			if stdout != tt.wantStdout {
				t.Errorf("stdout is:\n%s\nwant:\n%s", stdout, tt.wantStdout)
			}
			if (got == 2) != (stderr != "") || !strings.Contains(stderr, tt.wantStderr) {
				t.Errorf("exit code %d with %q on stderr, want an error there only with exit code 2, and %q in it", got, stderr, tt.wantStderr)
			}
		})
	}

	// A checkout compared with itself would always pass.
	dir := writeModule(t, "tls1274", go1275)
	for _, same := range []string{".", "tls1274", dir} {
		got, stdout, stderr := run(t, dir, nil, "-pr-base-dir", same)
		if got != 2 || stdout != "" || !strings.Contains(stderr, "is the checkout this is run in") {
			t.Errorf("-pr-base-dir %s, which is the module it runs in: exit code %d, stdout %q, stderr %q; want 2 and only an error", same, got, stdout, stderr)
		}
	}
}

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
		{"# syntax=docker/dockerfile:1\n\nFROM golang:1.27.5@sha256:6db9523e AS build\nFROM debian:13-slim\nCOPY --from=build /out /bin\n", "1.27.5", false},
		{"FROM golang:1.28.0 AS build\n", "1.28.0", false},
		{"FROM golang:1.28\n", "1.28", false},
		// Only the digest differs from the first one.
		{"FROM golang:1.27.5@sha256:69a66737 AS build\n", "1.27.5", false},
		// Stages that build from other stages or that are only named after Go.
		{"FROM golang:1.27.5 AS golang\nFROM golang AS build\nFROM scratch AS golang-out\n", "", true},
		{"FROM golang:1.27.5 AS build\nFROM build AS test\nFROM scratch AS golang-out\n", "1.27.5", false},
		// Only a FROM line counts, not a mention of one.
		{"# was FROM golang:1.26.0\nFROM golang:1.27.5 AS build\nRUN echo FROM golang:1.28.0\n", "1.27.5", false},
		{"FROM debian:13-slim\n", "", true},
		{"# FROM golang:1.27.5\nFROM debian:13-slim\n", "", true},
		{"# FROM golang:1.26.0\nFROM --platform=linux/amd64 golang:1.27.5\n", "", true},
		{"FROM golang:latest\n", "", true},
		// Not the form setup-go-from-dockerfile reads.
		{"FROM --platform=linux/amd64 golang:1.27.5\n", "", true},
		{"from golang:1.27.5\n", "", true},
		{"  FROM golang:1.27.5\n", "", true},
		{"FROM  golang:1.27.5\n", "", true},
		{"FROM docker.io/library/golang:1.27.5\n", "", true},
		// Two golang stages, however the second is written: which one
		// builds the site is not this function's to say.
		{"FROM golang:1.27.4 AS unused\nFROM golang:1.27.5 AS build\n", "", true},
		{"FROM golang:1.27.4 AS unused\nFROM --platform=linux/amd64 golang:1.27.5 AS build\n", "", true},
		{"FROM golang:1.27.4 AS unused\nfrom docker.io/library/golang:1.27.5 AS build\n", "", true},
		{"FROM golang:1.27.4 AS unused\n  FROM\tlocalhost:5000/mirror/golang@sha256:69a66737 AS build\n", "", true},
		{"FROM golang:1.27.4 AS unused\nFROM GOLANG:1.27.5 AS build\n", "", true},
		// An image that can't be read could be a second golang stage.
		{"ARG GO=golang:1.27.5\nFROM golang:1.27.4 AS unused\nFROM ${GO} AS build\n", "", true},
		{"FROM golang:1.27.4 AS unused\nFROM\n", "", true},
		// A line that ends in a backslash goes on in the next one, comment
		// lines and empty lines left out, as docker build reads it.
		{"FROM golang:1.27.5 \\\n  AS build\n", "1.27.5", false},
		{"FROM golang:1.27.4 AS unused\nFROM \\\n  golang:1.27.5 AS build\n", "", true},
		{"FROM golang:1.27.4 AS unused\nFROM\\\n golang:1.27.5 AS build\n", "", true},
		{"FROM golang:1.27.4 AS unused\nFR\\\nOM golang:1.27.5 AS build\n", "", true},
		{"FROM golang:1.27.4 AS unused\nFROM \\ \t\r\n\n# the build stage\n golang:1.27.5 AS build\n", "", true},
		{"FROM golang:1.27.5 AS build\nRUN go build \\\n# not this:\nFROM golang:1.28.0\nFROM debian:13-slim\n", "1.27.5", false},
		{"FROM golang:1.27.5 AS build\nRUN go version # \\\nFROM debian:13-slim\n", "1.27.5", false},
		{"FROM golang:1.27.5 AS build\nRUN go build \\", "1.27.5", false},
		{"FROM golang:1.27.5 AS build\r\nRUN go build \\\r\n  -o /out .\r\n", "1.27.5", false},
		// What docker build does not take for a continued line or for a
		// comment, this must not either: the FROM after it is a stage.
		{"FROM golang:1.27.5 AS unused\nRUN echo \\\\\nFROM golang:1.28.0 AS build\n", "", true},
		{"FROM golang:1.27.5 AS unused\nRUN true \\\r \nFROM golang:1.28.0 AS build\n", "", true},
		{"FROM golang:1.27.5 AS unused\nRUN true \\\v\nFROM golang:1.28.0 AS build\n", "", true},
		// And what it does take for a comment is no part of an instruction,
		// whatever the white space before it.
		{"FROM golang:1.27.5 AS unused\n\v# x \\\nFROM golang:1.28.0 AS build\n", "", true},
		{"FROM golang:1.27.5 AS unused\n\u00a0# x \\\nFROM golang:1.28.0 AS build\n", "", true},
		{"FROM golang:1.27.5 AS build\nRUN go build \\\n\f# not this:\nFROM golang:1.28.0\nFROM debian:13-slim\n", "1.27.5", false},
		// docker build skips a byte order mark, so the first line counts.
		{"\xef\xbb\xbfFROM golang:1.27.4 AS unused\nFROM golang:1.27.5 AS build\n", "", true},
		{"\xef\xbb\xbfFROM golang:1.27.5 AS build\n", "1.27.5", false},
		// With another line continuation character, lines join up in a way
		// this doesn't follow.
		{"# escape=`\nFROM golang:1.27.5 AS build\n", "", true},
		{"# syntax=docker/dockerfile:1\n#Escape = `\nFROM golang:1.27.5 AS build\n", "", true},
		{"\v# escape=`\nFROM golang:1.27.5 AS unused\nRUN echo \\\nFROM golang:1.28.0 AS build\n", "", true},
		// An image in quotes or with an escaped character is one it can't
		// read.
		{"FROM golang:1.27.5 AS unused\nFROM \"golang:1.28.0\" AS build\n", "", true},
		{"FROM golang:1.27.5 AS unused\nFROM gol\\ang:1.28.0 AS build\n", "", true},
		// So is one after a flag in quotes, which can hold spaces.
		{"FROM golang:1.27.5 AS unused\nFROM --platform=\"linux/amd64 debian \" golang:1.28.0 AS build\n", "", true},
		{"FROM golang:1.27.5 AS build\nFROM --platform=$TARGETPLATFORM debian:13-slim\n", "1.27.5", false},
		// docker build splits words at fewer characters than Go's
		// strings.Fields: this image is not golang:1.27.5 to it.
		{"FROM golang:1.27.5\u00a0AS build\n", "", true},
	}
	for _, tt := range tests {
		got, err := goVersionFrom("Dockerfile", []byte(tt.dockerfile))
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("goVersionFrom(%q) = %q, %v; want %q, error %t", tt.dockerfile, got, err, tt.want, tt.wantErr)
		}
	}
}

// TestGoroot holds what it can of the real lookup of a release's sources
// without the network: it finds the Go that runs this test, and it fails for
// a release that isn't there rather than answer with some other one.
func TestGoroot(t *testing.T) {
	version, isRelease := strings.CutPrefix(runtime.Version(), "go")
	if _, ok := parseRelease(version); !isRelease || !ok {
		t.Skipf("this test is run by %s, which is not a Go release", runtime.Version())
	}
	t.Setenv("GOPROXY", "off")
	root, err := goroot(version)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "src", "crypto", "tls", "common.go")); err != nil {
		t.Errorf("goroot(%q) is %q, where crypto/tls is not: %v", version, root, err)
	}
	if got, err := os.ReadFile(filepath.Join(root, "VERSION")); err != nil || !strings.HasPrefix(string(got), "go"+version+"\n") {
		t.Errorf("the VERSION file of goroot(%q) starts %q, %v; want it to name that release", version, got, err)
	}
	if root, err := goroot("1.0.99"); err == nil {
		t.Errorf("goroot of Go 1.0.99, which can't be fetched here, is %q; want an error", root)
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
