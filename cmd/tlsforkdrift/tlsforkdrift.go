// tlsforkdrift says whether a Go release newer than the one our crypto/tls
// fork (./tls<goversion>/) was copied from has changed crypto/tls.
//
// Dependabot bumps the Go image and govulncheck reads the standard library,
// but neither can see a copied package, so nothing else notices when the fork
// falls behind upstream. This compares Go's own sources at the fork's version
// with Go's own sources at the newest release. It never reads the fork's
// files: what the fork changed on purpose is docs/FORKING_CRYPTO_TLS.md's
// business.
//
// It exits 0 when upstream is unchanged, 1 when it changed, and 2 when the
// check itself could not be made.
//
// A new Go release puts the fork behind on every commit at once, so on a pull
// request that alone says nothing about the pull request. With -pr-base-dir,
// it also exits 0 when upstream changed but the commit the pull request is to
// be merged into gets the same report, word for word, and it says so. The
// report names the fork's Go version and the Go version of the Dockerfile's
// golang image, so a pull request that moves either one doesn't get that
// pass. goVersionFrom says what it can't see of a Dockerfile.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const procedureDoc = "docs/FORKING_CRYPTO_TLS.md"

// upstreamDirs are the directories under GOROOT/src that the fork is made
// from: crypto/tls itself (which holds internal/fips140tls) and the two KDF
// packages the procedure copies into tls<ver>/internal/fips140/.
var upstreamDirs = []string{
	"crypto/tls",
	"crypto/internal/fips140/tls12",
	"crypto/internal/fips140/tls13",
}

func main() {
	base := flag.String("base", "", "Go version to compare from, like 1.27.4 (default: the version of the tls<goversion> fork the main package imports)")
	prBaseDir := flag.String("pr-base-dir", "", "directory holding a checkout of the commit a pull request is to be merged into. When the fork is behind and the report for that checkout is the same, the pull request did not put it behind, and the exit code is 0")
	flag.Parse()
	if *prBaseDir != "" {
		if err := otherCheckout(*prBaseDir); err != nil {
			fmt.Fprintln(os.Stderr, "tlsforkdrift:", err)
			os.Exit(2)
		}
	}
	os.Exit(check(*base, *prBaseDir, os.Stdout, os.Stderr, run))
}

// otherCheckout returns an error when dir is in the module the current
// directory is in. A checkout always gets the same report as itself, so
// -pr-base-dir would then let every run pass.
func otherCheckout(dir string) error {
	var gomods [2]os.FileInfo
	for i, d := range []string{"", dir} {
		gomod, err := goOutput(d, "env", "GOMOD")
		if err != nil {
			return err
		}
		gomods[i], err = os.Stat(strings.TrimSpace(gomod))
		if err != nil {
			return err
		}
	}
	if os.SameFile(gomods[0], gomods[1]) {
		return fmt.Errorf("-pr-base-dir %s is the checkout this is run in, not another one to compare it with", dir)
	}
	return nil
}

// check prints the report for the module in the current directory and returns
// the exit code. compare is run, except in tests.
func check(base, prBaseDir string, stdout, stderr io.Writer, compare func(dir, base string, out io.Writer) (differing int, err error)) int {
	if base != "" && prBaseDir != "" {
		fmt.Fprintln(stderr, "tlsforkdrift: -base and -pr-base-dir can't be used together: -base is used in place of the fork's version, so the two reports would always be the same")
		return 2
	}
	var report bytes.Buffer
	differing, err := compare("", base, io.MultiWriter(stdout, &report))
	if err != nil {
		fmt.Fprintln(stderr, "tlsforkdrift:", err)
		return 2
	}
	if differing == 0 {
		return 0
	}
	if prBaseDir == "" {
		return 1
	}
	var baseReport bytes.Buffer
	if _, err := compare(prBaseDir, "", &baseReport); err != nil {
		fmt.Fprintf(stderr, "tlsforkdrift: for the pull request's base in %s: %v\n", prBaseDir, err)
		return 2
	}
	if !bytes.Equal(report.Bytes(), baseReport.Bytes()) {
		fmt.Fprintf(stdout, "\nThe commit this pull request is to be merged into gets a different report, so this run fails as it would on the default branch. That commit's report:\n\n%s", &baseReport)
		return 1
	}
	fmt.Fprintf(stdout, "\n**This pull request did not put the fork behind, so this run passes.** The commit it is to be merged into gets the same report, with the same %d upstream differences listed above. The scheduled run on the default branch is the one that fails for them.\n", differing)
	return 0
}

// run compares upstream for the fork that the module in dir imports, or for
// the Go version base when it is given. dir "" is the current directory. It
// returns how many differing upstream files it listed. A file that differs in
// two newer releases is listed, and counted, for each.
func run(dir, base string, out io.Writer) (differing int, err error) {
	origin := "given with -base"
	builtWith := ""
	if base == "" {
		origin = "which the crypto/tls fork was copied from"
		imports, err := goOutput(dir, "list", "-mod=vendor", "-f", `{{join .Imports "\n"}}`, "github.com/jmhodges/howsmyssl")
		if err != nil {
			return 0, err
		}
		base, err = forkVersion(strings.Fields(imports))
		if err != nil {
			return 0, err
		}
		builtWith, err = dockerfileGoVersion(dir)
		if err != nil {
			return 0, err
		}
	}
	all, err := goVersions()
	if err != nil {
		return 0, err
	}
	targets, err := newerReleases(base, all)
	if err != nil {
		return 0, err
	}
	if len(targets) == 0 {
		fmt.Fprintf(out, "Go %s, %s, is the newest Go release. Nothing to compare.\n", base, origin)
		return 0, nil
	}
	baseRoot, err := goroot(base)
	if err != nil {
		return 0, err
	}
	for _, target := range targets {
		targetRoot, err := goroot(target)
		if err != nil {
			return 0, err
		}
		files, err := changedFiles(filepath.Join(baseRoot, "src"), filepath.Join(targetRoot, "src"))
		if err != nil {
			return 0, err
		}
		if len(files) == 0 {
			fmt.Fprintf(out, "Go %s leaves crypto/tls as it was in Go %s, %s. No re-fork is needed for it.\n\n", target, base, origin)
			continue
		}
		differing += len(files)
		fmt.Fprintf(out, "Go %s changed crypto/tls since Go %s, %s. These upstream files differ:\n\n", target, base, origin)
		for _, f := range files {
			fmt.Fprintf(out, "- `%s`\n", f)
		}
		fmt.Fprintf(out, "\nSee what changed with:\n\n```sh\nold=$(GOTOOLCHAIN=go%s go env GOROOT)/src\nnew=$(GOTOOLCHAIN=go%s go env GOROOT)/src\n", base, target)
		for _, dir := range upstreamDirs {
			fmt.Fprintf(out, "diff -ru -x testdata -x '*_test.go' $old/%s $new/%s\n", dir, dir)
		}
		fmt.Fprint(out, "```\n\n")
	}
	if differing > 0 {
		// A re-fork is decided when the Go version in the Dockerfile moves,
		// so the report says where that stands.
		if builtWith != "" {
			fmt.Fprintf(out, "The Dockerfile builds with Go %s.\n\n", builtWith)
		}
		fmt.Fprintf(out, "%s is the procedure for porting the fork to a newer Go.\n", procedureDoc)
	}
	return differing, nil
}

// dockerfileGoVersion returns the Go version of the golang image that the
// Dockerfile of the module in dir builds with, like 1.27.5. For a Dockerfile
// written plainly, it is the version
// .github/actions/setup-go-from-dockerfile installs.
func dockerfileGoVersion(dir string) (string, error) {
	gomod, err := goOutput(dir, "env", "GOMOD")
	if err != nil {
		return "", err
	}
	dockerfile := filepath.Join(filepath.Dir(strings.TrimSpace(gomod)), "Dockerfile")
	content, err := os.ReadFile(dockerfile)
	if err != nil {
		return "", err
	}
	return goVersionFrom(dockerfile, content)
}

var (
	// golangFrom is how setup-go-from-dockerfile's sed wants the golang
	// FROM written.
	golangFrom = regexp.MustCompile(`^FROM golang:([0-9][0-9.]*)`)
	// plainImage is an image written out in full, not given by a build
	// argument.
	plainImage = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)
	// whitespace is what docker build's parser splits an instruction's
	// words at.
	whitespace = regexp.MustCompile(`[\t\v\f\r ]+`)
	// escapeDirective is the comment that gives a Dockerfile another line
	// continuation character than the backslash.
	escapeDirective = regexp.MustCompile(`(?i)^#\s*escape\s*=`)
	// lineContinuation is docker build's own pattern for a line that goes
	// on in the next one: it ends in a backslash that no other backslash
	// comes before. See setEscapeToken in
	// github.com/moby/buildkit/frontend/dockerfile/parser.
	lineContinuation = regexp.MustCompile(`([^\\])\\[ \t]*$|^\\[ \t]*$`)
)

// goVersionFrom returns the Go version of the Dockerfile's golang image. It
// wants exactly one FROM instruction that names a golang image, as
// forkVersion wants exactly one fork: with two golang stages it can't say
// which one builds the site, and a pull request could move one of them
// unseen. For the same reason a FROM instruction whose image it can't read is
// an error: one given by a build argument, or one with a quote or a backslash
// anywhere in the instruction.
//
// The version that the tag of that one instruction starts with is all it
// sees. A Dockerfile that gets its Go any other way is beyond it: an image
// not named golang, a digest that is not that tag's, COPY --from or RUN
// --mount naming an image, a toolchain fetched in a RUN or ENV line, a FROM
// that a here-document hides, or a "# syntax=" line naming a frontend that
// reads Dockerfiles differently.
func goVersionFrom(dockerfile string, content []byte) (string, error) {
	all, err := instructions(dockerfile, content)
	if err != nil {
		return "", err
	}
	var golangs []string
	for _, instruction := range all {
		fields := whitespace.Split(strings.TrimSpace(instruction), -1)
		if !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		// FROM [--platform=...] image[:tag][@digest] [AS name]
		image := ""
		for _, f := range fields[1:] {
			if !strings.HasPrefix(f, "--") {
				image = f
				break
			}
		}
		// With a quote or a backslash in it, its words are not what the
		// white space makes of them.
		if strings.ContainsAny(instruction, "\"'\\") || !plainImage.MatchString(image) {
			return "", fmt.Errorf("can't read the image of %q in %s", instruction, dockerfile)
		}
		name, _, _ := strings.Cut(image, "@")
		name = name[strings.LastIndex(name, "/")+1:]
		name, _, _ = strings.Cut(name, ":")
		if strings.EqualFold(name, "golang") {
			golangs = append(golangs, instruction)
		}
	}
	if len(golangs) != 1 {
		return "", fmt.Errorf("want exactly one FROM line that names a golang image in %s, found %d", dockerfile, len(golangs))
	}
	m := golangFrom.FindStringSubmatch(golangs[0])
	if m == nil {
		return "", fmt.Errorf("%q in %s is not written as FROM golang:<version>", golangs[0], dockerfile)
	}
	return m[1], nil
}

// instructions returns the Dockerfile's instructions, each as one string. It
// splits them by the rules of docker build's parser, here-documents aside: a
// line that matches lineContinuation goes on in the next line, and comment
// lines and empty lines are no part of any instruction. It doesn't know
// here-documents, and returns their lines as instructions too.
func instructions(dockerfile string, content []byte) ([]string, error) {
	// docker build skips a byte order mark.
	content = bytes.TrimPrefix(content, []byte("\xef\xbb\xbf"))
	var all []string
	current := ""
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimLeftFunc(line, unicode.IsSpace)
		if trimmed == "" {
			continue
		}
		if trimmed[0] == '#' {
			if escapeDirective.MatchString(trimmed) {
				return nil, fmt.Errorf("%s has the line %q, and only the backslash is followed as a line continuation character", dockerfile, trimmed)
			}
			continue
		}
		if lineContinuation.MatchString(line) {
			current += lineContinuation.ReplaceAllString(line, "$1")
			continue
		}
		all = append(all, current+line)
		current = ""
	}
	if current != "" {
		all = append(all, current)
	}
	return all, nil
}

var forkImport = regexp.MustCompile(`^github\.com/jmhodges/howsmyssl/tls1([0-9]{2})([0-9]+)$`)

// forkVersion finds the fork among the main package's imports and turns its
// name back into a Go version: tls1274 is Go 1.27.4. The name has no dots, so
// this assumes Go 1 with a two-digit minor version, which holds from Go 1.10
// to Go 1.99.
func forkVersion(imports []string) (string, error) {
	var found []string
	for _, imp := range imports {
		if m := forkImport.FindStringSubmatch(imp); m != nil {
			found = append(found, fmt.Sprintf("1.%s.%s", m[1], m[2]))
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("want exactly one tls<goversion> fork imported by the main package, found %d: %v", len(found), found)
	}
	return found[0], nil
}

var stableRelease = regexp.MustCompile(`^([0-9]+)\.([0-9]+)(?:\.([0-9]+))?$`)

// parseRelease returns the numbers of a stable release, like 1.27.4 or 1.20.
// Release candidates and betas are not ok.
func parseRelease(v string) (nums [3]int, ok bool) {
	m := stableRelease.FindStringSubmatch(v)
	if m == nil {
		return nums, false
	}
	for i, s := range m[1:] {
		if s == "" {
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return nums, false
		}
		nums[i] = n
	}
	return nums, true
}

// newerReleases picks, out of every Go version there is, the stable releases
// worth comparing base with: the newest one in base's own minor line, since
// that is where security fixes for it land, and the newest one overall. They
// are often the same release. It returns none when base is the newest.
func newerReleases(base string, all []string) ([]string, error) {
	b, ok := parseRelease(base)
	if !ok {
		return nil, fmt.Errorf("%q is not a stable Go release like 1.27.4", base)
	}
	if !slices.Contains(all, base) {
		return nil, fmt.Errorf("Go %s is not among the %d Go versions the go command lists", base, len(all))
	}
	newestInLine, newest := b, b
	names := map[[3]int]string{}
	for _, v := range all {
		n, ok := parseRelease(v)
		if !ok {
			continue
		}
		names[n] = v
		if slices.Compare(n[:], newest[:]) > 0 {
			newest = n
		}
		if n[0] == b[0] && n[1] == b[1] && n[2] > newestInLine[2] {
			newestInLine = n
		}
	}
	var targets []string
	for _, n := range [][3]int{newestInLine, newest} {
		if n != b && !slices.Contains(targets, names[n]) {
			targets = append(targets, names[n])
		}
	}
	return targets, nil
}

// goVersions and goroot are the two lookups that need the network. They are
// variables so that the tests can put made-up Go releases in their place.
var (
	// goVersions returns every Go version there is, like 1.27.4 and 1.28rc1.
	goVersions = func() ([]string, error) {
		// Run outside the module so its vendor directory and go.mod don't
		// get a say in this lookup.
		list, err := goOutput(os.TempDir(), "list", "-m", "-versions", "go")
		return strings.Fields(list), err
	}
	// goroot returns the GOROOT of the given Go version. The go command
	// downloads that toolchain if it has to, and a toolchain comes with its
	// src directory.
	goroot = func(version string) (string, error) {
		cmd := exec.Command("go", "env", "GOROOT")
		cmd.Dir = os.TempDir()
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=go"+version)
		out, err := output(cmd)
		return strings.TrimSpace(out), err
	}
)

func goOutput(dir string, args ...string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	return output(cmd)
}

func output(cmd *exec.Cmd) (string, error) {
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", strings.Join(cmd.Args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// skipped reports whether the procedure's step A1 deletes this file or
// directory from the fork. A change to one of them can't put the fork behind.
func skipped(name string, isDir bool) bool {
	if isDir {
		return name == "testdata" || name == "fipsonly"
	}
	return strings.HasSuffix(name, "_test.go") || name == "defaults_boring.go"
}

// changedFiles lists the files under upstreamDirs that differ between two
// GOROOT/src trees, or that only one of them has.
func changedFiles(baseSrc, targetSrc string) ([]string, error) {
	base, err := readTree(baseSrc)
	if err != nil {
		return nil, err
	}
	target, err := readTree(targetSrc)
	if err != nil {
		return nil, err
	}
	var changed []string
	for name, content := range base {
		other, ok := target[name]
		if !ok {
			changed = append(changed, name+" (removed)")
		} else if !bytes.Equal(content, other) {
			changed = append(changed, name)
		}
	}
	for name := range target {
		if _, ok := base[name]; !ok {
			changed = append(changed, name+" (added)")
		}
	}
	slices.Sort(changed)
	return changed, nil
}

func readTree(src string) (map[string][]byte, error) {
	files := map[string][]byte{}
	for _, dir := range upstreamDirs {
		root := filepath.Join(src, filepath.FromSlash(dir))
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				// A release that doesn't have one of these directories at
				// all shows up as its files being added or removed.
				if path == root && errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				return err
			}
			if skipped(d.Name(), d.IsDir()) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(src, path)
			if err != nil {
				return err
			}
			files[filepath.ToSlash(rel)] = content
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no crypto/tls sources under %s", src)
	}
	return files, nil
}
