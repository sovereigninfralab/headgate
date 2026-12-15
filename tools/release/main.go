// SPDX-License-Identifier: Apache-2.0

// Command release builds Headgate's release archives. It is run by the
// release workflow (.github/workflows/release.yml) and is not part of the
// headgate program.
//
//	SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) go run ./tools/release -version v0.1.0
//
// For each target it builds headgate with CGO_ENABLED=0 and -trimpath, stamps
// the version, and packs the binary with LICENSE, README.md and CHANGELOG.md
// into headgate_<version>_<os>_<arch>.tar.gz (.zip for Windows). Every file in
// an archive gets the time in SOURCE_DATE_EPOCH, fixed permissions and no
// owner, so the same commit always gives the same bytes. It also writes
// binaries.sha256 with the checksum of each binary.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Targets are the platforms each release is built for.
var Targets = []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64"}

// docs are copied into every archive next to the binary.
var docs = []string{"LICENSE", "README.md", "CHANGELOG.md"}

var versionRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)

func main() {
	version := flag.String("version", "", "version to stamp, such as v0.1.0 (required)")
	out := flag.String("out", "dist", "output directory; must not exist yet")
	flag.Parse()
	if err := run(*version, *out); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(version, out string) error {
	if !versionRE.MatchString(version) {
		return fmt.Errorf("-version %q is not of the form v1.2.3 or v1.2.3-suffix", version)
	}
	epoch := os.Getenv("SOURCE_DATE_EPOCH")
	secs, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil || secs <= 0 {
		return fmt.Errorf("SOURCE_DATE_EPOCH must be set to the commit time in Unix seconds, got %q", epoch)
	}
	mtime := time.Unix(secs, 0).UTC()
	if _, err := os.Stat(out); err == nil {
		return fmt.Errorf("output directory %s already exists", out)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}

	var sums strings.Builder
	for _, t := range Targets {
		goos, goarch, _ := strings.Cut(t, "/")
		name := fmt.Sprintf("headgate_%s_%s_%s", strings.TrimPrefix(version, "v"), goos, goarch)
		bin := "headgate"
		if goos == "windows" {
			bin += ".exe"
		}
		binPath := filepath.Join(out, name, bin)
		if err := build(goos, goarch, version, binPath); err != nil {
			return fmt.Errorf("%s: %w", t, err)
		}
		files := []file{{name: bin, path: binPath, mode: 0o755}}
		for _, d := range docs {
			files = append(files, file{name: d, path: d, mode: 0o644})
		}
		archive := filepath.Join(out, name+".tar.gz")
		write := writeTarGz
		if goos == "windows" {
			archive = filepath.Join(out, name+".zip")
			write = writeZip
		}
		if err := writeFile(archive, func(w io.Writer) error { return write(w, name, files, mtime) }); err != nil {
			return fmt.Errorf("%s: %w", archive, err)
		}
		sum, err := sha256File(binPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%s  %s/%s\n", sum, name, bin)
		fmt.Println(archive)
	}
	return os.WriteFile(filepath.Join(out, "binaries.sha256"), []byte(sums.String()), 0o644)
}

// build compiles cmd/headgate for one target.
func build(goos, goarch, version, dst string) error {
	cmd := exec.Command("go", "build", "-trimpath",
		"-ldflags", "-s -w -X main.version="+version,
		"-o", dst, "./cmd/headgate")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	return cmd.Run()
}

// file is one entry of an archive: name inside the archive, source path, mode.
type file struct {
	name string
	path string
	mode int64
}

// writeTarGz writes files under dir/ as a gzip-compressed tar archive whose
// bytes depend only on the files' contents, names and modes and on mtime.
func writeTarGz(w io.Writer, dir string, files []file, mtime time.Time) error {
	gz, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	// gzip.Writer leaves the header's name and time empty unless set, so the
	// header is the same on every run.
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: dir + "/", Mode: 0o755, ModTime: mtime, Format: tar.FormatPAX}); err != nil {
		return err
	}
	for _, f := range files {
		data, err := os.ReadFile(f.path)
		if err != nil {
			return err
		}
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     dir + "/" + f.name,
			Mode:     f.mode,
			Size:     int64(len(data)),
			ModTime:  mtime,
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// writeZip writes files under dir/ as a zip archive whose bytes depend only
// on the files' contents, names and modes and on mtime.
func writeZip(w io.Writer, dir string, files []file, mtime time.Time) error {
	zw := zip.NewWriter(w)
	for _, f := range files {
		data, err := os.ReadFile(f.path)
		if err != nil {
			return err
		}
		hdr := &zip.FileHeader{Name: dir + "/" + f.name, Method: zip.Deflate, Modified: mtime}
		hdr.SetMode(os.FileMode(f.mode))
		fw, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		if _, err := fw.Write(data); err != nil {
			return err
		}
	}
	return zw.Close()
}

// writeFile writes what fill produces to path. Nothing is written if fill fails.
func writeFile(path string, fill func(io.Writer) error) error {
	var buf bytes.Buffer
	if err := fill(&buf); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func sha256File(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
