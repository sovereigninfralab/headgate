// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var mtime = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func testFiles(t *testing.T) []file {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "headgate")
	doc := filepath.Join(dir, "README.md")
	if err := os.WriteFile(bin, []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(doc, []byte("# Headgate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Different modification times on disk must not change the archive.
	os.Chtimes(doc, time.Now(), time.Now().Add(-time.Hour))
	return []file{{name: "headgate", path: bin, mode: 0o755}, {name: "README.md", path: doc, mode: 0o644}}
}

func TestArchivesAreReproducible(t *testing.T) {
	for name, write := range map[string]func(io.Writer, string, []file, time.Time) error{"tar.gz": writeTarGz, "zip": writeZip} {
		t.Run(name, func(t *testing.T) {
			var a, b bytes.Buffer
			if err := write(&a, "headgate_1.0.0_os_arch", testFiles(t), mtime); err != nil {
				t.Fatal(err)
			}
			if err := write(&b, "headgate_1.0.0_os_arch", testFiles(t), mtime); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(a.Bytes(), b.Bytes()) {
				t.Error("two archives of the same files differ")
			}
		})
	}
}

func TestTarGzEntries(t *testing.T) {
	var buf bytes.Buffer
	if err := writeTarGz(&buf, "pkg", testFiles(t), mtime); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if gz.Name != "" || !gz.ModTime.IsZero() {
		t.Errorf("gzip header carries name %q, time %v", gz.Name, gz.ModTime)
	}
	tr := tar.NewReader(gz)
	want := []struct {
		name string
		mode int64
	}{{"pkg/", 0o755}, {"pkg/headgate", 0o755}, {"pkg/README.md", 0o644}}
	for _, w := range want {
		h, err := tr.Next()
		if err != nil {
			t.Fatal(err)
		}
		if h.Name != w.name || h.Mode != w.mode || !h.ModTime.Equal(mtime) || h.Uid != 0 || h.Gid != 0 || h.Uname != "" {
			t.Errorf("entry %q mode %o time %v uid %d gid %d uname %q; want %q mode %o", h.Name, h.Mode, h.ModTime, h.Uid, h.Gid, h.Uname, w.name, w.mode)
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Errorf("extra entries after the expected ones: %v", err)
	}
}

func TestZipEntries(t *testing.T) {
	var buf bytes.Buffer
	if err := writeZip(&buf, "pkg", testFiles(t), mtime); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 2 {
		t.Fatalf("%d entries, want 2", len(zr.File))
	}
	for i, w := range []struct {
		name string
		mode os.FileMode
	}{{"pkg/headgate", 0o755}, {"pkg/README.md", 0o644}} {
		f := zr.File[i]
		if f.Name != w.name || f.Mode().Perm() != w.mode || !f.Modified.Equal(mtime) {
			t.Errorf("entry %q mode %v time %v; want %q mode %v", f.Name, f.Mode().Perm(), f.Modified, w.name, w.mode)
		}
	}
}

func TestRunRejectsBadInput(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1765713600")
	if err := run("0.1.0", t.TempDir()+"/out"); err == nil {
		t.Error("version without a leading v was accepted")
	}
	if err := run("v0.1.0", t.TempDir()); err == nil {
		t.Error("an existing output directory was accepted")
	}
	t.Setenv("SOURCE_DATE_EPOCH", "")
	if err := run("v0.1.0", t.TempDir()+"/out"); err == nil {
		t.Error("missing SOURCE_DATE_EPOCH was accepted")
	}
}
