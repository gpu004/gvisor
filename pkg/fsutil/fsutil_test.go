// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fsutil

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// direntNameOffset is the offset of the name in a linux_dirent64.
const direntNameOffset = 19

// appendDirent appends a linux_dirent64 for name to buf, laid out as
// getdents64(2) does.
func appendDirent(buf []byte, ino uint64, off int64, typ uint8, name string) []byte {
	reclen := (direntNameOffset + len(name) + 1 + 7) &^ 7
	start := len(buf)
	buf = append(buf, make([]byte, reclen)...)
	d := buf[start:]
	binary.NativeEndian.PutUint64(d[0:], ino)
	binary.NativeEndian.PutUint64(d[8:], uint64(off))
	binary.NativeEndian.PutUint16(d[16:], uint16(reclen))
	d[18] = typ
	copy(d[direntNameOffset:], name)
	return buf
}

type parsedDirent struct {
	ino    uint64
	off    int64
	typ    uint8
	name   string
	reclen uint16
}

func parseAll(buf []byte) []parsedDirent {
	var got []parsedDirent
	ParseDirents(buf, func(ino uint64, off int64, typ uint8, name string, reclen uint16) {
		got = append(got, parsedDirent{ino, off, typ, name, reclen})
	})
	return got
}

func TestParseDirents(t *testing.T) {
	var buf []byte
	buf = appendDirent(buf, 1, 1, unix.DT_DIR, ".")
	buf = appendDirent(buf, 2, 2, unix.DT_DIR, "..")
	buf = appendDirent(buf, 3, 3, unix.DT_REG, "a")
	buf = appendDirent(buf, 4, 4, unix.DT_LNK, "a-much-longer-file-name")
	want := []parsedDirent{
		{3, 3, unix.DT_REG, "a", 24},
		{4, 4, unix.DT_LNK, "a-much-longer-file-name", 48},
	}
	if got := parseAll(buf); !slices.Equal(got, want) {
		t.Errorf("ParseDirents: got %+v, want %+v", got, want)
	}
}

// TestParseDirentsEndOfMapping checks that ParseDirents does not access memory
// beyond the end of buf. The final dirent is placed at the very end of a
// mapping that is followed by an inaccessible page, so any access past the end
// of buf faults.
func TestParseDirentsEndOfMapping(t *testing.T) {
	pageSize := os.Getpagesize()
	m, err := unix.Mmap(-1, 0, 2*pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatalf("mmap: %v", err)
	}
	defer unix.Munmap(m)
	if err := unix.Mprotect(m[pageSize:], unix.PROT_NONE); err != nil {
		t.Fatalf("mprotect: %v", err)
	}
	dirent := appendDirent(nil, 5, 5, unix.DT_REG, "f")
	buf := m[pageSize-len(dirent) : pageSize]
	copy(buf, dirent)

	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	var got []parsedDirent
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ParseDirents accessed memory beyond the end of its %d-byte buffer: %v", len(buf), r)
			}
		}()
		got = parseAll(buf)
	}()
	want := []parsedDirent{{5, 5, unix.DT_REG, "f", 24}}
	if !slices.Equal(got, want) {
		t.Errorf("ParseDirents: got %+v, want %+v", got, want)
	}
}

// TestForEachDirent checks ForEachDirent against a real directory.
func TestForEachDirent(t *testing.T) {
	dir := t.TempDir()
	want := []string{"a", "bb", "ccc"}
	for _, name := range want {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	got, err := DirentNames(fd)
	if err != nil {
		t.Fatalf("DirentNames: %v", err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("DirentNames: got %v, want %v", got, want)
	}
}
