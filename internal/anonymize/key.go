// SPDX-License-Identifier: Apache-2.0

package anonymize

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// maxKeyFile is the largest key file read.
const maxKeyFile = 1024

// LoadOrCreateKey reads the key in the file at path, or creates the file
// with a new random key if it does not exist. created reports which.
//
// The file holds the key in hex on one line. A new key is KeySize bytes from
// crypto/rand, written to a new file with mode 0600; an existing file is
// never overwritten. On Unix, a key file that group or others can read or
// write is refused (see docs/anonymization.md for Windows).
func LoadOrCreateKey(path string) (key []byte, created bool, err error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		key, err := createKey(path)
		return key, err == nil, err
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s: key file is not a regular file", path)
	}
	if err := checkPerm(info.Mode()); err != nil {
		return nil, false, fmt.Errorf("%s: %w (mode %v)", path, err, info.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxKeyFile {
		return nil, false, fmt.Errorf("%s: key file is larger than %d bytes", path, maxKeyFile)
	}
	key, err = hex.DecodeString(string(bytes.TrimSpace(data)))
	if err != nil {
		return nil, false, fmt.Errorf("%s: key file must hold the key in hex: %w", path, err)
	}
	if len(key) < KeySize {
		return nil, false, fmt.Errorf("%s: key is %d bytes; at least %d are needed", path, len(key), KeySize)
	}
	return key, false, nil
}

func createKey(path string) ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	// O_EXCL: never replace a key that appeared since the Open above.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.WriteString(hex.EncodeToString(key) + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	return key, nil
}
