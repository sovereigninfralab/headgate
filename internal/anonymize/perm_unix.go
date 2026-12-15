// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package anonymize

import "io/fs"

// checkPerm refuses key files with any permission for group or others.
func checkPerm(m fs.FileMode) error {
	if m.Perm()&0o077 != 0 {
		return errKeyPerm
	}
	return nil
}
