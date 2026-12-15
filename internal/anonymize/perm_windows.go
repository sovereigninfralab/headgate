// SPDX-License-Identifier: Apache-2.0

//go:build windows

package anonymize

import "io/fs"

// checkPerm does nothing on Windows. Access to files there is controlled by
// access control lists, which Go's file mode bits do not show: os.Stat
// reports 0666 or 0444 whatever the ACL says, so a check of the mode would
// refuse nothing or everything. Protect the key file with its ACL.
func checkPerm(fs.FileMode) error { return nil }
