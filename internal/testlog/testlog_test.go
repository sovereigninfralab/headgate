// SPDX-License-Identifier: Apache-2.0

package testlog

import (
	"bytes"
	"os"
	"testing"
)

// TestSampleIsGenerated checks that testdata/combined-sample.log is exactly
// what the generator produces, so the sample's synthetic origin can be verified.
func TestSampleIsGenerated(t *testing.T) {
	var buf bytes.Buffer
	if err := Generate(&buf); err != nil {
		t.Fatal(err)
	}
	committed, err := os.ReadFile("../../testdata/combined-sample.log")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), committed) {
		t.Fatal("testdata/combined-sample.log differs from the generator output; run: go run ./tools/genlog > testdata/combined-sample.log")
	}
}
