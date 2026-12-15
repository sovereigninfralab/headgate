// SPDX-License-Identifier: Apache-2.0

package accesslog

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
)

// DefaultMaxLineLength is the longest line, in bytes without the line ending,
// that a Reader parses unless told otherwise.
const DefaultMaxLineLength = 64 << 10

// gzipMagic starts every gzip stream (RFC 1952, section 2.3.1).
var gzipMagic = []byte{0x1f, 0x8b}

// Reader reads access log entries from a stream, one line at a time, without
// loading the whole input into memory.
type Reader struct {
	br     *bufio.Reader
	gz     *gzip.Reader
	max    int
	line   int64
	buf    []byte
	gzip   bool
	failed error
}

// NewReader returns a Reader for r. If r starts with the gzip magic bytes it
// is decompressed, whatever its name; concatenated gzip members, as written by
// log rotation tools, are read in turn. maxLine is the longest line accepted,
// in bytes without the line ending; 0 or less means DefaultMaxLineLength.
func NewReader(r io.Reader, maxLine int) (*Reader, error) {
	if maxLine <= 0 {
		maxLine = DefaultMaxLineLength
	}
	rd := &Reader{max: maxLine}
	br := bufio.NewReaderSize(r, 64<<10)
	if magic, _ := br.Peek(len(gzipMagic)); bytes.Equal(magic, gzipMagic) {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("gzip: %w", err)
		}
		rd.gz, rd.gzip = gz, true
		br = bufio.NewReaderSize(gz, 64<<10)
	}
	rd.br = br
	return rd, nil
}

// Gzipped reports whether the input was gzip-compressed.
func (r *Reader) Gzipped() bool { return r.gzip }

// Line returns the number of lines read so far, counting blank, rejected and
// too-long lines. After Next it is the line number of the line just returned.
func (r *Reader) Line() int64 { return r.line }

// Next returns the next entry. Blank lines are skipped. A line that cannot be
// parsed, or is longer than the maximum, gives a *ParseError with its line
// number; the caller may count it and call Next again. At the end of the
// input Next returns io.EOF. Any other error, such as corrupt gzip data, ends
// the input: later calls return it again.
func (r *Reader) Next() (Entry, error) {
	for {
		if r.failed != nil {
			return Entry{}, r.failed
		}
		raw, tooLong, err := r.readLine()
		if err != nil {
			r.failed = err
			return Entry{}, err
		}
		r.line++
		if tooLong {
			return Entry{}, &ParseError{Line: r.line, Reason: ReasonTooLong,
				Detail: fmt.Sprintf("line longer than %d bytes", r.max)}
		}
		e, err := Parse(string(raw))
		if err == ErrEmpty {
			continue
		}
		if pe, ok := err.(*ParseError); ok {
			pe.Line = r.line
		}
		return e, err
	}
}

// readLine returns the next line without its line ending. A line longer than
// r.max is consumed and reported with tooLong set and no data. The last line
// of the input need not end with a newline. io.EOF is returned only when no
// bytes are left.
func (r *Reader) readLine() (line []byte, tooLong bool, err error) {
	r.buf = r.buf[:0]
	n := 0
	for {
		chunk, err := r.br.ReadSlice('\n')
		n += len(chunk)
		if !tooLong {
			r.buf = append(r.buf, chunk...)
			if len(r.buf) > r.max+2 { // room for "\r\n"
				tooLong, r.buf = true, r.buf[:0]
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if n == 0 {
			return nil, false, err // io.EOF or a read error, with nothing read
		}
		if err != nil && err != io.EOF {
			return nil, false, err
		}
		if tooLong {
			return nil, true, nil
		}
		line = trimEOL(r.buf)
		if len(line) > r.max {
			return nil, true, nil
		}
		return line, false, nil
	}
}

func trimEOL(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
		if len(b) > 0 && b[len(b)-1] == '\r' {
			b = b[:len(b)-1]
		}
	}
	return b
}

// Close releases the gzip decompressor, if any. It does not close the
// underlying reader.
func (r *Reader) Close() error {
	if r.gz != nil {
		return r.gz.Close()
	}
	return nil
}
