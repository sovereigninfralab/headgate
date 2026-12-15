// SPDX-License-Identifier: Apache-2.0

package aggregate

import (
	"math"
	"math/bits"
)

// DefaultDistinctExact is how many distinct values are counted exactly
// before a Distinct switches to a HyperLogLog sketch.
const DefaultDistinctExact = 64

// hllPrecision sets the sketch to 2^12 registers: 4 KiB per sketch and a
// standard error of about 1.04/sqrt(4096), 1.6%.
const hllPrecision = 12

// Distinct counts distinct strings: exactly up to a cap, then with a
// HyperLogLog sketch (Flajolet, Fusy, Gandouet and Meunier, 2007). Hashing
// uses a fixed function, so estimates are the same on every run.
type Distinct struct {
	one   string // the first value, kept inline so one value needs no map
	n     int8   // 0 or 1 values in one; -1 once exact is in use
	exact map[string]struct{}
	regs  []uint8 // nil until the cap is passed
}

// Add records s. cap is the exact-count limit.
func (d *Distinct) Add(s string, cap int) {
	if d.regs != nil {
		d.addHash(hash64(s))
		return
	}
	switch d.n {
	case 0:
		d.one, d.n = s, 1
		return
	case 1:
		if s == d.one {
			return
		}
		d.exact = map[string]struct{}{d.one: {}}
		d.one, d.n = "", -1
	}
	d.exact[s] = struct{}{}
	if len(d.exact) > cap {
		d.regs = make([]uint8, 1<<hllPrecision)
		for v := range d.exact {
			d.addHash(hash64(v))
		}
		d.exact = nil
	}
}

func (d *Distinct) addHash(h uint64) {
	idx := h >> (64 - hllPrecision)
	w := h<<hllPrecision | 1<<(hllPrecision-1) // guard bit bounds the rank
	rank := uint8(bits.LeadingZeros64(w) + 1)
	if rank > d.regs[idx] {
		d.regs[idx] = rank
	}
}

// Estimated reports whether Count is an estimate rather than exact.
func (d *Distinct) Estimated() bool { return d.regs != nil }

// Count returns the number of distinct values added, exact or estimated.
func (d *Distinct) Count() int64 {
	if d.regs == nil {
		if d.n >= 0 {
			return int64(d.n)
		}
		return int64(len(d.exact))
	}
	m := float64(len(d.regs))
	sum, zeros := 0.0, 0
	for _, r := range d.regs {
		sum += math.Ldexp(1, -int(r))
		if r == 0 {
			zeros++
		}
	}
	alpha := 0.7213 / (1 + 1.079/m)
	est := alpha * m * m / sum
	if est <= 2.5*m && zeros > 0 { // small range: linear counting
		est = m * math.Log(m/float64(zeros))
	}
	return int64(math.Round(est))
}

// hash64 is FNV-1a followed by the SplitMix64 finalizer, which spreads FNV's
// weak low-entropy inputs over all 64 bits.
func hash64(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return h
}
