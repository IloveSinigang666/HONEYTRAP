package engine

import "math/rand"

// Rng is a deterministic mulberry32 PRNG — same algorithm as the TS generator.
type Rng struct{ s uint32 }

func NewRng(seed uint32) *Rng { return &Rng{s: seed} }

func imul(x, y uint32) uint32 { return x * y }

func (r *Rng) Next() float64 {
	a := r.s + 0x6D2B79F5
	r.s = a
	t := imul(a^(a>>15), 1|a)
	t = (t + imul(t^(t>>7), 61|t)) ^ t
	return float64(t^(t>>14)) / 4294967296.0
}

func (r *Rng) Int(min, max int) int {
	if max <= min {
		return min
	}
	return min + int(r.Next()*float64(max-min+1))
}

func (r *Rng) Int64(min, max int64) int64 {
	return int64(r.Int(int(min), int(max)))
}

func (r *Rng) Chance(p float64) bool { return r.Next() < p }

func (r *Rng) Pick[T any](arr []T) T { return arr[r.Int(0, len(arr)-1)] }

type Weighted interface{ Weight() int }

func (r *Rng) Weighted[T Weighted](items []T) T {
	total := 0
	for _, it := range items {
		total += it.Weight()
	}
	x := int(r.Next() * float64(total))
	for _, it := range items {
		x -= it.Weight()
		if x <= 0 {
			return it
		}
	}
	return items[len(items)-1]
}

func (r *Rng) Float(min, max float64, decimals int) float64 {
	v := min + r.Next()*(max-min)
	pow := 1.0
	for i := 0; i < decimals; i++ {
		pow *= 10
	}
	return float64(int64(v*pow+0.5)) / pow
}

const hexChars = "0123456789ABCDEF"

func (r *Rng) Hex(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = hexChars[r.Int(0, 15)]
	}
	return string(b)
}

func (r *Rng) Sha256Like() string {
	const lower = "0123456789abcdef"
	b := make([]byte, 64)
	for i := range b {
		b[i] = lower[r.Int(0, 15)]
	}
	return string(b)
}

// Jitter returns a random duration in [min, max) milliseconds for the live scheduler.
func Jitter(minMs, maxMs int64) int64 {
	if maxMs <= minMs {
		return minMs
	}
	return minMs + rand.Int63n(maxMs-minMs)
}
