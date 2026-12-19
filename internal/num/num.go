// Package num provides small bounds-safe numeric conversion helpers.
package num

import "math"

// ClampInt32 converts v to int32, saturating at [math.MinInt32, math.MaxInt32].
func ClampInt32[T ~int | ~int64](v T) int32 {
	if int64(v) > math.MaxInt32 {
		return math.MaxInt32
	}
	if int64(v) < math.MinInt32 {
		return math.MinInt32
	}
	return int32(v)
}

// ClampNonNegInt32 converts v to a non-negative int32, saturating at [0, math.MaxInt32].
func ClampNonNegInt32[T ~int | ~int64](v T) int32 {
	if v < 0 {
		return 0
	}
	if int64(v) > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(v)
}
