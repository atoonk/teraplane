package dataplane

import "testing"

// Established traffic beside a flood of new sessions against a table that is
// at its limit and stays there: every new session takes the place of an
// unanswered one that is old enough (the Steady runs of
// sess_cap_bench_test.go, at one and at eight new sessions in a vector of
// 32, with four and with eight workers). This is what a table costs while
// it is doing what the limit is for. A tree without a limit runs the same
// traffic and grows.

func mix1of32(v, p int) bool { return p < 1 }

func BenchmarkMixedDNATPressure4WorkersNew1of32(b *testing.B) {
	benchMixedDNATSteady(b, 4, mix1of32, 1)
}
func BenchmarkMixedDNATPressure4WorkersNew8of32(b *testing.B) {
	benchMixedDNATSteady(b, 4, mix8of32, 8)
}
func BenchmarkMixedDNATPressure8WorkersNew1of32(b *testing.B) {
	benchMixedDNATSteady(b, 8, mix1of32, 1)
}
func BenchmarkMixedDNATPressure8WorkersNew8of32(b *testing.B) {
	benchMixedDNATSteady(b, 8, mix8of32, 8)
}
func BenchmarkMixedPolPressure4WorkersNew1of32(b *testing.B) { benchMixedPolSteady(b, 4, mix1of32, 1) }
func BenchmarkMixedPolPressure4WorkersNew8of32(b *testing.B) { benchMixedPolSteady(b, 4, mix8of32, 8) }
func BenchmarkMixedPolPressure8WorkersNew1of32(b *testing.B) { benchMixedPolSteady(b, 8, mix1of32, 1) }
func BenchmarkMixedPolPressure8WorkersNew8of32(b *testing.B) { benchMixedPolSteady(b, 8, mix8of32, 8) }
