//go:build !ios

package nebridge

// tune is a no-op off iOS: wireguard-go's queue sizes are constants there
// and its pools are uncapped, so no staged budget is needed.
func tune() poolTuning { return poolTuning{} }
