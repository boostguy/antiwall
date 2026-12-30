//go:build !ios

package mobile

func applyPlatformTuning() {}

func platformTCPBufSize() int {
	return 1 << 20
}
