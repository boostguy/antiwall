//go:build tools

package mobile

// Keep golang.org/x/mobile/bind in go.mod so `gomobile bind ./mobile` works
// out of the box after `go mod tidy`.
import _ "golang.org/x/mobile/bind"
