//go:build !yarax || !cgo

package yarax

import (
	"fmt"

	"github.com/octesy/octaguard-agent/internal/engines"
)

func newNativeScanner(_ string) (Scanner, error) {
	return nil, fmt.Errorf("%w: compiled without -tags yarax / libyara_x_capi", engines.ErrUnavailable)
}
