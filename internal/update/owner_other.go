//go:build !linux

package update

import "os"

func rootOwned(os.FileInfo) bool { return false }
