// Optional one-shot bridge for a running pre-repair panel on Entware.
package main

import (
	"beam2pk/internal/router/keenetic"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 3 || (os.Args[1] != "--check" && os.Args[1] != "--event") {
		os.Exit(2)
	}
	n, err := keenetic.RepairHomeEvent(os.Args[2], os.Args[1] == "--check")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("verified added=%d\n", n)
}
