// Generate precompressed assets during builds, never at runtime.
package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	plan, e := clientRouteData(filepath.Join("..", "..", "deployment", "keenetic", "data", "ru-lan.txt"))
	must(e)
	must(os.WriteFile("share_routes.json", append(plan, '\n'), 0644))
	paths, e := filepath.Glob("static/*")
	must(e)
	for _, p := range paths {
		if strings.HasSuffix(p, ".gz") {
			continue
		}
		data, e := os.ReadFile(p)
		must(e)
		var buf bytes.Buffer
		z, e := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		must(e)
		_, e = z.Write(data)
		must(e)
		must(z.Close())
		must(os.WriteFile(p+".gz", buf.Bytes(), 0644))
	}
}
