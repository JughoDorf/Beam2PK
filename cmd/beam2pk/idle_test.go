package main

import (
	"strings"
	"testing"
)

func TestIdleSnapshot(t *testing.T) {
	const idle = `{"router":true,"version":"0.21.0-rc.7","proxy":{"runID":"idle","running":false,"home":false,"confirmed":false}}`
	if !idleSnapshot(strings.NewReader(idle)) {
		t.Fatal("old idle panel rejected")
	}
	for _, s := range []string{"", idle + idle, idle[:len(idle)-1], idle + strings.Repeat(" ", 2<<20), strings.Replace(idle, `"running":false`, `"running":null`, 1), strings.Replace(idle, "idle", "pending", 1), strings.Replace(idle, `"router":true`, `"pendingBoot":true,"router":true`, 1)} {
		if idleSnapshot(strings.NewReader(s)) {
			t.Fatal("ambiguous state accepted")
		}
	}
	for _, extra := range []string{`"route":"UNKNOWN"`, `"retryAt":1`, `"bootStopPending":true`, `"waitSaved":true`, `"cleanupPending":true`, `"restoring":true`, `"catalogFailures":1`, `"scheduleLost":true`, `"wanSince":1`} {
		if idleSnapshot(strings.NewReader(idle[:len(idle)-2] + "," + extra + "}}")) {
			t.Fatal(extra)
		}
	}
	for _, k := range []string{"running", "home", "confirmed"} {
		if idleSnapshot(strings.NewReader(strings.Replace(idle, k+`":false`, k+`":true`, 1))) {
			t.Fatal(k)
		}
	}
}
