package engineinstall

// The versions used for router and local integration tests. Pin the archive
// digests, not just the tags. Refresh these entries together with the tests.
// https://github.com/XTLS/Xray-core/releases/tag/v26.11.9
// https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35
// Xray's MIPS ZIPs include both ABIs. Select xray_softfloat on MIPS.
var releases = map[string]map[string]asset{
	"xray": {
		"arm64": {
			url:    "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm64-v8a.zip",
			sha256: "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
			size:   15231921,
		},
		"arm": {
			url:    "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm32-v7a.zip",
			sha256: "19c51e08a6562705fb1cb032a84fd87df21d7e27b194f035be7e754dbe3a97b3",
			size:   15967355,
		},
		"mipsle": {
			url:    "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-mips32le.zip",
			sha256: "793dc40029283eb9ccead188b05abf0d34b64aab16ad1f6eadd204963a54837b",
			size:   24722238,
		},
		"mips": {
			url:    "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-mips32.zip",
			sha256: "4ceb213ad7cd8c1fc9250bb886e730665cddb9dfe891291b09231a204f8ba6ef",
			size:   24865673,
		},
	},
	"mihomo": {
		"arm64": {
			url:    "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-arm64-v1.19.35.gz",
			sha256: "c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94",
			size:   20698645,
		},
		"arm": {
			url:    "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-armv7-v1.19.35.gz",
			sha256: "d25c93042cbb908e84b48a02eb048fd134954d275b79fbe60d1da726614c8a68",
			size:   21064406,
		},
		"mipsle": {
			url:    "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-mipsle-softfloat-v1.19.35.gz",
			sha256: "3637b2b72c87cd38a5769ea01214226893e115bfd91af817f2e07f7cd1958c0d",
			size:   20262211,
		},
		"mips": {
			url:    "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-mips-softfloat-v1.19.35.gz",
			sha256: "5bd5836bfc92e0637da0921aae8615a9968b0a6f583cd290aba9a712587e1924",
			size:   20613263,
		},
	},
}
