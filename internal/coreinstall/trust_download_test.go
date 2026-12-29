package coreinstall

import (
	"strings"
	"testing"
)

func TestTrustPinnedDownloadURLs(t *testing.T) {
	for arch, base := range map[string]string{"amd64":"mihomo-linux-amd64-v1-v1.19.35.gz","arm64":"mihomo-linux-arm64-v1.19.35.gz"} {
		u, err := trustDownloadURL(arch)
		if err != nil || !strings.HasPrefix(u,"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/") || !strings.HasSuffix(u,base) || trustPins[arch].Size<=0 || len(trustPins[arch].SHA)!=64 {
			t.Fatalf("invalid pinned architecture %s",arch)
		}
	}
	if _,err := trustDownloadURL("unsupported");err==nil{t.Fatal("unreviewed architecture accepted")}
}
