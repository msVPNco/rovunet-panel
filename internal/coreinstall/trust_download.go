package coreinstall

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/safefile"
)

// TrustRuntimeAvailable is read-only when no runtime has been admitted. A
// corrupt or substituted executable is a distinct error, never "not installed".
func TrustRuntimeAvailable() (bool, error) {
	path := supplementalPath("mihomo")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := verifyTrustRuntime(path); err != nil {
		return false, err
	}
	return true, nil
}

func trustDownloadURL(arch string) (string, error) {
	const base = "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/"
	switch arch {
	case "amd64":
		return base + "mihomo-linux-amd64-v1-v1.19.35.gz", nil
	case "arm64":
		return base + "mihomo-linux-arm64-v1.19.35.gz", nil
	default:
		return "", fmt.Errorf("unsupported TrustTunnel architecture")
	}
}

// DownloadTrustRuntime is called only on an explicit administrator request.
// Use a fixed official release URL, exact size and digest, and the existing
// private admission path. Never replace an altered executable silently.
func DownloadTrustRuntime() error {
	if available, err := TrustRuntimeAvailable(); err != nil || available {
		return err
	}
	if err := trustDir(); err != nil {
		return err
	}
	source, err := trustDownloadURL(runtime.GOARCH)
	if err != nil {
		return err
	}
	pin := trustPins[runtime.GOARCH]
	client := &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil {
				return fmt.Errorf("unsafe runtime download redirect")
			}
			switch req.URL.Hostname() {
			case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
				return nil
			default:
				return fmt.Errorf("unexpected runtime download host")
			}
		},
	}
	resp, err := client.Get(source)
	if err != nil {
		return fmt.Errorf("pinned TrustTunnel download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || (resp.ContentLength >= 0 && resp.ContentLength != pin.Size) {
		return fmt.Errorf("unexpected pinned runtime response")
	}
	file, err := os.CreateTemp(trustRuntimeDir, ".download-*.gz")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	n, err := io.Copy(file, io.LimitReader(resp.Body, pin.Size+1))
	if err != nil || n != pin.Size {
		return fmt.Errorf("pinned runtime download size mismatch")
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return InstallTrustRuntime(file.Name())
}

const trustAutoMarker = "automatic-setup-v1"
const trustAutoContents = "rovunet-trusttunnel-auto-v1\n"

// EnableAutomaticTrustSetup is an explicit administrator opt-in. Merely
// importing an engine for a manual test does not authorize future listeners.
func EnableAutomaticTrustSetup() error {
	ready, err := TrustRuntimeAvailable()
	if err != nil {
		return err
	}
	if !ready {
		return fmt.Errorf("verified TrustTunnel runtime is required")
	}
	path := filepath.Join(trustRuntimeDir, trustAutoMarker)
	if _, err := os.Lstat(path); err == nil {
		_, err = TrustAutomaticReady()
		return err
	} else if !os.IsNotExist(err) {
		return err
	}
	return safefile.Write(path, []byte(trustAutoContents), 0600)
}

// TrustAutomaticReady never creates state for installations that did not opt in.
func TrustAutomaticReady() (bool, error) {
	path := filepath.Join(trustRuntimeDir, trustAutoMarker)
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := trustDir(); err != nil {
		return false, err
	}
	data, err := privateRuntimeFile(path, 128)
	if err != nil || string(data) != trustAutoContents {
		return false, fmt.Errorf("invalid TrustTunnel automatic setup opt-in")
	}
	ready, err := TrustRuntimeAvailable()
	if err == nil && !ready {
		err = fmt.Errorf("automatic TrustTunnel runtime is missing; re-admit the pinned runtime")
	}
	return ready, err
}
