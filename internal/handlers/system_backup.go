package handlers

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/backup"
	"github.com/msVPNco/rovunet-panel/internal/binary"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/coreinstall"
	"github.com/msVPNco/rovunet-panel/internal/dnsrouter"
	"github.com/msVPNco/rovunet-panel/internal/migrate"
	"github.com/msVPNco/rovunet-panel/internal/network"
	"github.com/msVPNco/rovunet-panel/internal/prompt"
	"github.com/msVPNco/rovunet-panel/internal/proxy"
	"github.com/msVPNco/rovunet-panel/internal/safefile"
	"github.com/msVPNco/rovunet-panel/internal/service"
	"github.com/msVPNco/rovunet-panel/internal/system"
	"github.com/msVPNco/rovunet-panel/internal/transport"
	"github.com/msVPNco/rovunet-panel/internal/usage"
	"github.com/msVPNco/rovunet-panel/internal/version"
	"github.com/msVPNco/rovunet-panel/internal/warp"
)

func handleSystemBackup(ctx *actions.Context) error {
	cfg := ctx.Config.(*config.Config)
	out := ctx.Output
	dest := ctx.GetArg("file")

	if _, err := os.Stat(config.DefaultConfigFile); err != nil {
		return actions.NewError(actions.SystemBackup, "no rovunet configuration on this server", err)
	}
	var text string
	var skipped []string
	var err error
	if requiresCoherent(cfg) {
		text, skipped, err = encodeCoherentBackup(cfg)
	} else {
		text, skipped, err = encodeBackup(cfg)
	}
	if err != nil {
		return actions.NewError(actions.SystemBackup, "failed to create backup", err)
	}
	for _, path := range skipped {
		out.Warning(fmt.Sprintf("Skipped %s (too large to be a key or certificate)", path))
	}
	text, err = protectBackup(text, ctx)
	if err != nil {
		return actions.NewError(actions.SystemBackup, "failed to protect backup", err)
	}

	// "-" writes nothing but the backup to stdout, for piping:
	//   ssh old-server rovunet backup - | ssh new-server rovunet restore -
	if dest == "-" {
		fmt.Print(text)
		return nil
	}

	if dest == "" {
		how, err := prompt.Select("Save the backup as", []actions.SelectOption{
			{Value: "file", Label: "A file on this server"},
			{Value: "text", Label: "Text to copy & paste"},
		})
		if err != nil {
			return err
		}
		if how == "file" {
			if dest, err = prompt.String("File", defaultBackupPath("rovunet-backup")); err != nil {
				return err
			}
		}
	}

	summary := fmt.Sprintf("%d tunnel(s) and %d user(s)", len(cfg.Tunnels), len(cfg.Users))
	if dest == "" {
		out.Print("")
		out.Print(strings.TrimSuffix(text, "\n"))
		out.Print("")
		out.Success("Backup of " + summary + " printed above")
		out.Info("Copy the entire block and keep its decryption key separately. Restore supports both encrypted and legacy backups.")
	} else {
		if err := writePrivateFile(dest, text); err != nil {
			return actions.NewError(actions.SystemBackup, "failed to write backup", err)
		}
		out.Success(fmt.Sprintf("Backup of %s saved to %s", summary, dest))
		if requiresCoherent(cfg) {
			out.Info("This is a forward-recovery SQLite checkpoint for the existing same-identity installation. Fresh-target disaster recovery requires an externally authenticated sealed checkpoint; do not replace a missing database with this file.")
		} else {
			out.Info(fmt.Sprintf("Copy it to the new server and run: rovunet restore %s", dest))
		}
	}
	if backup.IsEncrypted(text) {
		out.Info("Encrypted backup saved. Keep its private identity or passphrase separately; a lost decryption key cannot be recovered by Rovunet.")
	} else {
		out.Warning("This explicitly unencrypted backup contains every private key and user password. Keep it private.")
	}
	return nil
}

func handleSystemRestore(ctx *actions.Context) error {
	out := ctx.Output
	if runtime.GOOS != "linux" {
		return actions.NewError(actions.SystemRestore, "rovunet only supports Linux servers", nil)
	}

	text, err := readBackupText(ctx.GetArg("file"), out)
	if err != nil {
		return actions.NewError(actions.SystemRestore, "failed to read backup", err)
	}
	b, err := DecodePrivateBackup(text, ctx.GetArg("identity-file"), ctx.GetArg("passphrase-file"))
	if err != nil {
		return actions.NewError(actions.SystemRestore, err.Error(), nil)
	}
	if b.Coherent != nil {
		return restoreCoherentBackup(ctx, b.Coherent)
	}
	incoming := b.Config
	if requiresCoherent(incoming) || requiresCoherent(ctx.Config.(*config.Config)) {
		return errors.New("this installation requires coherent forward recovery; legacy restore is disabled before any writes")
	}
	for _, reason := range b.DroppedUsers {
		out.Warning("Skipping a user: " + reason)
	}

	out.Print("")
	out.Print(fmt.Sprintf("  Backup from %s (rovunet %s)", b.Created.Local().Format("2006-01-02 15:04"), b.Version))
	for _, t := range incoming.Tunnels {
		out.Print(fmt.Sprintf("    %-20s %-14s %s", t.Tag, t.Transport, t.Domain))
	}
	warpState := "off"
	if incoming.Warp.Enabled {
		warpState = "on"
	}
	out.Print(fmt.Sprintf("    %d user(s), WARP %s", len(incoming.Users), warpState))
	out.Print("")

	current := ctx.Config.(*config.Config)
	legacyPending := migrate.Needed() && os.Geteuid() == 0
	if legacyPending {
		current, err = config.LoadFrom(filepath.Join(migrate.OldConfigDir, "config.json"))
		if err != nil {
			return actions.NewError(actions.SystemRestore, "backup authenticated but the existing legacy configuration cannot be read; no migration started", err)
		}
		out.Warning("The legacy layout will migrate only after this authenticated restore is confirmed")
	}
	_, statErr := os.Stat(config.DefaultConfigFile)
	replacing := (statErr == nil || legacyPending) && (len(current.Tunnels) > 0 || len(current.Users) > 0)
	if replacing {
		out.Warning(fmt.Sprintf("This server already has %d tunnel(s) and %d user(s). The backup replaces them (they are saved to a file first).",
			len(current.Tunnels), len(current.Users)))
	}
	if ctx.GetArg("yes") == "" {
		ok, err := prompt.Confirm("Restore this backup on this server?")
		if err != nil {
			return actions.NewError(actions.SystemRestore, "can't ask for confirmation (no terminal); run again with --yes", err)
		}
		if !ok {
			out.Info("Cancelled")
			return nil
		}
	}
	progress := &restoreProgress{OutputWriter: out, warnings: len(b.DroppedUsers)}
	out = progress
	if legacyPending {
		if err := migrate.Run(func(message string) { out.Info(message) }); err != nil {
			return actions.NewError(actions.SystemRestore, "backup authenticated; confirmed legacy migration did not finish; retain recovery state", err)
		}
		current, err = config.LoadFrom(config.DefaultConfigFile)
		if err != nil {
			return actions.NewError(actions.SystemRestore, "legacy migration ran but the resulting configuration cannot be read; restore is pending", err)
		}
		_, statErr = os.Stat(config.DefaultConfigFile)
	}

	// Retain a complete current setup before installing even runtime binaries.
	// Cleanup must wait until both backup and required runtime checks succeed.
	if replacing {
		path := defaultBackupPath("rovunet-pre-restore")
		text, skipped, err := encodeBackup(current)
		if err == nil && len(skipped) != 0 {
			return actions.NewError(actions.SystemRestore, "current setup backup would omit files; restore refused before cleanup", nil)
		}
		if err == nil {
			err = writePrivateFile(path, text)
		}
		if err != nil {
			return actions.NewError(actions.SystemRestore, "failed to save the current setup; nothing was changed", err)
		}
		out.Info("Current setup saved to " + path)
	} else if statErr == nil {
		// Nothing to replace, but the file may be one that failed to load.
		if err := copyFile(config.DefaultConfigFile, config.DefaultConfigFile+".pre-restore"); err != nil {
			return actions.NewError(actions.SystemRestore, "failed to retain the existing configuration; restore not started", err)
		}
	}
	for _, bin := range neededBinaries(incoming) {
		out.Info(fmt.Sprintf("Installing %s...", bin))
		if err := binary.EnsureInstalled(bin); err != nil {
			return actions.NewError(actions.SystemRestore, fmt.Sprintf("failed to install %s; current configuration and retained recovery backup were not removed", bin), err)
		}
	}
	if replacing {
		clearSetup(current, incoming, out)
	}

	if err := system.EnsureUser(); err != nil {
		return actions.NewError(actions.SystemRestore, "failed to create system user", err)
	}
	for _, dir := range []string{config.DefaultConfigDir, config.DefaultTunnelDir} {
		if err := system.EnsureDir(dir, "root"); err != nil {
			return actions.NewError(actions.SystemRestore, fmt.Sprintf("failed to create %s", dir), err)
		}
	}

	cfg, err := b.Restore(config.DefaultTunnelDir)
	if err != nil {
		return actions.NewError(actions.SystemRestore, "failed to write tunnel keys", err)
	}
	restoreUsers(cfg, out)
	if err := cfg.SaveTo(config.DefaultConfigFile); err != nil {
		return actions.NewError(actions.SystemRestore, "failed to save config", err)
	}
	out.Info("Backup files written; checking account, counter and service restoration")
	if err := usage.RestoreHistory(b.UsageHistory); err != nil {
		out.Warning("Failed to restore counter history: " + err.Error())
	}
	if len(b.Usage) > 0 {
		if err := usage.Restore(b.Usage); err != nil {
			out.Warning("Failed to restore traffic usage: " + err.Error())
		}
	}

	openTunnelPorts(cfg, out)

	names, err := b.RestoreCores(coreinstall.Root)
	if err != nil {
		out.Warning("Failed to restore Xray cores: " + err.Error())
	}
	for _, name := range names {
		if err := coreinstall.Activate(name); err != nil {
			out.Warning(fmt.Sprintf("Xray core %q restored but not started: %v", name, err))
		} else {
			out.Success(fmt.Sprintf("Xray core %q restored and started", name))
		}
	}

	if current.Warp.Enabled && !cfg.Warp.Enabled {
		_ = warp.Disable()
	}
	if cfg.Warp.Enabled {
		out.Info("Setting up Cloudflare WARP...")
		err := warp.Setup(cfg, func(msg string) { out.Info(msg) })
		if err == nil {
			err = warp.Enable()
		}
		if err != nil {
			out.Warning("WARP setup failed, continuing without it: " + err.Error())
			cfg.Warp.Enabled = false
			if err := cfg.SaveTo(config.DefaultConfigFile); err != nil {
				out.Warning("Failed to save config: " + err.Error())
			}
		}
	}
	proxy.RunAsUser = ""
	if cfg.Warp.Enabled {
		proxy.RunAsUser = warp.SocksUser
	}

	for i := range cfg.Tunnels {
		t := &cfg.Tunnels[i]
		if t.HasManagedService() && t.Port > 0 {
			if err := network.ServicePort(t.Port, "udp", service.TunnelServiceName(t.Tag)); err != nil {
				return err
			}
		}
		if err := transport.CreateService(t, cfg); err != nil {
			out.Warning(fmt.Sprintf("Failed to start %s: %v", t.Tag, err))
			continue
		}
		if service.Exists(service.TunnelServiceName(t.Tag)) {
			out.Success(fmt.Sprintf("  %s started", t.Tag))
		}
	}

	// Also when the backup needs none: an existing proxy must drop the old users.
	if needsSOCKS(cfg) || service.Exists("rovunet-socks5") {
		if err := network.ServicePort(1080, "tcp", "rovunet-socks5"); err != nil {
			return err
		}
		if err := setupSOCKS(cfg); err != nil {
			out.Warning("Failed to set up SOCKS5 proxy: " + err.Error())
		}
	}

	hasDNS := false
	for _, t := range cfg.Tunnels {
		hasDNS = hasDNS || t.IsDNSTunnel()
	}
	if hasDNS {
		if err := network.ServicePort(53, "udp", "rovunet-dnsrouter"); err != nil {
			return err
		}
		if err := dnsrouter.CreateRouterService(); err != nil {
			out.Warning("Failed to create DNS router service: " + err.Error())
		} else if err := dnsrouter.RestartRouterService(); err != nil {
			out.Warning("Failed to start DNS router: " + err.Error())
		} else {
			out.Success("DNS router started on port 53")
		}
	} else if service.Exists("rovunet-dnsrouter") {
		_ = dnsrouter.RestartRouterService()
	}

	out.Print("")
	if err := WriteSubscriptions(cfg, out); err != nil {
		return actions.NewError(actions.SystemRestore, "setup restored but refreshing subscriptions failed", err)
	}
	if progress.warnings > 0 {
		return actions.NewError(actions.SystemRestore, "backup files were restored but account, usage or service recovery is incomplete; inspect the warnings and retained pre-restore backup", nil)
	}
	out.Success(fmt.Sprintf("Restore complete: %d tunnel(s), %d user(s)", len(cfg.Tunnels), len(cfg.Users)))
	records := cfg.ServerHostnames()
	var vlessDomains []string
	for _, t := range cfg.Tunnels {
		if t.VLESS != nil && t.Domain != "" {
			vlessDomains = append(vlessDomains, t.Domain)
		}
	}
	if len(records) > 0 || len(vlessDomains) > 0 {
		out.Info("Point these DNS records at this server's IP; clients then work unchanged (same keys and passwords):")
		for _, r := range records {
			out.Print("      A  record: " + r)
		}
		for _, d := range vlessDomains {
			out.Print("      A  record: " + d + " (VLESS: keep it Proxied at Cloudflare)")
		}
	}
	if cfg.PublicAddress != "" {
		out.Info(fmt.Sprintf("Client configs use the backup's public address %s. If this server's differs, change it with: sudo rovunet config address", cfg.PublicAddress))
	}
	return nil
}

// Any failed restore step makes the command incomplete even when continuing
// other independent steps was useful. Warning text stays local to the operator.
type restoreProgress struct {
	actions.OutputWriter
	warnings int
}

func (p *restoreProgress) Warning(message string) {
	p.warnings++
	p.OutputWriter.Warning(message)
}

// encodeBackup returns cfg and its tunnels' files as backup text, and the
// files left out because they were too large.
func encodeBackup(cfg *config.Config) (string, []string, error) {
	if requiresCoherent(cfg) {
		return "", nil, errors.New("coherent snapshot required for SQLite or operation receipts")
	}
	b, err := backup.Create(cfg, config.DefaultTunnelDir, version.String())
	if err != nil {
		return "", nil, err
	}
	if err := b.AddCores(coreinstall.Root); err != nil {
		return "", nil, err
	}
	b.Usage = usage.Totals()
	b.UsageHistory, err = usage.History()
	if err != nil {
		return "", nil, err
	}
	text, err := b.Encode()
	return text, b.Skipped, err
}

// readBackupText reads a backup from a file, from stdin ("-"), or, with no
// argument, asks for a file or a paste.
func readBackupText(arg string, out actions.OutputWriter) (string, error) {
	if arg == "-" {
		data, err := io.ReadAll(io.LimitReader(os.Stdin, backup.MaxEncodedSize+1))
		if len(data) > backup.MaxEncodedSize {
			return "", fmt.Errorf("backup is too large")
		}
		return string(data), err
	}
	if arg == "" {
		how, err := prompt.Select("Restore from", []actions.SelectOption{
			{Value: "file", Label: "A file on this server"},
			{Value: "text", Label: "Pasted text"},
		})
		if err != nil {
			return "", err
		}
		if how == "text" {
			out.Info("Paste the backup, from the BEGIN line to the END line:")
			text, err := prompt.Lines(backup.EndMarker, backup.LegacyEndMarker, "-----END AGE ENCRYPTED FILE-----")
			if len(text) > backup.MaxEncodedSize {
				return "", fmt.Errorf("backup is too large")
			}
			return text, err
		}
		if arg, err = prompt.String("Backup file", ""); err != nil {
			return "", err
		}
		if arg == "" {
			return "", fmt.Errorf("no file given")
		}
	}
	f, err := os.Open(arg)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, backup.MaxEncodedSize+1))
	if len(data) > backup.MaxEncodedSize {
		return "", fmt.Errorf("backup is too large")
	}
	return string(data), err
}

// clearSetup stops and removes the current tunnels and removes the users the
// backup doesn't have, so nothing from the old setup keeps running or keeps
// access. Both are in the pre-restore backup.
func clearSetup(current, incoming *config.Config, out actions.OutputWriter) {
	for _, t := range current.Tunnels {
		if err := transport.RemoveService(t.Tag); err != nil {
			out.Warning(fmt.Sprintf("Failed to remove service for %s: %v", t.Tag, err))
		}
		if err := os.RemoveAll(config.TunnelDir(t.Tag)); err != nil {
			out.Warning(fmt.Sprintf("Failed to remove %s: %v", config.TunnelDir(t.Tag), err))
		}
	}
	for _, u := range current.Users {
		if incoming.GetUser(u.Username) != nil {
			continue
		}
		if err := revokeSSH(u.Username); err != nil {
			out.Warning(fmt.Sprintf("Failed to remove user %q: %v", u.Username, err))
		} else {
			out.Info(fmt.Sprintf("Removed user %q (not in the backup)", u.Username))
		}
	}
}

// restoreUsers creates cfg's users as SSH accounts, except those with a
// traffic limit, who are not given one. A name taken by an
// account rovunet didn't create (e.g. "ubuntu") is skipped and dropped from
// cfg: a restore must never change another account's password.
func restoreUsers(cfg *config.Config, out actions.OutputWriter) {
	kept := cfg.Users[:0]
	for _, u := range cfg.Users {
		if system.UserExists(u.Username) && !system.IsSSHUser(u.Username) {
			out.Warning(fmt.Sprintf("Skipped user %q: an account with that name already exists on this server", u.Username))
			continue
		}
		if err := grantSSH(u); err != nil {
			out.Warning(fmt.Sprintf("Failed to set up user %q: %v", u.Username, err))
		}
		kept = append(kept, u)
	}
	cfg.Users = kept
}

// openTunnelPorts opens the firewall ports cfg's tunnels listen on.
func openTunnelPorts(cfg *config.Config, out actions.OutputWriter) {
	type port struct {
		num   int
		proto string
	}
	var ports []port
	dns := false
	for _, t := range cfg.Tunnels {
		switch {
		case t.IsDNSTunnel():
			dns = true
			ports = append(ports, port{53, "udp"}, port{53, "tcp"})
		case t.Transport == config.TransportNaive:
			https := 443
			if t.Naive.Port > 0 {
				https = t.Naive.Port
			}
			ports = append(ports, port{80, "tcp"}, port{https, "tcp"})
		case t.Transport == config.TransportStunTLS && t.StunTLS.Port > 0:
			ports = append(ports, port{t.StunTLS.Port, "tcp"})
		case t.Transport == config.TransportVLESS && t.VLESS != nil:
			ports = append(ports, port{t.VLESS.Port, "tcp"})
		case t.Transport == config.TransportSSH:
			ports = append(ports, port{sshPort(cfg), "tcp"})
		case t.Transport == config.TransportSOCKS:
			ports = append(ports, port{1080, "tcp"})
		}
	}

	opened := make(map[port]bool)
	for _, p := range ports {
		if opened[p] {
			continue
		}
		opened[p] = true
		if err := network.AllowPort(p.num, p.proto); err != nil {
			out.Warning(fmt.Sprintf("Failed to open port %d/%s: %v", p.num, p.proto, err))
		}
	}
	if dns {
		if err := network.DisableResolvedStub(); err != nil {
			out.Warning("Failed to disable systemd-resolved stub: " + err.Error())
		}
	}
	if len(ports) > 0 && !network.HostFirewallActive() {
		out.Info("No host firewall detected. If your VPS has an external firewall (cloud security groups, provider firewall), open the required ports there.")
	}
}

// sshPort returns the port of the SSH backend, 22 if unset.
func sshPort(cfg *config.Config) int {
	if b := cfg.GetBackend(config.BackendSSH); b != nil {
		if _, p, err := net.SplitHostPort(b.Address); err == nil {
			if n, err := strconv.Atoi(p); err == nil {
				return n
			}
		}
	}
	return 22
}

// neededBinaries lists the transport binaries cfg's tunnels run.
func neededBinaries(cfg *config.Config) []string {
	seen := make(map[string]bool)
	var bins []string
	for _, t := range cfg.Tunnels {
		if bin, ok := config.TransportBinaries[t.Transport]; ok && !seen[bin] {
			seen[bin] = true
			bins = append(bins, bin)
		}
	}
	sort.Strings(bins)
	return bins
}

// needsSOCKS reports whether any tunnel relays to the SOCKS5 proxy or
// exposes it directly. NaiveProxy is its own forward proxy.
func needsSOCKS(cfg *config.Config) bool {
	for _, t := range cfg.Tunnels {
		if t.Transport == config.TransportSOCKS || (t.Backend == config.BackendSOCKS && t.Transport != config.TransportNaive) {
			return true
		}
	}
	return false
}

// syncNaive pushes the current user list into NaiveProxy's basic_auth.
func syncNaive(cfg *config.Config, out interface{ Warning(string) }) {
	if err := transport.SyncNaive(cfg); err != nil && out != nil {
		out.Warning("Failed to update NaiveProxy users: " + err.Error())
	}
	// The users' subscription files follow the same changes.
	if err := WriteSubscriptions(cfg, discardOutput{}); err != nil && out != nil {
		out.Warning("Failed to update subscription files: " + err.Error())
	}
}

// defaultBackupPath returns a timestamped file name in the home directory.
func defaultBackupPath(prefix string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "/root"
	}
	return filepath.Join(home, fmt.Sprintf("%s-%s.txt", prefix, time.Now().Format("20060102-150405")))
}

// writePrivateFile writes text to path readable only by its owner.
func writePrivateFile(path, text string) error {
	return safefile.Write(path, []byte(text), 0600)
}

// discardOutput drops all messages.
type discardOutput struct{}

func (discardOutput) Info(string)    {}
func (discardOutput) Success(string) {}
func (discardOutput) Warning(string) {}
func (discardOutput) Error(string)   {}
func (discardOutput) Print(string)   {}
