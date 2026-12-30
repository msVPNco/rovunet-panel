package menu

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/i18n"
	"github.com/msVPNco/rovunet-panel/internal/prompt"
	"github.com/msVPNco/rovunet-panel/internal/status"
	"github.com/msVPNco/rovunet-panel/internal/version"
)

// errQuit ends the menu after an action that removes the panel.
var errQuit = errors.New("quit")

const banner = `
 ____                                     _
|  _ \   ___  __   __ _   _  _ __    ___ | |_
| |_) | / _ \ \ \ / /| | | || '_ \  / _ \| __|
|  _ < | (_) | \ V / | |_| || | | ||  __/| |_
|_| \_\ \___/   \_/   \__,_||_| |_| \___| \__|
             Rovunet Panel`

var reader = bufio.NewReader(os.Stdin)

// Dispatcher is set by cmd package to break the import cycle.
var Dispatcher func(id string, ctx *actions.Context) error

// Run launches the interactive TUI menu.
func Run(cfg *config.Config, cfgErr error) error {
	for {
		choice, err := showMainMenu(cfg, cfgErr)
		if err != nil {
			return err
		}

		switch choice {
		case "overview":
			// The menu redraws itself; nothing to run.
		case "tunnels":
			if err := tunnelMenu(cfg); err != nil {
				printError(err)
			}
		case "users":
			if err := runAction(actions.SystemUsers, cfg); err != nil {
				printError(err)
			}
			waitForEnter()
		case "maintenance":
			if err := maintenanceMenu(cfg); err != nil {
				if errors.Is(err, errQuit) {
					return nil
				}
				printError(err)
			}
		case "vps":
			if err := runVPSMenu(reader, os.Stdout, VPSManager); err != nil {
				printError(err)
			}
		case "quit":
			fmt.Println("  " + i18n.T(i18n.MenuBye))
			return nil
		default:
			fmt.Println("  " + i18n.T(i18n.MenuUnknown))
			waitForEnter()
		}
	}
}

// showMainMenu clears the screen and draws the overview above the choices.
// Looking at the server state before picking a number is the point of the
// five-section layout.
func showMainMenu(cfg *config.Config, cfgErr error) (string, error) {
	actions.ClearScreen()
	fmt.Println(banner)
	fmt.Printf("  %s\n\n", version.String())
	if cfgErr != nil {
		fmt.Printf("  \033[1;33m[!]\033[0m Config warning: %v\n\n", cfgErr)
	}
	printDashboard(cfg)
	fmt.Println("  " + i18n.T(i18n.MenuTitle))
	fmt.Println("  ─────────")
	fmt.Printf("  1) %s\n", i18n.T(i18n.MenuOverview))
	fmt.Printf("  2) %s\n", i18n.T(i18n.MenuTunnels))
	fmt.Printf("  3) %s\n", i18n.T(i18n.MenuUsers))
	fmt.Printf("  4) %s\n", i18n.T(i18n.MenuMaintenance))
	fmt.Printf("  5) %s\n", i18n.T(i18n.MenuVPSManage))
	fmt.Printf("  0) %s\n", i18n.T(i18n.MenuQuit))
	fmt.Print("\n  " + i18n.T(i18n.MenuChoice) + ": ")

	line, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	switch trimLine(line) {
	case "1", "overview", "status":
		return "overview", nil
	case "2", "tunnels":
		return "tunnels", nil
	case "3", "users":
		return "users", nil
	case "4", "maintenance", "maint":
		return "maintenance", nil
	case "5", "vps":
		return "vps", nil
	case "0", "q", "quit", "exit":
		return "quit", nil
	}
	return "", nil
}

// printDashboard is the answer to "what is going on here?" before the
// operator picks anything.
func printDashboard(cfg *config.Config) {
	snap := status.Collect(cfg, time.Now())
	fmt.Println("  ── " + i18n.T(i18n.DashTitle) + " ──────────────────────────────────────")
	fmt.Printf("  %-16s %s\n", i18n.T(i18n.DashTunnels)+":",
		fmt.Sprintf("%d/%d %s", snap.ActiveTunnels, snap.ManagedTunnels, i18n.T(i18n.DashActive)))

	users := i18n.T(i18n.DashNoUsers)
	if snap.Users > 0 {
		users = fmt.Sprintf("%d", snap.Users)
		if snap.ExpiredUsers > 0 {
			users += fmt.Sprintf(" (%d %s)", snap.ExpiredUsers, i18n.T(i18n.DashExpired))
		}
	}
	fmt.Printf("  %-16s %s\n", i18n.T(i18n.DashUsers)+":", users)

	fmt.Printf("  %-16s %s\n", i18n.T(i18n.DashCerts)+":", certSummary(snap))
	if snap.RouterNeeded {
		router := i18n.T(i18n.DashOff)
		if snap.RouterActive {
			router = i18n.T(i18n.DashOn)
		}
		fmt.Printf("  %-16s %s\n", i18n.T(i18n.DashRouter)+":", router)
	}
	if n := snap.Problems(); n > 0 {
		fmt.Printf("  %-16s %d\n", i18n.T(i18n.DashPending)+":", n)
	}
	fmt.Println("  ─────────────────────────────────────────────")
	fmt.Println()
}

// certSummary shows the certificate that expires first, which is the one an
// operator has to act on; with no certificates it says so plainly.
func certSummary(snap status.Snapshot) string {
	if len(snap.Certs) == 0 {
		return i18n.T(i18n.DashNone)
	}
	worst := snap.Certs[0]
	missing := 0
	for _, c := range snap.Certs {
		if c.Missing {
			missing++
			continue
		}
		if worst.Missing || c.DaysLeft < worst.DaysLeft {
			worst = c
		}
	}
	if len(snap.Certs) == missing {
		return fmt.Sprintf("%d %s", missing, i18n.T(i18n.DashNone))
	}
	if worst.DaysLeft < 0 {
		return fmt.Sprintf("%s (%s)", worst.Host, i18n.T(i18n.DashExpired))
	}
	return fmt.Sprintf("%s (%d %s)", worst.Host, worst.DaysLeft, i18n.T(i18n.DashDays))
}

// maintenanceMenu groups everything that is not a tunnel or a user: update,
// backup, certificates, WARP, doctor and the destructive actions.
func maintenanceMenu(cfg *config.Config) error {
	for {
		actions.ClearScreen()
		fmt.Println(banner)
		fmt.Println()
		fmt.Println("  " + i18n.T(i18n.MaintTitle))
		fmt.Println("  ────────────")
		fmt.Printf("  1) %s\n", i18n.T(i18n.MaintUpdate))
		fmt.Printf("  2) %s\n", i18n.T(i18n.MaintBackup))
		fmt.Printf("  3) %s\n", i18n.T(i18n.MaintCerts))
		fmt.Printf("  4) %s\n", i18n.T(i18n.MaintWarp))
		fmt.Printf("  5) %s\n", i18n.T(i18n.MaintDoctor))
		fmt.Printf("  6) %s\n", i18n.T(i18n.MaintDiag))
		fmt.Printf("  7) %s\n", i18n.T(i18n.MaintInstall))
		fmt.Printf("  8) %s\n", i18n.T(i18n.MaintUninstall))
		fmt.Printf("  9) %s: %s\n", i18n.T(i18n.MaintLanguage), languageName())
		fmt.Printf(" 10) %s\n", i18n.T(i18n.MaintTelegram))
		fmt.Printf("  0) %s\n", i18n.T(i18n.MenuBack))
		fmt.Print("\n  " + i18n.T(i18n.MenuChoice) + ": ")

		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		switch trimLine(line) {
		case "0", "back":
			return nil
		case "1":
			if err := runAction(actions.SystemUpdate, cfg); err != nil {
				printError(err)
				waitForEnter()
				continue
			}
			fmt.Println("\n  Restart rovunet to use the new version.")
			return errQuit
		case "2":
			if err := backupMenu(cfg); err != nil {
				printError(err)
			}
			waitForEnter()
		case "3":
			if err := runAction(actions.SystemCertificates, cfg); err != nil {
				printError(err)
			}
			waitForEnter()
		case "4":
			if err := runAction(actions.WarpToggle, cfg); err != nil {
				printError(err)
			}
			waitForEnter()
		case "5":
			if err := runAction(actions.SystemDoctor, cfg); err != nil {
				printError(err)
			}
			waitForEnter()
		case "6":
			if err := runAction(actions.SystemDiag, cfg); err != nil {
				printError(err)
			}
			waitForEnter()
		case "7":
			if err := runAction(actions.SystemInstall, cfg); err != nil {
				printError(err)
			}
			waitForEnter()
		case "8":
			if err := runAction(actions.SystemUninstall, cfg); err != nil {
				printError(err)
				waitForEnter()
				continue
			}
			return errQuit
		case "10", "telegram":
			if err := runAction(actions.SystemTelegram, cfg); err != nil {
				printError(err)
				waitForEnter()
			}
		case "9":
			// Switching only affects this session; ROVUNET_LANG is what
			// makes the choice permanent.
			if i18n.Current() == i18n.FA {
				i18n.Set(i18n.EN)
			} else {
				i18n.Set(i18n.FA)
			}
		}
	}
}

func backupMenu(cfg *config.Config) error {
	id, err := prompt.Select("Backup / Restore", []actions.SelectOption{
		{Value: actions.SystemBackup, Label: "Back up this server (config, keys, users)"},
		{Value: actions.SystemRestore, Label: "Restore a backup onto this server"},
	})
	if err != nil {
		return err
	}
	return runAction(id, cfg)
}

func tunnelMenu(cfg *config.Config) error {
	actions.ClearScreen()
	fmt.Println("\n  Tunnel Management")
	fmt.Println("  ─────────────────")
	fmt.Println("  1) Add tunnel(s)")
	fmt.Println("  2) List / Status")
	fmt.Println("  3) Edit tunnel")
	fmt.Println("  4) Share tunnel")
	fmt.Println("  5) Start tunnel")
	fmt.Println("  6) Stop tunnel")
	fmt.Println("  7) View logs")
	fmt.Println("  8) Remove tunnel")
	fmt.Println("  9) Set MTU (DNSTT/NoizDNS/VayDNS)")
	fmt.Println(" 10) Server address (for client configs)")
	fmt.Print("\n  " + i18n.T(i18n.MenuChoice) + ": ")

	line, err := reader.ReadString('\n')
	if err != nil {
		return err
	}

	switch trimLine(line) {
	case "1":
		return batchTunnelAdd(cfg)
	case "2":
		if err := runAction(actions.TunnelStatus, cfg); err != nil {
			return err
		}
		waitForEnter()
	case "3":
		return runAction(actions.TunnelEdit, cfg)
	case "4":
		if err := runAction(actions.TunnelShare, cfg); err != nil {
			return err
		}
		waitForEnter()
	case "5":
		return runAction(actions.TunnelStart, cfg)
	case "6":
		return runAction(actions.TunnelStop, cfg)
	case "7":
		if err := runAction(actions.TunnelLogs, cfg); err != nil {
			return err
		}
		waitForEnter()
	case "8":
		return runAction(actions.TunnelRemove, cfg)
	case "9":
		if err := runAction(actions.SystemMTU, cfg); err != nil {
			return err
		}
		waitForEnter()
	case "10":
		if err := runAction(actions.ConfigAddress, cfg); err != nil {
			return err
		}
		waitForEnter()
	}
	return nil
}

func runAction(id string, cfg *config.Config) error {
	a, ok := actions.Get(id)
	if !ok {
		return fmt.Errorf("action %q not found", id)
	}

	// Reload config to pick up changes from install/add/remove
	freshCfg, err := config.Load()
	if err == nil {
		cfg = freshCfg
	}

	ctx := &actions.Context{
		Args:   make(map[string]string),
		Output: &actions.StdOutput{},
		Config: cfg,
	}

	// Collect inputs interactively
	// Users has its own focused interactive menu. The registered input list
	// also documents CLI and recovery commands that should stay out of it.
	if id != actions.SystemUsers {
		args, err := prompt.CollectInputs(a, ctx.Args)
		if err != nil {
			return err
		}
		ctx.Args = args
	}

	if Dispatcher == nil {
		return fmt.Errorf("dispatcher not set")
	}
	return Dispatcher(id, ctx)
}

func waitForEnter() {
	fmt.Print("\n  " + i18n.T(i18n.MenuContinue))
	reader.ReadString('\n')
}

// languageName is the label of the maintenance toggle; it always shows the
// language in its own script, so it reads the same in both languages.
func languageName() string {
	if i18n.Current() == i18n.FA {
		return "فارسی"
	}
	return "English"
}

func printError(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "  \033[0;31m[-]\033[0m %v\n\n", err)
	}
}

func trimLine(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return s
}

// batchTunnelAdd allows selecting one or more transports (comma-separated)
// and creates a tunnel for each, prompting for per-transport fields.
func batchTunnelAdd(cfg *config.Config) error {
	freshCfg, err := config.Load()
	if err == nil {
		cfg = freshCfg
	}

	transports, err := prompt.MultiSelect("Transport", actions.TransportOptions)
	if err != nil {
		return err
	}
	if len(transports) == 0 {
		return fmt.Errorf("no transports selected")
	}

	// If single transport, fall through to normal add flow
	if len(transports) == 1 {
		ctx := &actions.Context{
			Args:   map[string]string{"transport": transports[0]},
			Output: &actions.StdOutput{},
			Config: cfg,
		}
		a, _ := actions.Get(actions.TunnelAdd)
		args, err := prompt.CollectInputs(a, ctx.Args)
		if err != nil {
			return err
		}
		ctx.Args = args
		return Dispatcher(actions.TunnelAdd, ctx)
	}

	// Multi transport: prompt shared fields, then per-transport fields
	for _, t := range transports {
		displayName := t
		for _, opt := range actions.TransportOptions {
			if opt.Value == t {
				displayName = opt.Label
				break
			}
		}
		fmt.Printf("\n  ── %s ──\n", displayName)

		args := map[string]string{"transport": t}

		// Transports with implicit backends don't need a backend prompt
		switch t {
		case config.TransportSSH:
			args["backend"] = config.BackendSSH
		case config.TransportSOCKS:
			args["backend"] = config.BackendSOCKS
		case config.TransportStunTLS:
			args["backend"] = config.BackendSSH
		case config.TransportExternal:
			args["backend"] = "external"
		case config.TransportVLESS:
			args["backend"] = config.BackendDirect
		case config.TransportSoar:
			backend, err := prompt.Select("Backend", actions.SoarBackendOptions)
			if err != nil {
				return err
			}
			args["backend"] = backend
		default:
			backend, err := prompt.Select("Backend", actions.BackendOptions)
			if err != nil {
				return err
			}
			args["backend"] = backend
		}

		needsDomain := t != config.TransportSSH && t != config.TransportSOCKS && t != config.TransportStunTLS

		tag, err := prompt.String("Tag (unique name)", "")
		if err != nil {
			return err
		}
		args["tag"] = tag

		if needsDomain {
			domain, err := prompt.String("Domain", "")
			if err != nil {
				return err
			}
			args["domain"] = domain
		}

		// Transport-specific fields
		if t == config.TransportNaive {
			email, err := prompt.String("Email (for Let's Encrypt)", "")
			if err != nil {
				return err
			}
			args["email"] = email
			decoy, err := prompt.String("Decoy URL", config.RandomDecoyURL())
			if err != nil {
				return err
			}
			args["decoy-url"] = decoy
		}

		ctx := &actions.Context{
			Args:   args,
			Output: &actions.StdOutput{},
			Config: cfg,
		}
		if err := Dispatcher(actions.TunnelAdd, ctx); err != nil {
			printError(err)
			continue
		}

		// Reload config for next iteration
		if freshCfg, err := config.Load(); err == nil {
			cfg = freshCfg
		}
	}

	waitForEnter()
	return nil
}
