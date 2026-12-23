// Package i18n holds the small text catalogue of the interactive surface:
// the menu, the overview and the doctor. Command output that scripts read
// stays English; anything an operator reads at a prompt follows the chosen
// language.
package i18n

import (
	"os"
	"sort"
	"strings"
	"sync"
)

// Lang is a supported UI language.
type Lang string

const (
	FA Lang = "fa"
	EN Lang = "en"
)

var (
	mu      sync.RWMutex
	current = detect()
)

// detect reads ROVUNET_LANG first, then the usual locale variables.
func detect() Lang {
	for _, key := range []string{"ROVUNET_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
		if v == "" {
			continue
		}
		switch {
		case strings.HasPrefix(v, "fa"):
			return FA
		case strings.HasPrefix(v, "en"):
			return EN
		}
	}
	return EN
}

// Current returns the active language.
func Current() Lang {
	mu.RLock()
	defer mu.RUnlock()
	return current
}

// Set changes the active language for this process.
func Set(l Lang) {
	mu.Lock()
	defer mu.Unlock()
	if l == FA || l == EN {
		current = l
	}
}

// Parse maps a user-typed value ("fa", "فارسی", "en") to a language.
func Parse(s string) (Lang, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "fa", "farsi", "persian", "فارسی":
		return FA, true
	case "en", "english":
		return EN, true
	}
	return "", false
}

// Key identifies one UI string.
type Key string

// The keys the interactive screens use. Keeping them as constants means a
// missing translation is a compile error at the call site, and the test can
// prove every key has both languages.
const (
	MenuTitle       Key = "menu.title"
	MenuOverview        = "menu.overview"
	MenuTunnels         = "menu.tunnels"
	MenuUsers           = "menu.users"
	MenuMaintenance     = "menu.maintenance"
	MenuVPSPreview      = "menu.vps_preview"
	MenuQuit            = "menu.quit"
	MenuChoice          = "menu.choice"
	MenuContinue        = "menu.continue"
	MenuBack            = "menu.back"
	MenuBye             = "menu.bye"
	MenuUnknown         = "menu.unknown"

	DashTitle   = "dash.title"
	DashVersion = "dash.version"
	DashTunnels = "dash.tunnels"
	DashUsers   = "dash.users"
	DashCerts   = "dash.certs"
	DashDNS     = "dash.dns"
	DashRouter  = "dash.router"
	DashPending = "dash.pending"
	DashActive  = "dash.active"
	DashNone    = "dash.none"
	DashDays    = "dash.days"
	DashExpired = "dash.expired"
	DashNoUsers = "dash.no_users"
	DashOn      = "dash.on"
	DashOff     = "dash.off"

	MaintTitle      = "maint.title"
	MaintUpdate     = "maint.update"
	MaintBackup     = "maint.backup"
	MaintCerts      = "maint.certs"
	MaintWarp       = "maint.warp"
	MaintDiag       = "maint.diag"
	MaintDoctor     = "maint.doctor"
	MaintInstall    = "maint.install"
	MaintUninstall  = "maint.uninstall"
	MaintTunnelsSub = "maint.tunnels"

	DoctorTitle   = "doctor.title"
	DoctorOK      = "doctor.ok"
	DoctorWarn    = "doctor.warn"
	DoctorFail    = "doctor.fail"
	DoctorSummary = "doctor.summary"
	DoctorHealthy = "doctor.healthy"
	DoctorFixes   = "doctor.fixes"
	DoctorApply   = "doctor.apply"
	DoctorFixed   = "doctor.fixed"
	DoctorNothing = "doctor.nothing"
)

var catalog = map[Key]map[Lang]string{
	MenuTitle: {
		EN: "Main menu",
		FA: "منوی اصلی",
	},
	MenuOverview: {
		EN: "Overview",
		FA: "نگاه کلی",
	},
	MenuTunnels: {
		EN: "Tunnels",
		FA: "اتصال‌ها",
	},
	MenuUsers: {
		EN: "Users",
		FA: "کاربران",
	},
	MenuMaintenance: {
		EN: "Maintenance",
		FA: "نگهداری",
	},
	MenuVPSPreview: {
		EN: "VPS connection check (preview)",
		FA: "بررسی اتصال VPS (آزمایشی)",
	},
	MenuQuit: {
		EN: "Quit",
		FA: "خروج",
	},
	MenuChoice: {
		EN: "Choice",
		FA: "انتخاب",
	},
	MenuContinue: {
		EN: "Press Enter to continue...",
		FA: "برای ادامه Enter بزنید…",
	},
	MenuBack: {
		EN: "Back",
		FA: "بازگشت",
	},
	MenuBye: {
		EN: "Bye!",
		FA: "خداحافظ!",
	},
	MenuUnknown: {
		EN: "Unknown choice",
		FA: "انتخاب نامعتبر",
	},
	DashTitle: {
		EN: "Overview",
		FA: "نگاه کلی",
	},
	DashVersion: {
		EN: "Version",
		FA: "نسخه",
	},
	DashTunnels: {
		EN: "Tunnels",
		FA: "اتصال‌ها",
	},
	DashUsers: {
		EN: "Users",
		FA: "کاربران",
	},
	DashCerts: {
		EN: "Certificates",
		FA: "گواهی‌ها",
	},
	DashDNS: {
		EN: "DNS tunnels",
		FA: "تونل‌های DNS",
	},
	DashRouter: {
		EN: "DNS router",
		FA: "مسیریاب DNS",
	},
	DashPending: {
		EN: "Needs attention",
		FA: "نیاز به رسیدگی",
	},
	DashActive: {
		EN: "active",
		FA: "فعال",
	},
	DashNone: {
		EN: "none",
		FA: "ندارد",
	},
	DashDays: {
		EN: "days",
		FA: "روز",
	},
	DashExpired: {
		EN: "expired",
		FA: "منقضی",
	},
	DashNoUsers: {
		EN: "no users yet",
		FA: "هنوز کاربری نیست",
	},
	DashOn: {
		EN: "on",
		FA: "روشن",
	},
	DashOff: {
		EN: "off",
		FA: "خاموش",
	},
	MaintTitle: {
		EN: "Maintenance",
		FA: "نگهداری",
	},
	MaintUpdate: {
		EN: "Update the panel",
		FA: "به‌روزرسانی پنل",
	},
	MaintBackup: {
		EN: "Backup / Restore",
		FA: "پشتیبان‌گیری / بازیابی",
	},
	MaintCerts: {
		EN: "Certificates: check / recover",
		FA: "گواهی‌ها: بررسی / بازیابی",
	},
	MaintWarp: {
		EN: "WARP outbound",
		FA: "خروجی WARP",
	},
	MaintDiag: {
		EN: "Diagnostics (detailed)",
		FA: "عیب‌یابی (کامل)",
	},
	MaintDoctor: {
		EN: "Doctor: problems and safe fixes",
		FA: "پزشک سرور: مشکل‌ها و اصلاح ایمن",
	},
	MaintInstall: {
		EN: "Install / complete setup (advanced)",
		FA: "نصب / تکمیل راه‌اندازی (پیشرفته)",
	},
	MaintUninstall: {
		EN: "Uninstall",
		FA: "حذف نصب",
	},
	MaintTunnelsSub: {
		EN: "Tunnels",
		FA: "اتصال‌ها",
	},
	DoctorTitle: {
		EN: "Server doctor",
		FA: "پزشک سرور",
	},
	DoctorOK: {
		EN: "ok",
		FA: "سالم",
	},
	DoctorWarn: {
		EN: "warn",
		FA: "هشدار",
	},
	DoctorFail: {
		EN: "fail",
		FA: "مشکل",
	},
	DoctorSummary: {
		EN: "%d problems, %d warnings, %d checks passed",
		FA: "%d مشکل، %d هشدار، %d بررسی سالم",
	},
	DoctorHealthy: {
		EN: "No problems found.",
		FA: "مشکلی پیدا نشد.",
	},
	DoctorFixes: {
		EN: "Safe fixes available",
		FA: "اصلاح‌های ایمن موجود",
	},
	DoctorApply: {
		EN: "Apply the safe fixes now?",
		FA: "اصلاح‌های ایمن اعمال شوند؟",
	},
	DoctorFixed: {
		EN: "fixed",
		FA: "اصلاح شد",
	},
	DoctorNothing: {
		EN: "nothing to fix",
		FA: "چیزی برای اصلاح نیست",
	},
}

// T returns the string for key in the active language, falling back to
// English and then to the key itself.
func T(key Key) string {
	mu.RLock()
	lang := current
	mu.RUnlock()
	byLang, ok := catalog[key]
	if !ok {
		return string(key)
	}
	if s := byLang[lang]; s != "" {
		return s
	}
	if s := byLang[EN]; s != "" {
		return s
	}
	return string(key)
}

// HasKey reports whether the catalogue defines key, which the catalogue test
// uses to prove both languages are present.
func HasKey(key Key) bool {
	m, ok := catalog[key]
	if !ok {
		return false
	}
	return m[EN] != "" && m[FA] != ""
}

// Keys returns every catalogued key in a stable order.
func Keys() []Key {
	keys := make([]Key, 0, len(catalog))
	for k := range catalog {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}
