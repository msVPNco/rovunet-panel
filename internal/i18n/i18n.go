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

const (
	MaintLanguage Key = "maintenance.language"
	MaintTelegram Key = "maintenance.telegram"
	BackChoice    Key = "prompt.back"
	PromptYesNo   Key = "prompt.yes_no"
)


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

	MenuVPSManage = "menu.vps_manage"
	VPSInstallService = "vps.install_service"
	VPSServiceConfirm = "vps.service_confirm"
	VPSServiceInstalled = "vps.service_installed"
	VPSActive = "vps.active"
	VPSRetiredList = "vps.retired_list"
	VPSNone = "vps.none"
	VPSReady = "vps.ready"
	VPSRetired = "vps.retired"
	VPSStale = "vps.stale"
	VPSUnavailable = "vps.unavailable"
	VPSUnverified = "vps.unverified"
	VPSReserved = "vps.reserved"
	VPSUnfunded = "vps.unfunded"
	VPSNotInitialized = "vps.not_initialized"
	VPSFrontStatus = "vps.front_status"
	VPSFrontEnabled = "vps.front_enabled"
	VPSFrontPending = "vps.front_pending"
	VPSFrontDisabled = "vps.front_disabled"
	VPSFrontActivate = "vps.front_activate"
	VPSFrontRecover = "vps.front_recover"
	VPSFrontConfirm = "vps.front_confirm"
	VPSFrontDone = "vps.front_done"
	VPSAccounts = "vps.accounts"
	VPSAccountActive = "vps.account_active"
	VPSAccountStopped = "vps.account_stopped"
	VPSAccountManual = "vps.account_manual"
	VPSAccountAllNodes = "vps.account_all_nodes"
	VPSAccountStats = "vps.account_stats"
	VPSAccountNew = "vps.account_new"
	VPSAccountLink = "vps.account_link"
	VPSAccountStop = "vps.account_stop"
	VPSAccountRenew = "vps.account_renew"
	VPSAccountName = "vps.account_name"
	VPSAccountQuota = "vps.account_quota"
	VPSAccountDays = "vps.account_days"
	VPSAccountCreateConfirm = "vps.account_create_confirm"
	VPSAccountCreated = "vps.account_created"
	VPSAccountSelect = "vps.account_select"
	VPSAccountLinkUnavailable = "vps.account_link_unavailable"
	VPSAccountStopConfirm = "vps.account_stop_confirm"
	VPSAccountRenewConfirm = "vps.account_renew_confirm"
	VPSAccountChanged = "vps.account_changed"
	VPSAccountRenewBlocked = "vps.account_renew_blocked"
	VPSLegacyAudit = "vps.legacy_audit"
	VPSLegacySummary = "vps.legacy_summary"
	VPSLegacyNoChange = "vps.legacy_no_change"
	VPSLegacyObservationOK = "vps.legacy_observation_ok"
	VPSLegacyObservationBad = "vps.legacy_observation_bad"
	VPSLegacyReserveStats = "vps.legacy_reserve_stats"
	VPSLegacyLifecycleBlocked = "vps.legacy_lifecycle_blocked"
	VPSLegacyMigrate = "vps.legacy_migrate"
	VPSLegacyPending = "vps.legacy_pending"
	VPSLegacyRecoveryChoice = "vps.legacy_recovery_choice"
	VPSLegacyLocalQuota = "vps.legacy_local_quota"
	VPSLegacyPlanSummary = "vps.legacy_plan_summary"
	VPSLegacyMigrateConfirm = "vps.legacy_migrate_confirm"
	VPSLegacyCancelConfirm = "vps.legacy_cancel_confirm"
	VPSLegacyOpFailed = "vps.legacy_op_failed"
	VPSStateError = "vps.state_error"
	VPSStandbyMenu = "vps.standby.menu"
	VPSStandbyNone = "vps.standby.none"
	VPSStandbyStandalone = "vps.standby.standalone"
	VPSStandbyPrimary = "vps.standby.primary"
	VPSStandbyFrozen = "vps.standby.frozen"
	VPSStandbySealed = "vps.standby.sealed"
	VPSStandbyPending = "vps.standby.pending"
	VPSStandbyCandidate = "vps.standby.candidate"
	VPSStandbySuccessor = "vps.standby.successor"
	VPSStandbyReceiver = "vps.standby.receiver"
	VPSStandbyGenesis = "vps.standby.genesis"
	VPSStandbyUnknown = "vps.standby.unknown"
	VPSStandbyVerified = "vps.standby.verified"
	VPSStandbyAwaiting = "vps.standby.awaiting"
	VPSStandbySequence = "vps.standby.sequence"
	VPSStandbyTime = "vps.standby.time"
	VPSStandbyLimit = "vps.standby.limit"
	VPSStandbyRefresh = "vps.standby.refresh"
	VPSStandbySetup = "vps.standby.setup"
	VPSStandbySetupHelp = "vps.standby.setuphelp"
	VPSStandbyProfile = "vps.standby.profile"
	VPSStandbyKeyPath = "vps.standby.keypath"
	VPSStandbySetupConfirm = "vps.standby.setupconfirm"
	VPSStandbySetupDone = "vps.standby.setupdone"
	VPSInit = "vps.init"
	VPSInitConfirm = "vps.init_confirm"
	VPSInitialized = "vps.initialized"
	VPSAddNode = "vps.add"
	VPSRemoveNode = "vps.remove"
	VPSSync = "vps.sync"
	VPSIP = "vps.ip"
	VPSFingerprint = "vps.fingerprint"
	VPSDomain = "vps.domain"
	VPSEmail = "vps.email"
	VPSCandidate = "vps.candidate"
	VPSDigest = "vps.digest"
	VPSAddConfirm = "vps.add_confirm"
	VPSEnrolled = "vps.enrolled"
	VPSRemoveSelect = "vps.remove_select"
	VPSRemoveConfirm = "vps.remove_confirm"
	VPSRemoved = "vps.removed"
	VPSActionFailed = "vps.action_failed"
	VPSSyncIncomplete = "vps.sync_incomplete"
	VPSSynced = "vps.synced"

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
	VPSInstallService: {EN: "Enable persistent coordinator service", FA: "فعال‌سازی سرویس دائمی پنل مادر"},
	VPSServiceConfirm: {EN: "Start the private loopback service at boot (yes/no)? No public route changes.", FA: "سرویس خصوصی هنگام بوت فعال شود؟ مسیر عمومی تغییر نمی‌کند (yes/بله)"},
	VPSServiceInstalled: {EN: "Persistent private coordinator verified; public TLS route still required.", FA: "سرویس خصوصی دائمی تأیید شد؛ مسیر TLS عمومی هنوز لازم است."},
	MaintLanguage: {EN: "Language", FA: "زبان"},
	MaintTelegram: {EN: "Telegram bot", FA: "بات تلگرام"},
	BackChoice: {EN: "Back", FA: "بازگشت"},
	PromptYesNo: {EN: "[y/N]", FA: "[بله/خیر]"},
	MenuVPSManage: {EN: "Manage multiple servers", FA: "مدیریت چندسرور"},
	VPSActive: {EN: "Active roster", FA: "لیست سرورهای فعال"},
	VPSRetiredList: {EN: "Removed nodes / unsettled reservations", FA: "سرورهای حذف‌شده / رزرو تسویه‌نشده"},
	VPSNone: {EN: "No enrolled nodes", FA: "هنوز سروری ثبت نشده"},
	VPSReady: {EN: "ready", FA: "آماده"},
	VPSRetired: {EN: "removed", FA: "حذف‌شده"},
	VPSStale: {EN: "stale health", FA: "سلامت منقضی"},
	VPSUnavailable: {EN: "unavailable", FA: "خارج از دسترس"},
	VPSUnverified: {EN: "not yet verified", FA: "هنوز تأیید نشده"},
	VPSReserved: {EN: "reserved: %d GiB; closing: %d GiB", FA: "رزرو: %d GiB؛ در انتظار تسویه: %d GiB"},
	VPSUnfunded: {EN: "Accounts with eligible paths but no free quota: %d", FA: "تعداد حساب‌های دارای مسیر واجد شرایط اما بدون سهمیه آزاد: %d"},
	VPSNotInitialized: {EN: "Coordinator is not initialized. Existing local users are unchanged.", FA: "پنل مادر هنوز فعال نشده است؛ کاربران محلی قبلی دست‌نخورده‌اند."},
	VPSFrontStatus: {EN: "Shared HTTPS subscription", FA: "اشتراک HTTPS مشترک"},
	VPSFrontEnabled: {EN: "enabled", FA: "فعال"},
	VPSFrontPending: {EN: "recovery required", FA: "نیازمند بازیابی"},
	VPSFrontDisabled: {EN: "disabled", FA: "غیرفعال"},
	VPSFrontActivate: {EN: "Enable shared subscription", FA: "فعال‌سازی اشتراک مشترک"},
	VPSFrontRecover: {EN: "Recover previous subscription front", FA: "بازیابی مسیر قبلی اشتراک"},
	VPSFrontConfirm: {EN: "Allow controlled restart of this HTTPS front? (yes/no)", FA: "راه‌اندازی مجدد کنترل‌شده همین سرویس HTTPS؟ (بله/خیر)"},
	VPSFrontDone: {EN: "HTTPS operation verified", FA: "عملیات HTTPS تأیید شد"},
	VPSAccounts: {EN: "Shared accounts", FA: "حساب‌های مشترک"},
	VPSAccountActive: {EN: "active", FA: "فعال"},
	VPSAccountStopped: {EN: "inactive", FA: "غیرفعال"},
	VPSAccountManual: {EN: "manual nodes", FA: "نودهای دستی"},
	VPSAccountAllNodes: {EN: "all nodes", FA: "همه نودها"},
	VPSAccountStats: {EN: "Quota: %d GiB | reserved/charged: %d GiB | confirmed: %.2f GiB | expiry: %s", FA: "سقف: %d گیبی‌بایت | رزرو/مصرف قطعی: %d | مصرف تأییدشده: %.2f | انقضا: %s"},
	VPSAccountNew: {EN: "Create shared account", FA: "ساخت حساب مشترک"},
	VPSAccountLink: {EN: "Show verified subscription links", FA: "نمایش لینک‌های تأییدشده اشتراک"},
	VPSAccountStop: {EN: "Revoke account", FA: "قطع حساب"},
	VPSAccountRenew: {EN: "Renew closed period", FA: "تمدید دوره بسته‌شده"},
	VPSAccountName: {EN: "Account name", FA: "نام حساب"},
	VPSAccountQuota: {EN: "Total quota (GiB)", FA: "سقف کلی (گیبی‌بایت)"},
	VPSAccountDays: {EN: "Validity days", FA: "مدت اعتبار (روز)"},
	VPSAccountCreateConfirm: {EN: "Create a finite account for all current/future eligible nodes? (yes/no)", FA: "ساخت حساب محدود مشترک برای نودهای واجد شرایط فعلی و آینده؟ (بله/خیر)"},
	VPSAccountCreated: {EN: "Shared account created:", FA: "حساب مشترک ساخته شد:"},
	VPSAccountSelect: {EN: "Select account number", FA: "شماره حساب"},
	VPSAccountLinkUnavailable: {EN: "Link not verified; check HTTPS and account status", FA: "لینک تأیید نشد؛ وضعیت HTTPS و حساب را بررسی کنید"},
	VPSAccountStopConfirm: {EN: "Revoke account without releasing outstanding reservations? (yes/no)", FA: "قطع حساب بدون آزاد کردن رزرو تأییدنشده؟ (بله/خیر)"},
	VPSAccountRenewConfirm: {EN: "Start a new paid period after final closure? (yes/no)", FA: "شروع دوره جدید پس از تسویه نهایی؟ (بله/خیر)"},
	VPSAccountChanged: {EN: "Account updated", FA: "حساب به‌روز شد"},
	VPSAccountRenewBlocked: {EN: "Renewal blocked: check expiry/revocation and final grant receipts", FA: "تمدید مسدود است؛ انقضا/قطع و رسید نهایی سهمیه‌ها را بررسی کنید"},
	VPSLegacyAudit: {EN: "Inspect existing local accounts (read-only)", FA: "بررسی حساب‌های محلی قبلی (فقط خواندنی)"},
	VPSLegacySummary: {EN: "Local active: %d | archived: %d | finite bound: %d | finite unbound: %d | unlimited/special: %d | identity conflicts: %d", FA: "محلی فعال: %d | بایگانی: %d | محدود با اتصال متر: %d | محدود بدون اتصال متر: %d | نامحدود/ویژه: %d | تعارض هویت: %d"},
	VPSLegacyNoChange: {EN: "Inventory only; no migration or usage verification performed.", FA: "فقط شمارش ساختاری؛ مهاجرت یا اثبات مصرف انجام نشد."},
	VPSLegacyObservationOK: {EN: "Existing account: local quota verified", FA: "حساب قبلی: سهمیه محلی راستی‌آزمایی شد"},
	VPSLegacyObservationBad: {EN: "Local quota unavailable; displayed usage is last confirmed only. New allocation blocked.", FA: "سهمیه محلی در دسترس نیست؛ فقط آخرین مصرف قطعی نمایش داده شده. تخصیص جدید مسدود است."},
	VPSLegacyReserveStats: {EN: "Local reserve: %d GiB | pending: %d bytes", FA: "رزرو محلی: %d گیبی‌بایت | در انتظار: %d بایت"},
	VPSLegacyLifecycleBlocked: {EN: "Independent stop/renew of migrated accounts is disabled; coordinated settlement required.", FA: "قطع و تمدید مستقل حساب منتقل‌شده غیرفعال است؛ تسویه هماهنگ ضروری است."},
	VPSLegacyMigrate: {EN: "Migrate existing finite account / recover pending migration", FA: "انتقال حساب محدود قبلی / بازیابی انتقال"},
	VPSLegacyPending: {EN: "A migration is pending; use exact forward recovery", FA: "انتقال نیمه‌تمام؛ ادامه فقط با همان عملیات"},
	VPSLegacyRecoveryChoice: {EN: "1) Continue  2) Cancel only if not partitioned  0) Back", FA: "۱) ادامه  ۲) لغو فقط قبل از تقسیم سهمیه  ۰) بازگشت"},
	VPSLegacyLocalQuota: {EN: "Local reserved quota (GiB)", FA: "سهمیه رزروشده محلی (گیبی‌بایت)"},
	VPSLegacyPlanSummary: {EN: "Total %d GiB | local %d | remote ceiling %d | baseline %d bytes | expiry %s", FA: "کل %d گیبی‌بایت | محلی %d | سقف راه دور %d | مصرف پایه %d بایت | انقضا %s"},
	VPSLegacyMigrateConfirm: {EN: "Keep existing credentials and URL, partition quota and migrate? (yes/no)", FA: "با حفظ مشخصات و لینک حساب، سهمیه تقسیم و انتقال انجام شود؟ (بله/خیر)"},
	VPSLegacyCancelConfirm: {EN: "Cancel only an unpartitioned stage? (yes/no)", FA: "مرحله انتقال فقط اگر هنوز تقسیم نشده لغو شود؟ (بله/خیر)"},
	VPSLegacyOpFailed: {EN: "Migration not committed. Pending stages are retained; use recovery or inspect eligibility.", FA: "انتقال تأیید نشد. مرحلهٔ نیمه‌تمام حفظ می‌شود؛ بازیابی یا شرایط حساب را بررسی کنید."},
	VPSStateError: {EN: "Coordinator state unavailable; no changes allowed.", FA: "وضعیت پنل مادر قابل خواندن نیست؛ تغییر مجاز نیست."},
	VPSStandbyMenu: {EN: "Standby coordinator (preview)", FA: "پنل مادر پشتیبان (آزمایشی)"},
	VPSStandbyNone: {EN: "No coordinator initialized.", FA: "پنل مادر راه‌اندازی نشده است."},
	VPSStandbyStandalone: {EN: "Standalone coordinator; standby not enabled.", FA: "پنل مادر مستقل؛ پشتیبان فعال نیست."},
	VPSStandbyPrimary: {EN: "Primary: durable standby ACK required.", FA: "مادر اصلی: تأیید پایدار پشتیبان الزامی است."},
	VPSStandbyFrozen: {EN: "Frozen primary: writing blocked.", FA: "مادر اصلی متوقف: نوشتن مسدود است."},
	VPSStandbySealed: {EN: "Sealed primary: no writer authority.", FA: "مادر اصلی مهروموم‌شده: بدون اختیار نوشتن."},
	VPSStandbyPending: {EN: "Primary setup or recovery pending; no verified publication.", FA: "راه‌اندازی یا بازیابی مادر در انتظار؛ انتشار تأیید نشده است."},
	VPSStandbyCandidate: {EN: "Candidate staged; no writer authority.", FA: "نامزد مادر پشتیبان آماده‌سازی شده؛ بدون اختیار نوشتن."},
	VPSStandbySuccessor: {EN: "Certified successor (epoch 1).", FA: "مادر جانشین گواهی‌شده (دوره ۱)."},
	VPSStandbyReceiver: {EN: "Standby receiver (read-only)", FA: "گیرنده پشتیبان (فقط خواندنی)"},
	VPSStandbyGenesis: {EN: "Successor replica (read-only)", FA: "گیرنده پشتیبان جانشین (فقط خواندنی)"},
	VPSStandbyUnknown: {EN: "Unavailable or unverified; inspect/recover locally.", FA: "غیرقابل دسترس یا تأییدنشده؛ بررسی و بازیابی محلی لازم است."},
	VPSStandbyVerified: {EN: "Local checkpoint and ACK verified", FA: "checkpoint و رسید محلی معتبر"},
	VPSStandbyAwaiting: {EN: "Waiting for first checkpoint", FA: "در انتظار اولین checkpoint"},
	VPSStandbySequence: {EN: "Verified local ACK sequence: %d", FA: "شماره رسید محلی معتبر: %d"},
	VPSStandbyTime: {EN: "Local commit time (advisory UTC): %s", FA: "زمان ثبت محلی (تقریبی UTC): %s"},
	VPSStandbyLimit: {EN: "Local records do not prove peer availability. No automatic promotion on outage; planned certified handover only. DNS/TLS changes are separate.", FA: "رکورد محلی، دسترسی فعلی سرور دیگر را اثبات نمی‌کند. مادرشدن خودکار در قطعی ممنوع است؛ فقط انتقال برنامه‌ریزی‌شده و گواهی‌شده. تغییر DNS/TLS جداگانه است."},
	VPSStandbyRefresh: {EN: "Refresh local status", FA: "به‌روزرسانی وضعیت محلی"},
	VPSStandbySetup: {EN: "Enable / retry standby replication", FA: "فعال‌سازی / تکرار همگام‌سازی پشتیبان"},
	VPSStandbySetupHelp: {EN: "Prepare a dedicated receiver and independent host/ACK/public-key pins first. Enter local private file paths only, never key contents. Existing legacy shared accounts are not supported.", FA: "ابتدا گیرنده اختصاصی و پین‌های مستقل میزبان، رسید و کلید عمومی را آماده کنید. فقط مسیر فایل خصوصی محلی را وارد کنید، نه محتوای کلید. حساب‌های مشترک قدیمی پشتیبانی نمی‌شوند."},
	VPSStandbyProfile: {EN: "Absolute private profile JSON path (0 to cancel)", FA: "مسیر کامل فایل خصوصی JSON (۰ برای لغو)"},
	VPSStandbyKeyPath: {EN: "Absolute dedicated private SSH key path (0 to cancel)", FA: "مسیر کامل فایل خصوصی کلید اختصاصی SSH (۰ برای لغو)"},
	VPSStandbySetupConfirm: {EN: "Require durable standby ACK for all future mutations? On replica outage, new changes will stop (yes/no)", FA: "برای همه تغییرات آینده تأیید پایدار پشتیبان الزامی شود؟ در قطعی پشتیبان تغییرات تازه متوقف می‌شوند (بله/خیر)"},
	VPSStandbySetupDone: {EN: "Initial durable standby ACK verified. Future changes require replication.", FA: "رسید اولیه پایدار پشتیبان تأیید شد. تغییرات آینده نیازمند همگام‌سازی هستند."},
	VPSInit: {EN: "Initialize coordinator", FA: "راه‌اندازی پنل مادر"},
	VPSInitConfirm: {EN: "Create a separate coordinator ledger (yes/no)?", FA: "دفتر سهمیه جداگانه پنل مادر ساخته شود؟ (yes/بله)"},
	VPSInitialized: {EN: "Coordinator initialized; existing accounts not migrated.", FA: "پنل مادر راه‌اندازی شد؛ حساب‌های قبلی هنوز منتقل نشده‌اند."},
	VPSAddNode: {EN: "Add VPS", FA: "افزودن VPS"},
	VPSRemoveNode: {EN: "Remove VPS", FA: "حذف VPS"},
	VPSSync: {EN: "Synchronize health and shared quota", FA: "همگام‌سازی سلامت و سهمیه مشترک"},
	VPSIP: {EN: "VPS IP (0 to cancel)", FA: "آی‌پی VPS (0 برای انصراف)"},
	VPSFingerprint: {EN: "SSH SHA256 fingerprint from provider console", FA: "اثر انگشت SHA256 میزبان از کنسول مستقل ارائه‌دهنده"},
	VPSDomain: {EN: "Owner-controlled DNS hostname already pointing to VPS", FA: "دامنه تحت اختیار مالک که به VPS اشاره می‌کند"},
	VPSEmail: {EN: "Owner-authorized ACME email", FA: "ایمیل مجاز مالک برای ACME"},
	VPSCandidate: {EN: "Trusted local candidate ELF path (empty only if already installed)", FA: "مسیر فایل باینری آزمایشی معتبر (اگر قبلاً نصب شده خالی)"},
	VPSDigest: {EN: "Independent candidate SHA-256 digest", FA: "هش SHA-256 مستقل باینری کاندید"},
	VPSAddConfirm: {EN: "Prepare this dedicated VPS and enroll only after verified TLS and SSH identity (yes/no)?", FA: "VPS اختصاصی آماده و فقط بعد از تأیید TLS و هویت SSH ثبت شود؟ (yes/بله)"},
	VPSEnrolled: {EN: "VPS enrolled; synchronizing grants.", FA: "VPS ثبت شد؛ در حال همگام‌سازی سهمیه‌ها."},
	VPSRemoveSelect: {EN: "Number of active VPS to remove (0 to cancel)", FA: "شماره VPS برای حذف (0 برای انصراف)"},
	VPSRemoveConfirm: {EN: "Remove its paths immediately? Unsettled quota stays reserved (yes/no)", FA: "مسیرهای این VPS فوراً حذف شوند؟ سهمیه تسویه‌نشده رزرو می‌ماند (yes/بله)"},
	VPSRemoved: {EN: "VPS removed from the feed; final signed receipt is required to settle quota.", FA: "VPS از فید حذف شد؛ تسویه سهمیه فقط پس از رسید امضاشده."},
	VPSActionFailed: {EN: "Operation not confirmed. Check nodes status or the CLI diagnostics; no secrets are printed.", FA: "عملیات تأیید نشد. وضعیت nodes status یا خطای CLI را بررسی کنید؛ اطلاعات محرمانه چاپ نمی‌شود."},
	VPSSyncIncomplete: {EN: "Sync incomplete; unconfirmed reservations retained.", FA: "همگام‌سازی ناقص؛ رزروهای تأییدنشده محفوظ‌اند."},
	VPSSynced: {EN: "Synchronization completed.", FA: "همگام‌سازی انجام شد."},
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
		EN: "Check server connections",
		FA: "بررسی اتصال سرورها",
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
