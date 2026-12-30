package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/prompt"
	"github.com/msVPNco/rovunet-panel/internal/safefile"
	"github.com/msVPNco/rovunet-panel/internal/service"
	asset "github.com/msVPNco/rovunet-panel/tools/telegram"
)

const (
	botName    = "rovunet-bot"
	botService = "rovunet-telegram"
	botDir     = "/opt/rovunet-telegram"
	botConfig  = "/etc/rovunet-telegram/bot.json"
	botUnit    = "/etc/systemd/system/rovunet-telegram.service"
)

var (
	telegramToken   = regexp.MustCompile(`^[0-9]{1,20}:[A-Za-z0-9_-]{1,160}$`)
	telegramID      = regexp.MustCompile(`^[1-9][0-9]{0,15}$`)
	telegramName    = regexp.MustCompile(`^[A-Za-z0-9_]{5,32}$`)
	telegramHost    = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	telegramBinding = regexp.MustCompile(`^(?:/(?:v2/)?sub/)?([0-9a-f]{32})(?:[.]windows)?(?:[.]json)?$`)
)

type telegramSettings struct {
	Bot    string            `json:"bot"`
	Host   string            `json:"host"`
	Port   int               `json:"port,omitempty"`
	Admins []string          `json:"admins"`
	Users  map[string]string `json:"users"`
}

func handleSystemTelegram(ctx *actions.Context) error {
	cfg, ok := ctx.Config.(*config.Config)
	if !ok || cfg == nil || os.Geteuid() != 0 {
		return errors.New(uiText("Open the installed panel as root to manage the bot.", "پنل نصب‌شده را با دسترسی مدیر سرور باز کنید."))
	}
	out := ctx.Output
	for {
		out.Info(uiText("Use /start for the menu, /id for your Telegram ID and /status for the account report.",
			"در چت خصوصی بات /start برای منو، /id برای شناسه و /status برای گزارش حساب است."))
		out.Info(uiText("Managers can use /admin for a summary and /users for linked accounts. Reports are read-only.",
			"مدیر: /admin خلاصه و /users حساب‌های متصل. گزارش‌ها فقط خواندنی‌اند."))
		choice, err := prompt.Menu(uiText("Telegram bot", "بات تلگرام"), []actions.SelectOption{
			{Value: "setup", Label: uiText("Set up, start or replace bot token", "راه‌اندازی بات یا تعویض توکن")},
			{Value: "check", Label: uiText("Check the bot connection", "بررسی اتصال بات")},
			{Value: "admin", Label: uiText("Add a manager by Telegram ID", "افزودن شناسهٔ تلگرام مدیر")},
			{Value: "link", Label: uiText("Link a customer to a panel account", "وصل‌کردن مشتری به حساب پنل")},
			{Value: "unlink", Label: uiText("Unlink a customer's Telegram ID", "قطع دسترسی گزارش مشتری")},
			{Value: "stop", Label: uiText("Stop the bot", "توقف بات")},
		})
		if err != nil || choice == "" {
			return err
		}
		if err := telegramOperation(choice, cfg, out); err != nil {
			out.Error(err.Error())
		}
	}
}

func telegramOperation(choice string, cfg *config.Config, out actions.OutputWriter) error {
	if choice == "setup" {
		return setupTelegram(cfg, out)
	}
	if choice == "stop" {
		ok, err := prompt.Confirm(uiText("Stop the bot?", "بات متوقف شود؟"))
		if err != nil || !ok {
			return err
		}
		if err := service.Stop(botService); err != nil {
			return err
		}
		out.Success(uiText("Telegram bot stopped.", "بات تلگرام متوقف شد."))
		return nil
	}
	uid, gid, err := telegramServiceAccount(false)
	if err != nil {
		return errors.New(uiText("Choose Set up first.", "ابتدا گزینهٔ راه‌اندازی بات را بزنید."))
	}
	settings, before, err := loadTelegram(uid)
	if err != nil {
		return errors.New(uiText("Bot configuration is unreadable. Check local setup.", "تنظیمات بات قابل خواندن نیست. راه‌اندازی محلی را بررسی کنید."))
	}
	if choice == "check" {
		name, err := checkTelegram(settings.Bot)
		if err != nil {
			return err
		}
		state, _ := service.Status(botService)
		if state != "active" {
			return fmt.Errorf("%s @%s", uiText("Telegram accepted the token. The local service is stopped:",
				"تلگرام توکن را تأیید کرد. سرویس محلی متوقف است"), name)
		}
		out.Success(uiText("Telegram API reachable, no webhook, service active. Test /id in the private chat of",
			"رابط تلگرام در دسترس است، وب‌هوک فعال نیست و سرویس اجرا می‌شود. در چت خصوصی /id را امتحان کنید") + " @" + name)
		if len(settings.Users) == 0 {
			out.Info(uiText("No customer is linked yet.", "هنوز مشتری‌ای به بات وصل نشده است."))
		}
		return nil
	}
	id, err := prompt.String(uiText("Telegram ID returned by /id in the private bot chat",
		"شناسهٔ عددی که /id در چت خصوصی بات می‌دهد"), "")
	if err != nil {
		return err
	}
	if !telegramID.MatchString(id) {
		return errors.New(uiText("Enter the numeric Telegram ID.", "شناسهٔ عددی تلگرام را وارد کنید."))
	}
	switch choice {
	case "admin":
		if !slices.Contains(settings.Admins, id) {
			settings.Admins = append(settings.Admins, id)
		}
	case "unlink":
		delete(settings.Users, id)
	case "link":
		options := []actions.SelectOption{}
		for _, u := range cfg.Users {
			if config.ValidSubscriptionToken(u.SubToken) && SubscriptionURL(cfg, u) != "" {
				options = append(options, actions.SelectOption{Value: u.Username, Label: u.Username})
			}
		}
		if len(options) == 0 {
			return errors.New(uiText("No account has a private HTTPS subscription.", "هیچ حسابی اشتراک خصوصی HTTPS آماده ندارد."))
		}
		name, err := prompt.Menu(uiText("Choose the matching panel account", "حساب متناظر را انتخاب کنید"), options)
		if name == "" || err != nil {
			return err
		}
		u := cfg.GetUser(name)
		if u == nil || !config.ValidSubscriptionToken(u.SubToken) {
			return errors.New("account or subscription has changed")
		}
		ok, err := prompt.Confirm(uiText("Have you verified the customer owns this account and consents to reports in Telegram?",
			"مالکیت حساب و رضایت مشتری برای دریافت گزارش در تلگرام را بررسی کرده‌اید؟"))
		if err != nil || !ok {
			return err
		}
		if err := bindTelegram(&settings, cfg, id, u.SubToken); err != nil {
			return err
		}
	}
	if err := saveTelegramAndReload(settings, before, uid, gid, false); err != nil {
		return err
	}
	out.Success(uiText("Saved.", "ذخیره شد."))
	return nil
}

func bindTelegram(settings *telegramSettings, cfg *config.Config, id, token string) error {
	if !telegramID.MatchString(id) || !config.ValidSubscriptionToken(token) {
		return errors.New("invalid account binding")
	}
	host, port := telegramOrigin(cfg)
	if host == "" {
		return errors.New(uiText("The private subscription host is unavailable.", "دامنهٔ اشتراک خصوصی آماده نیست."))
	}
	if len(settings.Users) > 0 && (settings.Host != host || settings.Port != port && !(port == 0 && settings.Port == 443)) {
		return errors.New(uiText("Existing customers are bound to a different subscription host.",
			"مشتری‌های فعلی به دامنهٔ دیگری متصل‌اند."))
	}
	for other, path := range settings.Users {
		if other != id && strings.Contains(path, token) {
			return errors.New(uiText("This account is already linked to another Telegram ID.",
				"این حساب به شناسهٔ تلگرام دیگری متصل است."))
		}
	}
	settings.Host, settings.Port = host, port
	if settings.Users == nil {
		settings.Users = make(map[string]string)
	}
	settings.Users[id] = "/sub/" + token + ".json"
	return nil
}

func telegramOrigin(cfg *config.Config) (string, int) {
	host := subscriptionHost(cfg)
	if hostname, port, err := net.SplitHostPort(host); err == nil {
		n, _ := strconv.Atoi(port)
		return hostname, n
	}
	return host, 0
}

func setupTelegram(cfg *config.Config, out actions.OutputWriter) error {
	if _, err := exec.LookPath("python3"); err != nil {
		return errors.New(uiText("Install Python 3 to run the bot.", "اجرای بات به Python 3 نیاز دارد."))
	}
	out.Info(uiText("Open @BotFather and use /newbot. For an existing bot, use its current token.",
		"در @BotFather با /newbot بات بسازید. برای بات موجود، توکن فعلی را وارد کنید."))
	token, err := prompt.Password(uiText("BotFather token (hidden, Enter to keep the current token)",
		"توکن BotFather (مخفی، Enter برای نگه‌داشتن توکن فعلی)"))
	if err != nil {
		return err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		uid, _, err := telegramServiceAccount(false)
		if err != nil {
			return errors.New(uiText("The first setup requires a BotFather token.", "راه‌اندازی نخست به توکن BotFather نیاز دارد."))
		}
		current, _, err := loadTelegram(uid)
		if err != nil {
			return errors.New(uiText("The first setup requires a BotFather token.", "راه‌اندازی نخست به توکن BotFather نیاز دارد."))
		}
		token = current.Bot
	}
	name, err := checkTelegram(token)
	if err != nil {
		return err
	}
	uid, gid, err := telegramServiceAccount(true)
	if err != nil {
		return err
	}
	if err := installTelegramFiles(gid); err != nil {
		return err
	}
	settings, before, err := loadTelegram(uid)
	if errors.Is(err, os.ErrNotExist) {
		host, port := telegramOrigin(cfg)
		settings = telegramSettings{Host: host, Port: port, Admins: []string{}, Users: map[string]string{}}
	} else if err != nil {
		return errors.New(uiText("Existing bot settings could not be opened safely.", "تنظیمات قبلی بات را نمی‌توان ایمن خواند."))
	}
	settings.Bot = token
	if err := saveTelegramAndReload(settings, before, uid, gid, true); err != nil {
		return err
	}
	out.Success(uiText("Bot service started. Open the private chat, send /start and /id, then set the manager ID.",
		"سرویس بات راه افتاد. در چت خصوصی /start و /id را بزنید و اینجا شناسهٔ مدیر را ثبت کنید.") + " @" + name)
	return nil
}

func checkTelegram(token string) (string, error) {
	return probeBot("https://api.telegram.org", &http.Client{Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, token)
}

func probeBot(base string, client *http.Client, token string) (string, error) {
	if !telegramToken.MatchString(token) {
		return "", errors.New(uiText("Enter the full BotFather token, including the colon.", "توکن کامل BotFather را همراه با علامت : وارد کنید."))
	}
	type result struct {
		IsBot    bool   `json:"is_bot"`
		Username string `json:"username"`
		URL      string `json:"url"`
	}
	call := func(method string) (result, error) {
		var reply struct {
			OK     bool   `json:"ok"`
			Result result `json:"result"`
		}
		req, err := http.NewRequest(http.MethodPost, base+"/bot"+token+"/"+method, nil)
		if err != nil {
			return result{}, errors.New("invalid Telegram API address")
		}
		res, err := client.Do(req)
		if err != nil {
			return result{}, errors.New(uiText("Could not reach the Telegram API from this server.",
				"این سرور به رابط تلگرام وصل نشد."))
		}
		defer res.Body.Close()
		switch res.StatusCode {
		case http.StatusUnauthorized, http.StatusNotFound:
			return result{}, errors.New(uiText("Telegram rejected the token. Get the current token from BotFather.",
				"تلگرام توکن را نپذیرفت. توکن فعلی را از BotFather بگیرید."))
		case http.StatusTooManyRequests:
			return result{}, errors.New(uiText("Telegram rate limited this check. Try again later.",
				"تلگرام تعداد درخواست‌ها را محدود کرده است. کمی بعد دوباره بررسی کنید."))
		case http.StatusOK:
			if json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&reply) == nil && reply.OK {
				return reply.Result, nil
			}
		}
		return result{}, errors.New(uiText("Unexpected response from Telegram.", "پاسخ غیرمنتظره‌ای از تلگرام رسید."))
	}
	me, err := call("getMe")
	if err != nil {
		return "", err
	}
	if !me.IsBot || !telegramName.MatchString(me.Username) {
		return "", errors.New("Telegram returned an invalid bot identity")
	}
	hook, err := call("getWebhookInfo")
	if err != nil {
		return "", err
	}
	if hook.URL != "" {
		return "", errors.New(uiText("A webhook is active. Disconnect the previous integration before enabling this bot.",
			"این بات وب‌هوک فعال دارد. ابتدا اتصال سامانهٔ قبلی را قطع کنید."))
	}
	return me.Username, nil
}

func telegramServiceAccount(create bool) (int, int, error) {
	account, err := user.Lookup(botName)
	var unknown user.UnknownUserError
	if create && errors.As(err, &unknown) {
		cmd := exec.Command("/usr/sbin/useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", botName)
		if err := cmd.Run(); err != nil {
			return 0, 0, errors.New("could not create dedicated Telegram service user")
		}
		account, err = user.Lookup(botName)
	}
	if err != nil {
		return 0, 0, err
	}
	uid, ue := strconv.Atoi(account.Uid)
	gid, ge := strconv.Atoi(account.Gid)
	group, err := user.LookupGroup(botName)
	if ue != nil || ge != nil || uid <= 0 || gid <= 0 || err != nil || group.Gid != account.Gid {
		return 0, 0, errors.New("unexpected Telegram service user or group")
	}
	return uid, gid, nil
}

func installTelegramFiles(gid int) error {
	dir := filepath.Dir(botConfig)
	for _, item := range []struct {
		path string
		mode os.FileMode
		gid  int
	}{{dir, 0750, gid}, {botDir, 0755, 0}} {
		if err := os.Mkdir(item.path, item.mode); err == nil {
			if err := os.Chown(item.path, 0, item.gid); err != nil {
				return err
			}
			if err := os.Chmod(item.path, item.mode); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := checkLocalPath(item.path, item.mode, true, 0); err != nil {
			return err
		}
		info, err := os.Lstat(item.path)
		if err != nil || info.Sys().(*syscall.Stat_t).Gid != uint32(item.gid) {
			return errors.New("unexpected owner of Telegram service directory")
		}
	}
	for _, item := range []struct {
		path string
		data []byte
	}{
		{botUnit, asset.Unit}, {filepath.Join(botDir, "bot.py"), asset.Bot},
	} {
		if err := checkLocalPath(item.path, 0644, false, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		} else if err == nil && item.path == botUnit {
			existing, err := os.ReadFile(botUnit)
			if err != nil || !bytes.Equal(existing, item.data) {
				return errors.New("custom Telegram service unit detected")
			}
		}
		if err := safefile.Write(item.path, item.data, 0644); err != nil {
			return err
		}
	}
	return runBotService("daemon-reload")
}

func loadTelegram(uid int) (telegramSettings, []byte, error) {
	var settings telegramSettings
	b, err := readLocalPrivate(botConfig, 1<<20, uid)
	if err != nil {
		return settings, nil, err
	}
	if err := json.Unmarshal(b, &settings); err != nil || settings.Admins == nil || settings.Users == nil {
		return settings, nil, errors.New("invalid bot configuration")
	}
	return settings, b, nil
}

func validateTelegramSettings(settings telegramSettings) error {
	if !telegramToken.MatchString(settings.Bot) || settings.Port < 0 || settings.Port > 65535 ||
		(!telegramHost.MatchString(settings.Host) && (settings.Host != "" || len(settings.Users) != 0)) {
		return errors.New(uiText("Check the bot token and the subscription host.",
			"توکن بات و دامنهٔ اشتراک را بررسی کنید."))
	}
	for _, id := range settings.Admins {
		if !telegramID.MatchString(id) {
			return errors.New(uiText("An existing manager ID is invalid.", "یکی از شناسه‌های مدیر نامعتبر است."))
		}
	}
	seen := map[string]bool{}
	for id, path := range settings.Users {
		parts := telegramBinding.FindStringSubmatch(path)
		if !telegramID.MatchString(id) || parts == nil ||
			(path != parts[1] && (!strings.HasPrefix(path, "/") || !strings.HasSuffix(path, ".json"))) ||
			seen[parts[1]] {
			return errors.New(uiText("An account binding is invalid or duplicated.", "یکی از اتصال‌های حساب نامعتبر یا تکراری است."))
		}
		seen[parts[1]] = true
	}
	return nil
}

func saveTelegramAndReload(settings telegramSettings, before []byte, uid, gid int, start bool) error {
	if err := validateTelegramSettings(settings); err != nil {
		return err
	}
	lockPath := filepath.Join(filepath.Dir(botConfig), ".lock")
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := verifyLocalFile(lock, 0600, 0); err != nil {
		return err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("Telegram setup is busy")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	old, err := readLocalPrivate(botConfig, 1<<20, uid)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !bytes.Equal(old, before) {
		return errors.New(uiText("Bot configuration changed. Open the menu again.",
			"تنظیمات بات هم‌زمان عوض شد. گزینه را دوباره اجرا کنید."))
	}
	b, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if err := safefile.Write(botConfig, append(b, '\n'), 0600); err != nil {
		return err
	}
	if err := os.Chown(botConfig, uid, gid); err != nil {
		return err
	}
	if start {
		err = runBotService("enable", botService+".service")
	}
	state, _ := service.Status(botService)
	if err == nil && (start || state == "active") {
		err = runBotService("restart", botService+".service")
	}
	if err != nil {
		if old != nil {
			if restore := safefile.Write(botConfig, old, 0600); restore != nil {
				return errors.Join(err, restore)
			}
			if state == "active" {
				return errors.Join(err, runBotService("restart", botService+".service"))
			}
		}
		return err
	}
	return nil
}

func runBotService(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "/usr/bin/systemctl", args...).Run(); err != nil {
		return errors.New(uiText("The local Telegram service did not complete the requested operation.",
			"عملیات در سرویس محلی بات کامل نشد."))
	}
	return nil
}
