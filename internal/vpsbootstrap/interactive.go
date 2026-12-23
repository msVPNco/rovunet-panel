package vpsbootstrap

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/msVPNco/rovunet-panel/internal/i18n"
	"github.com/msVPNco/rovunet-panel/internal/prompt"
	"golang.org/x/term"
)

func label(en, fa string) string {
	if i18n.Current() == i18n.FA { return fa }
	return en
}

// InteractiveCheck is intentionally read-only until signed installation,
// enrollment, and subscription migration have passed their own gates.
func InteractiveCheck(ctx context.Context) error {
	if os.Geteuid() != 0 { return errors.New("run the VPS check as root") }
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil { return errors.New("VPS check requires a real terminal") }
	isTTY := term.IsTerminal(int(tty.Fd()))
	tty.Close()
	if !isTTY { return errors.New("VPS check requires a real terminal") }
	fmt.Println(label("VPS connection check (preview; no installation)", "بررسی اتصال VPS (آزمایشی؛ بدون نصب)"))
	ip, err := prompt.String(label("VPS IP", "آدرس IP سرور"), "")
	if err != nil { return err }
	if ip == "" { return nil }
	result, err := Check(ctx, ip, func(fp string) (bool, error) {
		fmt.Println(label("SSH host fingerprint (verify with the VPS provider before accepting):", "اثر انگشت SSH را پیش از تأیید با پنل ارائه‌دهنده تطبیق دهید:"))
		fmt.Println(fp)
		return prompt.Confirm(label("Fingerprint verified?", "اثر انگشت را تطبیق دادید؟"))
	}, func() (string,error) {
		return prompt.Password(label("VPS root password (not saved)", "رمز root سرور (ذخیره نمی‌شود)"))
	})
	if err != nil { return err }
	fmt.Println(result.Summary())
	if result.Ready() {
		fmt.Println(label("Read-only preflight passed. No installation or subscription change performed.", "بررسی اولیه موفق بود؛ هیچ نصب یا تغییری در سابسکریپشن انجام نشد."))
	} else {
		fmt.Println(label("Not a clean, ready target. No changes were made.", "سرور برای نصب تازه آماده نیست؛ تغییری انجام نشد."))
	}
	return nil
}
