package handlers

import "github.com/msVPNco/rovunet-panel/internal/actions"

func userMenuOptions() []actions.SelectOption {
	return []actions.SelectOption{
		{Value: "add", Label: uiText("Add user", "افزودن کاربر")},
		{Value: "list", Label: uiText("Accounts and subscription links", "حساب‌ها و لینک اشتراک")},
		{Value: "donate-now", Label: uiText("Donate a Free connection", "اهدای اتصال رایگان")},
		{Value: "renew", Label: uiText("Renew a stopped user", "تمدید حساب متوقف‌شده")},
		{Value: "edit_password", Label: uiText("Edit user password", "تغییر رمز حساب")},
		{Value: "rotate_link", Label: uiText("Replace a subscription link", "تعویض لینک اشتراک")},
		{Value: "remove", Label: uiText("Remove user", "حذف کاربر")},
		{Value: "bulk_add", Label: uiText("Add multiple users", "افزودن چند کاربر")},
	}
}
