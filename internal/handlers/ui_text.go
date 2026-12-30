package handlers

import "github.com/msVPNco/rovunet-panel/internal/i18n"

func uiText(en, fa string) string {
	if i18n.Current() == i18n.FA {
		return fa
	}
	return en
}
