// Package telegram contains the panel-managed bot and its service unit.
package telegram

import _ "embed"

//go:embed bot.py
var Bot []byte

//go:embed rovunet-telegram.service
var Unit []byte
