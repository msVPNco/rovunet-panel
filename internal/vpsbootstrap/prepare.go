package vpsbootstrap

import (
	"context"
	_ "embed"
	"errors"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed prepare-signed.sh
var prepareScript string

const prepareCommand = "env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root /bin/bash --noprofile --norc -s"

type Preparation struct {
	Architecture string
	AlreadyPrepared bool
}

// Prepare installs only the exact signed v2.2.4 binary with --no-run.
// It does not configure services, register the VPS, publish a feed, or enroll accounts.
// The SSH fingerprint confirmation and password are used once for both operations.
func Prepare(ctx context.Context, ip string, confirm ConfirmHost, password Password) (Preparation, error) {
	addr, err := endpoint(ip)
	if err != nil { return Preparation{}, err }
	return prepareAddress(ctx, addr, confirm, password)
}

func prepareAddress(ctx context.Context, addr string, confirm ConfirmHost, password Password) (Preparation, error) {
	var result Preparation
	err := withVerifiedClient(ctx, addr, confirm, password, 12*time.Minute, func(client *ssh.Client, raw net.Conn) error {
		p, err := probeClient(client, raw)
		if err != nil { return err }
		if !p.Systemd || !p.Tools { return errors.New("VPS is missing systemd or signed-install prerequisites") }
		// The guarded remote script rejects any preexisting state except its
		// exact journal and binary, which are safe to recognize on retry.
		_ = raw.SetDeadline(time.Now().Add(9*time.Minute))
		session, err := client.NewSession()
		if err != nil { return errors.New("cannot open signed preparation session") }
		defer session.Close()
		session.Stdin = strings.NewReader(prepareScript)
		var out limitedBuffer
		session.Stdout = &out
		if err := session.Run(prepareCommand); err != nil {
			return errors.New("signed VPS preparation failed or refused; verify target and retry only if appropriate")
		}
		switch out.String() {
		case "prepared\n":
			result = Preparation{Architecture:p.Architecture}
		case "already-prepared\n":
			result = Preparation{Architecture:p.Architecture,AlreadyPrepared:true}
		default:
			return errors.New("invalid signed preparation response; node not enrolled")
		}
		return nil
	})
	return result, err
}
