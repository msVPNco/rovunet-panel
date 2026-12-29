package openvpn

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalStatusReadOnlyAndRedacted(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\n[ \"$*\" = 'is-active rovunet-openvpn-preview.service' ] || exit 2\necho inactive\nexit 3\n"), 0700); err != nil {
		t.Fatal(err)
	}
	s := Store{Dir: filepath.Join(dir, "absent")}
	describe := func() string { return strings.Join(s.LocalStatus(context.Background()), "\n") }
	if !strings.Contains(describe(), "not initialized") {
		t.Fatal("missing initialization not detected")
	}
	if _, err := os.Lstat(s.Dir); !os.IsNotExist(err) {
		t.Fatal("diagnosis wrote state")
	}
	s = testStore(t, Endpoint{"vpn.example.org", 1194})
	if err := os.Remove(s.file("ca.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.serverExpiry(time.Now()); err != nil {
		t.Fatal("server checks require offline signing key", err)
	}
	text := describe()
	for _, want := range []string{"vpn.example.org", "1194", "valid until", "service: inactive"} {
		if !strings.Contains(text, want) {
			t.Fatal("missing status", want)
		}
	}
	if err := os.WriteFile(s.file("server.key"), []byte("private-credential"), 0600); err != nil {
		t.Fatal(err)
	}
	text = describe()
	if !strings.Contains(text, "check failed") || strings.Contains(text, "private-credential") || strings.Contains(text, s.Dir) {
		t.Fatal("unsafe or inaccurate status")
	}
}

func TestInvalidServerCannotReplaceProfile(t *testing.T) {
	ep := Endpoint{"vpn.example.org", 1194}
	other := testStore(t, ep)
	for _, field := range []string{"server.key", "server.pem", "expired", "wrong-name", "client-usage", "tls-crypt.key"} {
		t.Run(field, func(t *testing.T) {
			s := testStore(t, ep)
			user := previewAccount().Username
			path, err := s.Issue(user)
			if err != nil {
				t.Fatal(err)
			}
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			overwrite := func(name string, raw []byte) {
				if err := os.WriteFile(s.file(name), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch field {
			case "server.key", "server.pem":
				raw, err := other.read(field)
				if err != nil {
					t.Fatal(err)
				}
				overwrite(field, raw)
			case "tls-crypt.key":
				overwrite(field, []byte("damaged"))
			default:
				ca, err := s.authority()
				if err != nil {
					t.Fatal(err)
				}
				start := time.Now().UTC().Add(-2 * time.Minute)
				end := start.Add(time.Hour)
				name := serverName
				if field == "expired" {
					end = start.Add(time.Minute)
				}
				if field == "wrong-name" {
					name = "different-server"
				}
				issue := ca.IssueServer
				if field == "client-usage" {
					issue = ca.IssueClient
				}
				id, err := issue(name, start, end)
				if err != nil {
					t.Fatal(err)
				}
				overwrite("server.pem", id.CertPEM)
				overwrite("server.key", id.KeyPEM)
			}
			if _, err = s.Issue(user); err == nil {
				t.Fatal("issued a client profile for an unusable server")
			}
			if current, e := os.ReadFile(path); e != nil || !bytes.Equal(current, original) {
				t.Fatal("original client profile was not preserved")
			}
		})
	}
}
