package system

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSecondaryMembershipAndAdministratorShellNeverAuthorizeMutation(t *testing.T) {
	for _, tc := range []struct{ name, primary, groups, shell string }{
		{"secondary", "users", "users rovunet-ssh", "/bin/bash"},
		{"login-shell", "rovunet-ssh", "rovunet-ssh", "/bin/bash"},
		{"extra-group", "rovunet-ssh", "rovunet-ssh sudo", "/bin/false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "mutation")
			script := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\n-u) echo 1234;;\n-gn) echo '%s';;\n-Gn) echo '%s';;\n*) exit 0;;\nesac\n", tc.primary, tc.groups)
			if err := os.WriteFile(filepath.Join(dir, "id"), []byte(script), 0755); err != nil {
				t.Fatal(err)
			}
			script = fmt.Sprintf("#!/bin/sh\nprintf 'alice:x:1234:987::/home/alice:%s\\n'\n", tc.shell)
			if err := os.WriteFile(filepath.Join(dir, "getent"), []byte(script), 0755); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"pkill", "userdel", "chpasswd", "useradd", "groupadd"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n: > \"$SSH_MUTATION_MARKER\"\n"), 0755); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", dir)
			t.Setenv("SSH_MUTATION_MARKER", marker)
			for _, op := range []func() error{func() error { return AddSSHUser("alice", "synthetic-password") }, func() error { return RemoveSSHUser("alice") }, func() error { return TerminateSSHUserSessions("alice") }} {
				if op() == nil {
					t.Fatal("administrator mutation accepted")
				}
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("administrator mutated")
			}
		})
	}
}

func TestSSHAccountOperationsRefuseAdministratorAndUnmanagedAccounts(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "mutation")
	// All commands are fixtures. No OS accounts or sessions are changed.
	id := "#!/bin/sh\ncase \"$*\" in\n'-u root') echo 0;;\n'-u admin') echo 1000;;\n'-u alice') echo 1234;;\n'-Gn root'|'-Gn admin') echo sudo;;\n'-Gn alice'|'-gn alice') echo rovunet-ssh;;\nroot|admin|alice) exit 0;;\n*) exit 1;;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "id"), []byte(id), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "getent"), []byte("#!/bin/sh\nprintf 'alice:x:1234:987::/nonexistent:/bin/false\n'\n"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pkill", "userdel", "chpasswd", "groupadd", "useradd"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n: > \"$SSH_MUTATION_MARKER\"\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv("SSH_MUTATION_MARKER", marker)
	for _, name := range []string{"root", "admin", "-unsafe"} {
		if err := AddSSHUser(name, "synthetic-password"); err == nil {
			t.Errorf("changed password of %s", name)
		}
		if err := RemoveSSHUser(name); err == nil {
			t.Errorf("removed %s", name)
		}
		if err := TerminateSSHUserSessions(name); err == nil {
			t.Errorf("killed sessions of %s", name)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("unowned account command ran")
	}
	if err := TerminateSSHUserSessions("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("owned session command did not run")
	}
}
