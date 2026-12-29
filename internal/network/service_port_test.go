package network

import (
	"net"
	"testing"
)

func TestFreePortNeverKillsAnExistingListener(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	if FreePort(port, "tcp") == nil {
		t.Fatal("occupied listener accepted")
	}
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal("existing listener harmed:", err)
	}
	c.Close()
}
func TestServicePortOwnershipRequiresEverySocket(t *testing.T) {
	for _, s := range []string{"", "UNCONN 0 0 *:53 *:*", "a pid=123\nb pid=456", "a pid=123 pid=456"} {
		if ownedSocketLines(s, "123") {
			t.Fatalf("accepted unknown/shared sockets %q", s)
		}
	}
	if !ownedSocketLines("a pid=123\nb pid=123", "123") {
		t.Fatal("same service sockets refused")
	}
}
