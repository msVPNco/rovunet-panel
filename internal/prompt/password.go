package prompt

import (
	"errors"
	"fmt"
	"golang.org/x/term"
	"io"
	"os"
	"unicode/utf8"
)

// Password never echoes typed input or displays a saved/default secret.
// A redirected input is consumed one byte at a time so the next prompt's
// answer cannot be swallowed by a temporary buffered reader.
func Password(label string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err == nil {
		defer tty.Close()
		fmt.Fprintf(tty, "  %s: ", label)
		data, e := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		if e != nil {
			return "", e
		}
		defer clear(data)
		return secretValue(data)
	}
	fmt.Printf("  %s: ", label)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		data, e := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if e != nil {
			return "", e
		}
		defer clear(data)
		return secretValue(data)
	}
	return readSecret(os.Stdin)
}

func readSecret(r io.Reader) (string, error) {
	data := make([]byte, 0, 64)
	defer func() { clear(data) }()
	var b [1]byte
	for {
		n, e := r.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				break
			}
			if len(data) >= 4096 {
				return "", errors.New("password exceeds input limit")
			}
			data = append(data, b[0])
		}
		if e != nil {
			if e != io.EOF {
				return "", e
			}
			break
		}
	}
	if len(data) > 0 && data[len(data)-1] == '\r' {
		data = data[:len(data)-1]
	}
	return secretValue(data)
}
func secretValue(data []byte) (string, error) {
	if !utf8.Valid(data) {
		return "", errors.New("password must be valid UTF-8")
	}
	for _, b := range data {
		if b < 0x20 || b == 0x7f {
			return "", errors.New("password contains a control character")
		}
	}
	return string(data), nil
}
