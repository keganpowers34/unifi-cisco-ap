package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Interactive IOS-XE CLI over SSH: one shell, prompt-delimited commands, exec and config mode.
type cliSession struct {
	conn   net.Conn
	client *ssh.Client
	sess   *ssh.Session
	in     io.Writer
	r      *bufio.Reader
	prompt *regexp.Regexp
	host   string
}

var errTooLarge = errors.New("response too large")

func dialCLI(c *Config, signer ssh.Signer) (*cliSession, error) {
	addr := c.Addr
	if d := os.Getenv("UNIFIAP_DIAL"); d != "" { // local testing through a tunnel; host key pin still applies
		addr = d
	}
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	cc, ch, req, err := ssh.NewClientConn(conn, c.Addr, &ssh.ClientConfig{
		User: c.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, Timeout: 10 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			if ssh.FingerprintSHA256(k) != c.Pin {
				return errors.New("controller host key does not match the pinned fingerprint")
			}
			return nil
		}})
	if err != nil {
		conn.Close()
		return nil, err
	}
	s := &cliSession{conn: conn, client: ssh.NewClient(cc, ch, req), host: c.Host,
		prompt: regexp.MustCompile(`^` + regexp.QuoteMeta(c.Host) + `(\([^)]*\))?[#>]$`)}
	if s.sess, err = s.client.NewSession(); err != nil {
		s.Close()
		return nil, err
	}
	if s.in, err = s.sess.StdinPipe(); err != nil {
		s.Close()
		return nil, err
	}
	out, err := s.sess.StdoutPipe()
	if err != nil {
		s.Close()
		return nil, err
	}
	s.r = bufio.NewReaderSize(out, 65536)
	if err = s.sess.RequestPty("vt100", 200, 511, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		s.Close()
		return nil, err
	}
	if err = s.sess.Shell(); err != nil {
		s.Close()
		return nil, err
	}
	if _, _, err = s.until(); err != nil {
		s.Close()
		return nil, err
	}
	for _, c := range []string{"terminal length 0", "terminal width 511"} {
		if _, err = s.Run(c); err != nil {
			s.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *cliSession) Close() {
	if s.sess != nil {
		s.sess.Close()
	}
	if s.client != nil {
		s.client.Close()
	}
	if s.conn != nil {
		s.conn.Close()
	}
}

// until reads up to the next prompt (or a [confirm] question); returns output and the prompt line.
func (s *cliSession) until() (string, string, error) {
	var b strings.Builder
	var line []byte
	for b.Len() < 1<<20 {
		c, err := s.r.ReadByte()
		if err != nil {
			return "", "", err
		}
		switch c {
		case '\r':
			continue
		case '\b':
			if len(line) > 0 {
				line = line[:len(line)-1]
			}
			continue
		case '\n':
			b.Write(line)
			b.WriteByte('\n')
			line = line[:0]
			continue
		}
		line = append(line, c)
		if len(line) > 1 && (c == '#' || c == '>') && s.prompt.Match(line) {
			return b.String(), string(line), nil
		}
		if c == ']' && strings.HasSuffix(string(line), "[confirm]") {
			return b.String() + string(line), string(line), nil
		}
	}
	return "", "", errTooLarge
}

func (s *cliSession) send(cmd string) (string, string, error) {
	s.conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := fmt.Fprint(s.in, cmd, "\r"); err != nil {
		return "", "", err
	}
	return s.until()
}

func (s *cliSession) Run(cmd string) (string, error) {
	out, p, err := s.send(cmd)
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(p, "[confirm]") {
		more, _, err := s.send("")
		return out + more, err
	}
	return out, nil
}

// Config enters config mode, sends the lines and returns error lines (secrets masked) without saving.
func (s *cliSession) Config(lines []string) ([]string, error) {
	var errs []string
	if _, err := s.Run("configure terminal"); err != nil {
		return nil, err
	}
	for _, l := range lines {
		out, _, err := s.send(l)
		if err != nil {
			return errs, err
		}
		shown := l
		if strings.Contains(l, "set-key") {
			shown = "security wpa psk set-key ascii 0 <hidden>"
		}
		for _, o := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(o), "%") {
				errs = append(errs, shown+" -> "+strings.TrimSpace(o))
			}
		}
	}
	_, err := s.Run("end")
	return errs, err
}
