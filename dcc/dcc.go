// Package dcc implements the receiving side of DCC SEND / RESUME.
package dcc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Offer is a parsed CTCP "DCC SEND".
type Offer struct {
	Name     string // filename exactly as the sender sent it (needed for RESUME)
	Filename string // sanitized, safe to join with the download dir
	IP       net.IP
	Port     int
	Size     int64 // 0 = unknown, read until EOF
}

// ParseSend parses `DCC SEND <name> <ip> <port> <size>`, \x01 delimiters optional.
// Passive/reverse offers (port 0) are rejected.
func ParseSend(msg string) (Offer, error) {
	f := strings.Fields(strings.Trim(msg, "\x01"))
	if len(f) < 6 || !strings.EqualFold(f[0], "DCC") || !strings.EqualFold(f[1], "SEND") {
		return Offer{}, errors.New("dcc: not a DCC SEND")
	}
	n := len(f)
	o := Offer{Name: strings.Trim(strings.Join(f[2:n-3], " "), `"`)}
	var err error
	if o.Filename, err = SafeName(o.Name); err != nil {
		return Offer{}, err
	}
	if o.IP, err = parseIP(f[n-3]); err != nil {
		return Offer{}, err
	}
	port, err := strconv.ParseUint(f[n-2], 10, 16)
	if err != nil || port == 0 {
		return Offer{}, fmt.Errorf("dcc: bad or passive port %q", f[n-2])
	}
	o.Port = int(port)
	if o.Size, err = strconv.ParseInt(f[n-1], 10, 64); err != nil || o.Size < 0 {
		return Offer{}, fmt.Errorf("dcc: bad size %q", f[n-1])
	}
	return o, nil
}

// parseIP accepts the classic 32-bit decimal form, dotted IPv4 and IPv6.
func parseIP(s string) (net.IP, error) {
	var ip net.IP
	if strings.ContainsAny(s, ".:") {
		ip = net.ParseIP(s)
	} else if v, err := strconv.ParseUint(s, 10, 32); err == nil {
		ip = net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
	if ip == nil || ip.IsUnspecified() {
		return nil, fmt.Errorf("dcc: bad ip %q", s)
	}
	return ip, nil
}

// ResumeMsg is the CTCP to send (as PRIVMSG) to ask the sender to start at pos.
func ResumeMsg(o Offer, pos int64) string {
	name := o.Name
	if strings.Contains(name, " ") {
		name = `"` + name + `"`
	}
	return fmt.Sprintf("\x01DCC RESUME %s %d %d\x01", name, o.Port, pos)
}

// ParseAccept parses `DCC ACCEPT <name> <port> <pos>`, the reply to ResumeMsg.
func ParseAccept(msg string) (port int, pos int64, err error) {
	f := strings.Fields(strings.Trim(msg, "\x01"))
	if len(f) < 5 || !strings.EqualFold(f[0], "DCC") || !strings.EqualFold(f[1], "ACCEPT") {
		return 0, 0, errors.New("dcc: not a DCC ACCEPT")
	}
	p, err := strconv.ParseUint(f[len(f)-2], 10, 16)
	if err != nil {
		return 0, 0, fmt.Errorf("dcc: bad port: %w", err)
	}
	if pos, err = strconv.ParseInt(f[len(f)-1], 10, 64); err != nil || pos < 0 {
		return 0, 0, fmt.Errorf("dcc: bad position %q", f[len(f)-1])
	}
	return int(p), pos, nil
}

// SafeName reduces a sender-supplied filename to a single harmless path element.
func SafeName(s string) (string, error) {
	s = path.Base(strings.ReplaceAll(s, `\`, "/"))
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`<>:"|?*/`, r) {
			return '_'
		}
		return r
	}, s)
	s = strings.TrimLeft(strings.TrimSpace(s), ".")
	if s == "" || len(s) > 240 { // room for ".part" / " (n)" under the 255-byte limit
		return "", fmt.Errorf("dcc: unusable filename %q", s)
	}
	return s, nil
}

// PartPath is where an in-progress download of o is written.
func PartPath(dir string, o Offer) string { return filepath.Join(dir, o.Filename+".part") }

// PartSize returns how many bytes of o are already on disk: the resume position.
func PartSize(dir string, o Offer) int64 {
	st, err := os.Stat(PartPath(dir, o))
	if err != nil {
		return 0
	}
	return st.Size()
}

// Ack policy. A receiver acknowledges progress in the same socket the data
// arrives on, so a sender that stops reading those acks shuts our write side;
// because Download acks from its read loop, that used to stop the data too: a
// stalled peer held 91 KB of unsent acks (22 805 of them, one per 64 KB read)
// and the transfer fell back to one 64 KB read per stall window. Acks are
// best effort, so they get a short write deadline of their own and are dropped
// rather than retried.
const (
	ackEvery = 250 * time.Millisecond // at most 4 acks/s; one per read was 1200/s
	ackBytes = 1 << 20                // ...or one per MiB, to bound the lag on fast links
	ackWrite = 100 * time.Millisecond // a 4-byte write is instant unless the peer window is shut
	ackPause = 30 * time.Second       // after a timeout, acks go nowhere: keep reading
)

// acker sends DCC progress acks without ever parking the read loop for longer
// than ackWrite.
type acker struct {
	conn  net.Conn
	buf   [4]byte
	clock func() time.Time // time.Now; replaced in tests
	last  time.Time        // when the last ack went out
	at    int64            // got at that ack
	skip  time.Time        // no ack before this: the peer is not draining them
}

// send acks the absolute position got, subject to the throttle. force ignores
// the throttle so the final ack always goes out.
func (a *acker) send(got int64, force bool) {
	now := a.clock
	if now == nil {
		now = time.Now
	}
	t := now()
	if t.Before(a.skip) {
		return
	}
	if !force && t.Sub(a.last) < ackEvery && got-a.at < ackBytes {
		return
	}
	// ponytail: 32-bit acks wrap past 4 GiB; that is the convention bots expect.
	binary.BigEndian.PutUint32(a.buf[:], uint32(got))
	a.last, a.at = t, got
	a.conn.SetWriteDeadline(t.Add(ackWrite))
	if _, err := a.conn.Write(a.buf[:]); err != nil {
		a.skip = t.Add(ackPause)
	}
	a.conn.SetWriteDeadline(time.Time{}) // Download sets the read deadline before each Read
}

// Download connects to the sender and writes the file into dir, starting at
// offset (0, or the position the sender ACCEPTed). Data lands in "<name>.part"
// and is renamed on completion; the final path is returned. The transfer fails
// if no data arrives for stall, or if the sender exceeds the announced size.
func Download(ctx context.Context, o Offer, dir string, offset int64, stall time.Duration, progress func(int64)) (string, error) {
	part := PartPath(dir, o)
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil {
		return "", err
	} else if st.Size() != offset {
		return "", fmt.Errorf("dcc: %s is %d bytes, expected offset %d", part, st.Size(), offset)
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", err
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(o.IP.String(), strconv.Itoa(o.Port)))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()

	got := offset
	buf := make([]byte, 64<<10)
	ack := &acker{conn: conn}
	for o.Size == 0 || got < o.Size {
		conn.SetDeadline(time.Now().Add(stall))
		n, rerr := conn.Read(buf)
		if n > 0 {
			if o.Size > 0 && got+int64(n) > o.Size {
				return "", fmt.Errorf("dcc: sender exceeded announced size %d", o.Size)
			}
			if _, err := f.Write(buf[:n]); err != nil {
				return "", err
			}
			got += int64(n)
			ack.send(got, false)
			if progress != nil {
				progress(got)
			}
		}
		if rerr != nil {
			if rerr == io.EOF && o.Size == 0 {
				break
			}
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", fmt.Errorf("dcc: %d/%d bytes: %w", got, o.Size, rerr)
		}
	}
	if got > offset {
		ack.send(got, true) // final ack: bots use it to confirm the transfer is complete
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return finish(part, dir, o.Filename)
}

// finish renames the .part file, never overwriting: "a.mkv" -> "a (1).mkv".
func finish(part, dir, name string) (string, error) {
	ext := filepath.Ext(name)
	dst := filepath.Join(dir, name)
	for i := 1; ; i++ {
		if _, err := os.Stat(dst); errors.Is(err, fs.ErrNotExist) {
			break
		}
		dst = filepath.Join(dir, fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(name, ext), i, ext))
	}
	if err := os.Rename(part, dst); err != nil {
		return "", err
	}
	return dst, nil
}
