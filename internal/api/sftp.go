package api

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
)

// ═════════════════════════════════════════════════════════════════════════════
// Pure-Go Native SFTP v3 Client (Zero External Dependencies, Streaming I/O)
// ═════════════════════════════════════════════════════════════════════════════

const (
	sftpFXPInit     = 1
	sftpFXPVersion  = 2
	sftpFXPOpen     = 3
	sftpFXPClose    = 4
	sftpFXPRead     = 5
	sftpFXPWrite    = 6
	sftpFXPLstat    = 7
	sftpFXPSetstat  = 9
	sftpFXPOpendir  = 11
	sftpFXPReaddir  = 12
	sftpFXPRemove   = 13
	sftpFXPMkdir    = 14
	sftpFXPRmdir    = 15
	sftpFXPRealpath = 16
	sftpFXPStat     = 17
	sftpFXPRename   = 18
	sftpFXPReadlink = 19

	sftpFXPStatus = 101
	sftpFXPHandle = 102
	sftpFXPData   = 103
	sftpFXPName   = 104
	sftpFXPAttrs  = 105

	sftpFXOK          = 0
	sftpFXEOF         = 1
	sftpFXNoSuchFile  = 2
	sftpFXPermDenied  = 3
	sftpFXFailure     = 4

	sftpFlagRead  = 0x00000001
	sftpFlagWrite = 0x00000002
	sftpFlagCreat = 0x00000008
	sftpFlagTrunc = 0x00000010

	sftpAttrSize        = 0x00000001
	sftpAttrUIDGID      = 0x00000002
	sftpAttrPermissions = 0x00000004
	sftpAttrACModTime   = 0x00000008
	sftpAttrExtended    = 0x80000000

	sftpMaxPacket = 4 << 20
	sftpChunkSize = 32 * 1024

	sftpMaxUploadBytes   = 256 << 20 // 256 MiB streamed (32 KB RAM buffer)
	sftpMaxDownloadBytes = 256 << 20 // 256 MiB streamed
	sftpMaxTransferBytes = 256 << 20 // 256 MiB server-to-server streamed
	sftpMaxEditBytes     = 512 * 1024
)

type sftpAttrs struct {
	Flags uint32
	Size  uint64
	UID   uint32
	GID   uint32
	Mode  uint32
	ATime uint32
	MTime uint32
}

type sftpEntry struct {
	Name       string `json:"name"`
	Type       string `json:"type"` // "dir" | "file"
	Size       int64  `json:"size"`
	SizeStr    string `json:"size_str,omitempty"`
	Mode       string `json:"mode,omitempty"`       // octal e.g. "0644"
	Perm       string `json:"perm,omitempty"`       // e.g. "-rw-r--r--"
	MTime      int64  `json:"mtime,omitempty"`
	UID        uint32 `json:"uid,omitempty"`
	GID        uint32 `json:"gid,omitempty"`
	IsLink     bool   `json:"is_link,omitempty"`
	LinkTarget string `json:"link_target,omitempty"`
}

type sftpConn struct {
	sess  *ssh.Session
	stdin io.WriteCloser
	br    *bufio.Reader
	mu    sync.Mutex
	reqID uint32
}

func openSFTP(cli *ssh.Client) (*sftpConn, error) {
	sess, err := cli.NewSession()
	if err != nil {
		return nil, err
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	if err := sess.RequestSubsystem("sftp"); err != nil {
		_ = sess.Close()
		return nil, err
	}
	sc := &sftpConn{
		sess:  sess,
		stdin: stdin,
		br:    bufio.NewReaderSize(stdout, 64*1024),
	}
	var initPayload [4]byte
	binary.BigEndian.PutUint32(initPayload[:], 3)
	if err := sc.sendPacket(sftpFXPInit, initPayload[:]); err != nil {
		sc.Close()
		return nil, err
	}
	ptype, _, err := sc.recvPacket()
	if err != nil {
		sc.Close()
		return nil, err
	}
	if ptype != sftpFXPVersion {
		sc.Close()
		return nil, fmt.Errorf("unexpected SFTP init response type %d", ptype)
	}
	return sc, nil
}

func (c *sftpConn) Close() {
	if c.stdin != nil {
		_ = c.stdin.Close()
	}
	if c.sess != nil {
		_ = c.sess.Close()
	}
}

func (c *sftpConn) nextID() uint32 {
	c.reqID++
	return c.reqID
}

func (c *sftpConn) sendPacket(ptype byte, payload []byte) error {
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(1+len(payload)))
	hdr[4] = ptype
	if _, err := c.stdin.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := c.stdin.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func (c *sftpConn) recvPacket() (byte, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(c.br, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	plen := binary.BigEndian.Uint32(lenBuf[:])
	if plen < 1 || plen > sftpMaxPacket {
		return 0, nil, fmt.Errorf("invalid SFTP packet length %d", plen)
	}
	buf := make([]byte, plen)
	if _, err := io.ReadFull(c.br, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

func sftpPutU32(b []byte, v uint32) []byte {
	var t [4]byte
	binary.BigEndian.PutUint32(t[:], v)
	return append(b, t[:]...)
}

func sftpPutU64(b []byte, v uint64) []byte {
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], v)
	return append(b, t[:]...)
}

func sftpPutStr(b []byte, s string) []byte {
	b = sftpPutU32(b, uint32(len(s)))
	return append(b, s...)
}

func sftpPutBytes(b []byte, d []byte) []byte {
	b = sftpPutU32(b, uint32(len(d)))
	return append(b, d...)
}

func sftpGetU32(b []byte) (uint32, []byte, error) {
	if len(b) < 4 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	return binary.BigEndian.Uint32(b[:4]), b[4:], nil
}

func sftpGetU64(b []byte) (uint64, []byte, error) {
	if len(b) < 8 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	return binary.BigEndian.Uint64(b[:8]), b[8:], nil
}

func sftpGetBytes(b []byte) ([]byte, []byte, error) {
	n, rest, err := sftpGetU32(b)
	if err != nil {
		return nil, nil, err
	}
	if uint64(n) > uint64(len(rest)) {
		return nil, nil, io.ErrUnexpectedEOF
	}
	return rest[:n], rest[n:], nil
}

func sftpGetStr(b []byte) (string, []byte, error) {
	raw, rest, err := sftpGetBytes(b)
	if err != nil {
		return "", nil, err
	}
	return string(raw), rest, nil
}

func sftpParseAttrs(b []byte) (sftpAttrs, []byte, error) {
	var a sftpAttrs
	var err error
	a.Flags, b, err = sftpGetU32(b)
	if err != nil {
		return a, nil, err
	}
	if a.Flags&sftpAttrSize != 0 {
		a.Size, b, err = sftpGetU64(b)
		if err != nil {
			return a, nil, err
		}
	}
	if a.Flags&sftpAttrUIDGID != 0 {
		a.UID, b, err = sftpGetU32(b)
		if err != nil {
			return a, nil, err
		}
		a.GID, b, err = sftpGetU32(b)
		if err != nil {
			return a, nil, err
		}
	}
	if a.Flags&sftpAttrPermissions != 0 {
		a.Mode, b, err = sftpGetU32(b)
		if err != nil {
			return a, nil, err
		}
	}
	if a.Flags&sftpAttrACModTime != 0 {
		a.ATime, b, err = sftpGetU32(b)
		if err != nil {
			return a, nil, err
		}
		a.MTime, b, err = sftpGetU32(b)
		if err != nil {
			return a, nil, err
		}
	}
	if a.Flags&sftpAttrExtended != 0 {
		var cnt uint32
		cnt, b, err = sftpGetU32(b)
		if err != nil {
			return a, nil, err
		}
		for i := uint32(0); i < cnt; i++ {
			if _, b, err = sftpGetBytes(b); err != nil {
				return a, nil, err
			}
			if _, b, err = sftpGetBytes(b); err != nil {
				return a, nil, err
			}
		}
	}
	return a, b, nil
}

type sftpStatusErr struct {
	Code uint32
	Msg  string
}

func (e *sftpStatusErr) Error() string {
	if e.Msg != "" {
		return e.Msg
	}
	switch e.Code {
	case sftpFXEOF:
		return "EOF"
	case sftpFXNoSuchFile:
		return "no such file or directory"
	case sftpFXPermDenied:
		return "permission denied"
	default:
		return fmt.Sprintf("SFTP error %d", e.Code)
	}
}

func parseSFTPStatus(payload []byte) error {
	_, rest, err := sftpGetU32(payload) // reqID
	if err != nil {
		return err
	}
	code, rest, err := sftpGetU32(rest)
	if err != nil {
		return err
	}
	if code == sftpFXOK {
		return nil
	}
	msg := ""
	if len(rest) >= 4 {
		msg, _, _ = sftpGetStr(rest)
	}
	return &sftpStatusErr{Code: code, Msg: msg}
}

func (c *sftpConn) rpc(ptype byte, payload []byte) (byte, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.sendPacket(ptype, payload); err != nil {
		return 0, nil, err
	}
	return c.recvPacket()
}

func (c *sftpConn) Realpath(p string) (string, error) {
	var req []byte
	req = sftpPutU32(req, c.nextID())
	req = sftpPutStr(req, p)
	rt, body, err := c.rpc(sftpFXPRealpath, req)
	if err != nil {
		return "", err
	}
	if rt == sftpFXPStatus {
		return "", parseSFTPStatus(body)
	}
	if rt != sftpFXPName {
		return "", fmt.Errorf("unexpected response %d", rt)
	}
	_, rest, err := sftpGetU32(body)
	if err != nil {
		return "", err
	}
	cnt, rest, err := sftpGetU32(rest)
	if err != nil || cnt == 0 {
		return p, err
	}
	nm, _, err := sftpGetStr(rest)
	return nm, err
}

func (c *sftpConn) Stat(p string, follow bool) (sftpAttrs, error) {
	var req []byte
	req = sftpPutU32(req, c.nextID())
	req = sftpPutStr(req, p)
	op := byte(sftpFXPLstat)
	if follow {
		op = sftpFXPStat
	}
	rt, body, err := c.rpc(op, req)
	if err != nil {
		return sftpAttrs{}, err
	}
	if rt == sftpFXPStatus {
		return sftpAttrs{}, parseSFTPStatus(body)
	}
	if rt != sftpFXPAttrs {
		return sftpAttrs{}, fmt.Errorf("unexpected stat response %d", rt)
	}
	_, rest, err := sftpGetU32(body)
	if err != nil {
		return sftpAttrs{}, err
	}
	a, _, err := sftpParseAttrs(rest)
	return a, err
}

func (c *sftpConn) Readlink(p string) string {
	var req []byte
	req = sftpPutU32(req, c.nextID())
	req = sftpPutStr(req, p)
	rt, body, err := c.rpc(sftpFXPReadlink, req)
	if err != nil || rt != sftpFXPName {
		return ""
	}
	_, rest, err := sftpGetU32(body)
	if err != nil {
		return ""
	}
	cnt, rest, err := sftpGetU32(rest)
	if err != nil || cnt == 0 {
		return ""
	}
	nm, _, _ := sftpGetStr(rest)
	return nm
}

func (c *sftpConn) CloseHandle(handle []byte) {
	var req []byte
	req = sftpPutU32(req, c.nextID())
	req = sftpPutBytes(req, handle)
	_, _, _ = c.rpc(sftpFXPClose, req)
}

func (c *sftpConn) ReadDir(dir string) ([]sftpEntry, error) {
	var req []byte
	req = sftpPutU32(req, c.nextID())
	req = sftpPutStr(req, dir)
	rt, body, err := c.rpc(sftpFXPOpendir, req)
	if err != nil {
		return nil, err
	}
	if rt == sftpFXPStatus {
		return nil, parseSFTPStatus(body)
	}
	if rt != sftpFXPHandle {
		return nil, fmt.Errorf("unexpected opendir response %d", rt)
	}
	_, rest, err := sftpGetU32(body)
	if err != nil {
		return nil, err
	}
	handle, _, err := sftpGetBytes(rest)
	if err != nil {
		return nil, err
	}
	handleCopy := append([]byte(nil), handle...)
	defer c.CloseHandle(handleCopy)

	var items []sftpEntry
	for len(items) < 2000 {
		var rreq []byte
		rreq = sftpPutU32(rreq, c.nextID())
		rreq = sftpPutBytes(rreq, handleCopy)
		t, rb, err := c.rpc(sftpFXPReaddir, rreq)
		if err != nil {
			return nil, err
		}
		if t == sftpFXPStatus {
			st := parseSFTPStatus(rb)
			if se, ok := st.(*sftpStatusErr); ok && se.Code == sftpFXEOF {
				break
			}
			return nil, st
		}
		if t != sftpFXPName {
			return nil, fmt.Errorf("unexpected readdir response %d", t)
		}
		_, rrest, err := sftpGetU32(rb)
		if err != nil {
			return nil, err
		}
		cnt, rrest, err := sftpGetU32(rrest)
		if err != nil {
			return nil, err
		}
		for i := uint32(0); i < cnt; i++ {
			var fname string
			fname, rrest, err = sftpGetStr(rrest)
			if err != nil {
				return nil, err
			}
			_, rrest, err = sftpGetStr(rrest) // longname
			if err != nil {
				return nil, err
			}
			var attr sftpAttrs
			attr, rrest, err = sftpParseAttrs(rrest)
			if err != nil {
				return nil, err
			}
			if fname == "." || fname == ".." {
				continue
			}
			ft := attr.Mode & 0o170000
			isLink := ft == 0o120000
			isDir := ft == 0o040000
			sz := int64(attr.Size)
			linkTarget := ""
			if isLink {
				full := path.Join(dir, fname)
				if st, serr := c.Stat(full, true); serr == nil {
					if st.Mode&0o170000 == 0o040000 {
						isDir = true
					} else {
						sz = int64(st.Size)
					}
				}
				linkTarget = c.Readlink(full)
			}
			typ := "file"
			if isDir {
				typ = "dir"
			}
			items = append(items, sftpEntry{
				Name:       fname,
				Type:       typ,
				Size:       sz,
				Mode:       fmt.Sprintf("%04o", attr.Mode&0o7777),
				Perm:       formatPosixPerm(attr.Mode),
				MTime:      int64(attr.MTime),
				UID:        attr.UID,
				GID:        attr.GID,
				IsLink:     isLink,
				LinkTarget: linkTarget,
			})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Type != items[j].Type {
			return items[i].Type == "dir"
		}
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})
	return items, nil
}

func (c *sftpConn) ReadFileTo(p string, w io.Writer, maxBytes int64) (int64, error) {
	var req []byte
	req = sftpPutU32(req, c.nextID())
	req = sftpPutStr(req, p)
	req = sftpPutU32(req, sftpFlagRead)
	req = sftpPutU32(req, 0) // attrs flags=0
	rt, body, err := c.rpc(sftpFXPOpen, req)
	if err != nil {
		return 0, err
	}
	if rt == sftpFXPStatus {
		return 0, parseSFTPStatus(body)
	}
	if rt != sftpFXPHandle {
		return 0, fmt.Errorf("unexpected open response %d", rt)
	}
	_, rest, err := sftpGetU32(body)
	if err != nil {
		return 0, err
	}
	handle, _, err := sftpGetBytes(rest)
	if err != nil {
		return 0, err
	}
	handleCopy := append([]byte(nil), handle...)
	defer c.CloseHandle(handleCopy)

	var off uint64
	var total int64
	for {
		var rreq []byte
		rreq = sftpPutU32(rreq, c.nextID())
		rreq = sftpPutBytes(rreq, handleCopy)
		rreq = sftpPutU64(rreq, off)
		rreq = sftpPutU32(rreq, sftpChunkSize)
		t, rb, err := c.rpc(sftpFXPRead, rreq)
		if err != nil {
			return total, err
		}
		if t == sftpFXPStatus {
			st := parseSFTPStatus(rb)
			if se, ok := st.(*sftpStatusErr); ok && se.Code == sftpFXEOF {
				return total, nil
			}
			return total, st
		}
		if t != sftpFXPData {
			return total, fmt.Errorf("unexpected read response %d", t)
		}
		_, rrest, err := sftpGetU32(rb)
		if err != nil {
			return total, err
		}
		chunk, _, err := sftpGetBytes(rrest)
		if err != nil {
			return total, err
		}
		if len(chunk) == 0 {
			return total, nil
		}
		if maxBytes > 0 && total+int64(len(chunk)) > maxBytes {
			return total, errors.New("file exceeds transfer size limit")
		}
		if _, werr := w.Write(chunk); werr != nil {
			return total, werr
		}
		off += uint64(len(chunk))
		total += int64(len(chunk))
	}
}

func (c *sftpConn) WriteFileFrom(p string, r io.Reader, maxBytes int64, perm uint32) (int64, error) {
	// Atomic write via sibling temp file, then rename into place
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	dir := path.Dir(p)
	base := path.Base(p)
	tmpPath := path.Join(dir, ".mcsftp."+hex.EncodeToString(rnd[:])+"."+base)

	openFile := func(target string) ([]byte, error) {
		var req []byte
		req = sftpPutU32(req, c.nextID())
		req = sftpPutStr(req, target)
		req = sftpPutU32(req, sftpFlagWrite|sftpFlagCreat|sftpFlagTrunc)
		if perm > 0 {
			req = sftpPutU32(req, sftpAttrPermissions)
			req = sftpPutU32(req, perm&0o7777)
		} else {
			req = sftpPutU32(req, 0)
		}
		rt, body, err := c.rpc(sftpFXPOpen, req)
		if err != nil {
			return nil, err
		}
		if rt == sftpFXPStatus {
			return nil, parseSFTPStatus(body)
		}
		if rt != sftpFXPHandle {
			return nil, fmt.Errorf("unexpected open-write response %d", rt)
		}
		_, rest, err := sftpGetU32(body)
		if err != nil {
			return nil, err
		}
		h, _, err := sftpGetBytes(rest)
		if err != nil {
			return nil, err
		}
		return append([]byte(nil), h...), nil
	}

	useTmp := true
	handle, err := openFile(tmpPath)
	if err != nil {
		useTmp = false
		handle, err = openFile(p)
		if err != nil {
			return 0, err
		}
	}

	buf := make([]byte, sftpChunkSize)
	var off uint64
	var total int64
	var writeErr error
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if maxBytes > 0 && total+int64(n) > maxBytes {
				writeErr = errors.New("upload exceeds maximum file size limit")
				break
			}
			var wreq []byte
			wreq = sftpPutU32(wreq, c.nextID())
			wreq = sftpPutBytes(wreq, handle)
			wreq = sftpPutU64(wreq, off)
			wreq = sftpPutBytes(wreq, buf[:n])
			rt, wb, err := c.rpc(sftpFXPWrite, wreq)
			if err != nil {
				writeErr = err
				break
			}
			if rt == sftpFXPStatus {
				if serr := parseSFTPStatus(wb); serr != nil {
					writeErr = serr
					break
				}
			}
			off += uint64(n)
			total += int64(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			writeErr = rerr
			break
		}
	}
	c.CloseHandle(handle)
	if writeErr != nil {
		if useTmp {
			_ = c.Remove(tmpPath)
		}
		return total, writeErr
	}
	if useTmp {
		if err := c.Rename(tmpPath, p); err != nil {
			// Standard SFTP v3 Rename fails when destination exists; remove & retry
			_ = c.Remove(p)
			if err2 := c.Rename(tmpPath, p); err2 != nil {
				_ = c.Remove(tmpPath)
				return total, err2
			}
		}
	}
	return total, nil
}

func (c *sftpConn) Mkdir(p string) error {
	var req []byte
	req = sftpPutU32(req, c.nextID())
	req = sftpPutStr(req, p)
	req = sftpPutU32(req, sftpAttrPermissions)
	req = sftpPutU32(req, 0o755)
	rt, body, err := c.rpc(sftpFXPMkdir, req)
	if err != nil {
		return err
	}
	if rt == sftpFXPStatus {
		return parseSFTPStatus(body)
	}
	return nil
}

func (c *sftpConn) MkdirAll(dir string) error {
	dir = cleanRemotePath(dir)
	if dir == "/" || dir == "." {
		return nil
	}
	if st, err := c.Stat(dir, true); err == nil && st.Mode&0o170000 == 0o040000 {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(dir, "/"), "/")
	cur := ""
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		cur += "/" + seg
		if st, err := c.Stat(cur, true); err == nil && st.Mode&0o170000 == 0o040000 {
			continue
		}
		if err := c.Mkdir(cur); err != nil {
			if st, serr := c.Stat(cur, true); serr == nil && st.Mode&0o170000 == 0o040000 {
				continue
			}
			return err
		}
	}
	return nil
}

func (c *sftpConn) Remove(p string) error {
	var req []byte
	req = sftpPutU32(req, c.nextID())
	req = sftpPutStr(req, p)
	rt, body, err := c.rpc(sftpFXPRemove, req)
	if err != nil {
		return err
	}
	if rt == sftpFXPStatus {
		return parseSFTPStatus(body)
	}
	return nil
}

func (c *sftpConn) Rmdir(p string) error {
	var req []byte
	req = sftpPutU32(req, c.nextID())
	req = sftpPutStr(req, p)
	rt, body, err := c.rpc(sftpFXPRmdir, req)
	if err != nil {
		return err
	}
	if rt == sftpFXPStatus {
		return parseSFTPStatus(body)
	}
	return nil
}

func (c *sftpConn) Rename(oldP, newP string) error {
	var req []byte
	req = sftpPutU32(req, c.nextID())
	req = sftpPutStr(req, oldP)
	req = sftpPutStr(req, newP)
	rt, body, err := c.rpc(sftpFXPRename, req)
	if err != nil {
		return err
	}
	if rt == sftpFXPStatus {
		return parseSFTPStatus(body)
	}
	return nil
}

func (c *sftpConn) Chmod(p string, mode uint32) error {
	var req []byte
	req = sftpPutU32(req, c.nextID())
	req = sftpPutStr(req, p)
	req = sftpPutU32(req, sftpAttrPermissions)
	req = sftpPutU32(req, mode&0o7777)
	rt, body, err := c.rpc(sftpFXPSetstat, req)
	if err != nil {
		return err
	}
	if rt == sftpFXPStatus {
		return parseSFTPStatus(body)
	}
	return nil
}

func formatPosixPerm(mode uint32) string {
	var b [10]byte
	switch mode & 0o170000 {
	case 0o040000:
		b[0] = 'd'
	case 0o120000:
		b[0] = 'l'
	default:
		b[0] = '-'
	}
	const rwx = "rwxrwxrwx"
	for i := 0; i < 9; i++ {
		if mode&(1<<uint(8-i)) != 0 {
			b[1+i] = rwx[i]
		} else {
			b[1+i] = '-'
		}
	}
	return string(b[:])
}

func formatGoFileMode(m os.FileMode) (string, string) {
	var b [10]byte
	switch {
	case m.IsDir():
		b[0] = 'd'
	case m&os.ModeSymlink != 0:
		b[0] = 'l'
	default:
		b[0] = '-'
	}
	p := uint32(m.Perm())
	const rwx = "rwxrwxrwx"
	for i := 0; i < 9; i++ {
		if p&(1<<uint(8-i)) != 0 {
			b[1+i] = rwx[i]
		} else {
			b[1+i] = '-'
		}
	}
	return fmt.Sprintf("%04o", p), string(b[:])
}

// ── Path Normalization & Safety Helpers ──────────────────────────────────────

func cleanRemotePath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "/root"
	}
	if strings.ContainsRune(s, 0) {
		return ""
	}
	s = strings.ReplaceAll(s, "\\", "/")
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return path.Clean(s)
}

func isProtectedRemotePath(p string) bool {
	cp := cleanRemotePath(p)
	switch cp {
	case "", "/", "/etc", "/root", "/usr", "/var", "/home", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/opt", "/tmp", "/proc", "/sys", "/dev", "/run":
		return true
	}
	return false
}

// ── Unified SFTP Target Resolution (Local | Managed Server | Custom Host) ────

type sftpCustomSpec struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	SSHProfileID int64  `json:"ssh_profile_id"`
	UseOutbound  bool   `json:"use_outbound"`
}

type resolvedSFTPTarget struct {
	IsLocal   bool
	Server    *db.Server
	SSHTarget sshclient.Target
	HasSSH    bool
	Label     string
	OnHostKey func(fp string)
}

func (h *Handler) resolveSFTPTarget(r *http.Request, target string, custom *sftpCustomSpec) (*resolvedSFTPTarget, int, string) {
	user := r.Header.Get("X-MC-User")
	if isRestrictedRole(user) {
		return nil, http.StatusForbidden, "admin privileges required for SFTP"
	}
	target = strings.TrimSpace(target)
	if target == "" || target == "local" {
		if h.tenantMode || strings.HasPrefix(user, "tenant:") {
			return nil, http.StatusForbidden, "tenants cannot access Master host filesystem"
		}
		return &resolvedSFTPTarget{IsLocal: true, Label: "Master (Local)"}, 0, ""
	}
	if target == "custom" {
		if custom == nil || strings.TrimSpace(custom.Host) == "" {
			return nil, http.StatusBadRequest, "custom host is required"
		}
		host := strings.TrimSpace(custom.Host)
		port := custom.Port
		if port <= 0 || port > 65535 {
			port = 22
		}
		uname := strings.TrimSpace(custom.Username)
		if uname == "" {
			uname = "root"
		}
		pass := custom.Password
		if custom.SSHProfileID > 0 {
			if prof, err := h.store.GetSSHProfileWithSecret(custom.SSHProfileID); err == nil {
				uname = prof.Username
				if prof.Port > 0 {
					port = prof.Port
				}
				pass = prof.Password
			}
		}
		if strings.TrimSpace(pass) == "" {
			if saved := h.findSavedTermCustomHost(host, port, uname); saved != nil {
				if saved.SSHProfileID > 0 {
					if prof, err := h.store.GetSSHProfileWithSecret(saved.SSHProfileID); err == nil && strings.TrimSpace(prof.Password) != "" {
						pass = prof.Password
						uname = prof.Username
						if port == 22 && prof.Port > 0 {
							port = prof.Port
						}
					}
				}
				if strings.TrimSpace(pass) == "" {
					pass = saved.Password
				}
			}
		}
		if strings.TrimSpace(pass) == "" {
			return nil, http.StatusBadRequest, "SSH password or saved credential is required for custom host"
		}
		if h.tenantMode || strings.HasPrefix(user, "tenant:") {
			if _, err := resolvePublic(host, 5*time.Second); err != nil {
				return nil, http.StatusForbidden, err.Error()
			}
		}
		px := ""
		if !h.tenantMode && custom.UseOutbound && isOutboundActive() {
			px = fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
		}
		addr := net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port))
		knownKey := h.termHostKeys()[addr]
		return &resolvedSFTPTarget{
			HasSSH: true,
			Label:  host,
			SSHTarget: sshclient.Target{
				Host:       host,
				Port:       port,
				User:       uname,
				Secret:     pass,
				AuthType:   "password",
				KnownKey:   knownKey,
				SocksProxy: px,
				PublicOnly: h.tenantMode || strings.HasPrefix(user, "tenant:"),
			},
			OnHostKey: func(fp string) {
				if knownKey == "" && fp != "" {
					h.setTermHostKey(addr, fp)
				}
			},
		}, 0, ""
	}
	sid, err := strconv.ParseInt(target, 10, 64)
	if err != nil || sid <= 0 {
		return nil, http.StatusBadRequest, "invalid target server"
	}
	srv, err := h.store.GetServerWithSecret(sid)
	if err != nil {
		return nil, http.StatusNotFound, "server not found"
	}
	if h.tenantMode || strings.HasPrefix(user, "tenant:") {
		if _, err := resolvePublic(srv.Host, 5*time.Second); err != nil {
			return nil, http.StatusForbidden, err.Error()
		}
	}
	t := h.targetOfSrv(srv)
	if h.tenantMode {
		t.SocksProxy = ""
	}
	return &resolvedSFTPTarget{
		Server:    srv,
		SSHTarget: t,
		HasSSH:    strings.TrimSpace(srv.Password) != "",
		Label:     srv.Name,
		OnHostKey: func(fp string) {
			if srv.HostKey == "" && fp != "" {
				_ = h.store.SetHostKey(srv.ID, fp)
			}
		},
	}, 0, ""
}

func (rt *resolvedSFTPTarget) dialSSH(ctx context.Context) (*ssh.Client, func(), error) {
	if !rt.HasSSH {
		return nil, nil, errors.New("SSH credentials not saved for this server (save SSH password once via Terminal Auth for full SFTP)")
	}
	cli, fp, err := sshclient.Dial(rt.SSHTarget, 12*time.Second)
	if err != nil {
		return nil, nil, err
	}
	if fp != "" && rt.OnHostKey != nil {
		rt.OnHostKey(fp)
	}
	stopCh := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = cli.Close()
		case <-stopCh:
		}
	}()
	cleanup := func() {
		close(stopCh)
		_ = cli.Close()
	}
	return cli, cleanup, nil
}

// sshStreamCmd runs a streaming SSH command with optional stdin and writes raw stdout directly to outW (no 256KB cap!).
func sshStreamCmd(cli *ssh.Client, cmd string, stdinR io.Reader, outW io.Writer) error {
	sess, err := cli.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	if stdinR != nil {
		sess.Stdin = stdinR
	}
	if outW != nil {
		sess.Stdout = outW
	}
	var errBuf strings.Builder
	sess.Stderr = &limitedErrWriter{sb: &errBuf, max: 4096}
	if err := sess.Run(cmd); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg != "" {
			return errors.New(msg)
		}
		return err
	}
	return nil
}

type limitedErrWriter struct {
	sb  *strings.Builder
	max int
}

func (w *limitedErrWriter) Write(p []byte) (int, error) {
	rem := w.max - w.sb.Len()
	if rem > 0 {
		if len(p) > rem {
			w.sb.Write(p[:rem])
		} else {
			w.sb.Write(p)
		}
	}
	return len(p), nil
}

// streamReadRemoteFile reads a remote file directly into w using SFTP v3 (fallback: streaming SSH cat).
func (h *Handler) streamReadRemoteFile(ctx context.Context, rt *resolvedSFTPTarget, remotePath string, w io.Writer, maxBytes int64) (int64, error) {
	cli, cleanup, err := rt.dialSSH(ctx)
	if err != nil {
		return 0, err
	}
	defer cleanup()
	if sc, serr := openSFTP(cli); serr == nil {
		defer sc.Close()
		return sc.ReadFileTo(remotePath, w, maxBytes)
	}
	cw := &countingLimitWriter{w: w, max: maxBytes}
	err = sshStreamCmd(cli, fmt.Sprintf("cat -- %s", sshclient.ShQuote(remotePath)), nil, cw)
	return cw.n, err
}

// streamWriteRemoteFile writes r directly to a remote file using SFTP v3 (fallback: streaming SSH cat > .tmp && mv).
func (h *Handler) streamWriteRemoteFile(ctx context.Context, rt *resolvedSFTPTarget, remotePath string, r io.Reader, maxBytes int64, perm uint32) (int64, error) {
	cli, cleanup, err := rt.dialSSH(ctx)
	if err != nil {
		return 0, err
	}
	defer cleanup()
	parent := path.Dir(remotePath)
	if sc, serr := openSFTP(cli); serr == nil {
		defer sc.Close()
		if err := sc.MkdirAll(parent); err != nil {
			return 0, err
		}
		return sc.WriteFileFrom(remotePath, r, maxBytes, perm)
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tmpPath := path.Join(parent, ".mcsftp."+hex.EncodeToString(rnd[:])+"."+path.Base(remotePath))
	cr := &countingLimitReader{r: r, max: maxBytes}
	cmd := fmt.Sprintf("mkdir -p -- %s && cat > %s && mv -f -- %s %s",
		sshclient.ShQuote(parent), sshclient.ShQuote(tmpPath), sshclient.ShQuote(tmpPath), sshclient.ShQuote(remotePath))
	err = sshStreamCmd(cli, cmd, cr, nil)
	if err != nil {
		_ = sshStreamCmd(cli, fmt.Sprintf("rm -f -- %s", sshclient.ShQuote(tmpPath)), nil, nil)
		return cr.n, err
	}
	return cr.n, nil
}

// streamTarRemoteDir streams a remote directory as .tar.gz directly into w (zero temp-file / zero RAM limit!).
func (h *Handler) streamTarRemoteDir(ctx context.Context, rt *resolvedSFTPTarget, remoteDir string, w io.Writer, maxBytes int64) (int64, error) {
	cli, cleanup, err := rt.dialSSH(ctx)
	if err != nil {
		return 0, err
	}
	defer cleanup()
	parent := path.Dir(remoteDir)
	base := path.Base(remoteDir)
	cw := &countingLimitWriter{w: w, max: maxBytes}
	cmd := fmt.Sprintf("tar -czf - -C %s -- %s", sshclient.ShQuote(parent), sshclient.ShQuote(base))
	err = sshStreamCmd(cli, cmd, nil, cw)
	return cw.n, err
}

// streamUntarRemoteDir streams a .tar.gz archive from r and extracts it on the remote host under destDir.
func (h *Handler) streamUntarRemoteDir(ctx context.Context, rt *resolvedSFTPTarget, destDir string, r io.Reader, maxBytes int64) (int64, error) {
	cli, cleanup, err := rt.dialSSH(ctx)
	if err != nil {
		return 0, err
	}
	defer cleanup()
	cr := &countingLimitReader{r: r, max: maxBytes}
	cmd := fmt.Sprintf("mkdir -p -- %s && tar -xzf - -C %s", sshclient.ShQuote(destDir), sshclient.ShQuote(destDir))
	err = sshStreamCmd(cli, cmd, cr, nil)
	return cr.n, err
}

type countingLimitWriter struct {
	w   io.Writer
	n   int64
	max int64
}

func (c *countingLimitWriter) Write(p []byte) (int, error) {
	if c.max > 0 && c.n+int64(len(p)) > c.max {
		return 0, errors.New("stream exceeds maximum allowed size")
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type countingLimitReader struct {
	r   io.Reader
	n   int64
	max int64
}

func (c *countingLimitReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n += int64(n)
		if c.max > 0 && c.n > c.max {
			return 0, errors.New("stream exceeds maximum allowed size")
		}
	}
	return n, err
}

func streamTarLocalDir(dirPath string, w io.Writer, maxBytes int64) (int64, error) {
	cw := &countingLimitWriter{w: w, max: maxBytes}
	gzw := gzip.NewWriter(cw)
	tw := tar.NewWriter(gzw)
	rootName := filepath.Base(dirPath)
	err := filepath.Walk(dirPath, func(p string, info os.FileInfo, werr error) error {
		if werr != nil {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		rel, rerr := filepath.Rel(dirPath, p)
		if rerr != nil {
			return nil
		}
		tarName := rootName
		if rel != "." {
			tarName = filepath.ToSlash(filepath.Join(rootName, rel))
		}
		hdr, herr := tar.FileInfoHeader(info, "")
		if herr != nil {
			return nil
		}
		hdr.Name = tarName
		if info.IsDir() && !strings.HasSuffix(hdr.Name, "/") {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			f, ferr := os.Open(p)
			if ferr != nil {
				return nil
			}
			_, cerr := io.Copy(tw, f)
			_ = f.Close()
			if cerr != nil {
				return cerr
			}
		}
		return nil
	})
	c1 := tw.Close()
	c2 := gzw.Close()
	if err != nil {
		return cw.n, err
	}
	if c1 != nil {
		return cw.n, c1
	}
	return cw.n, c2
}

func extractTarGzStreamSafe(r io.Reader, destParent string, maxBytes int64) error {
	if err := os.MkdirAll(destParent, 0o755); err != nil {
		return err
	}
	baseAbs, err := filepath.Abs(destParent)
	if err != nil {
		return err
	}
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	var total int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		cleanRel := filepath.Clean(strings.TrimLeft(filepath.ToSlash(hdr.Name), "/"))
		if cleanRel == "." || cleanRel == "" || strings.HasPrefix(cleanRel, "..") || strings.Contains(cleanRel, "../") {
			continue
		}
		target := filepath.Join(destParent, filepath.FromSlash(cleanRel))
		absT, aerr := filepath.Abs(target)
		if aerr != nil || (!strings.HasPrefix(absT, baseAbs+string(filepath.Separator)) && absT != baseAbs) {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			perm := os.FileMode(hdr.Mode) & 0o777
			if perm == 0 {
				perm = 0o644
			}
			f, ferr := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
			if ferr != nil {
				return ferr
			}
			n, cerr := io.Copy(f, io.LimitReader(tr, maxBytes-total+1))
			_ = f.Close()
			if cerr != nil {
				return cerr
			}
			total += n
			if total > maxBytes {
				return errors.New("extracted folder exceeds size limit")
			}
		}
	}
	return nil
}

// ── One-Time Download Tickets (for Telegram Mini App native downloadFile) ────

type sftpDLTicketEntry struct {
	handler  *Handler
	user     string
	target   string
	custom   *sftpCustomSpec
	filePath string
	isDir    bool
	expires  time.Time
}

var (
	sftpDLTicketMu sync.Mutex
	sftpDLTickets  = map[string]sftpDLTicketEntry{}
)

// HasSFTPDLTicket reports whether tok is a valid, unexpired SFTP download ticket owned by h.
func (h *Handler) HasSFTPDLTicket(tok string) bool {
	tok = strings.TrimSpace(tok)
	if h == nil || tok == "" {
		return false
	}
	now := time.Now()
	sftpDLTicketMu.Lock()
	ent, ok := sftpDLTickets[tok]
	sftpDLTicketMu.Unlock()
	return ok && ent.handler == h && !now.After(ent.expires)
}

func (h *Handler) handleSFTPDLTicket(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-MC-User")
	if isRestrictedRole(user) {
		fail(w, http.StatusForbidden, "admin privileges required")
		return
	}
	var req struct {
		Target string          `json:"target"`
		Custom *sftpCustomSpec `json:"custom"`
		Path   string          `json:"path"`
		IsDir  bool            `json:"is_dir"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	p := cleanRemotePath(req.Path)
	if p == "" {
		fail(w, http.StatusBadRequest, "path is required")
		return
	}
	if _, code, msg := h.resolveSFTPTarget(r, req.Target, req.Custom); code != 0 {
		fail(w, code, msg)
		return
	}
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		fail(w, http.StatusInternalServerError, "failed to mint download ticket")
		return
	}
	tok := hex.EncodeToString(b[:])
	now := time.Now()
	if h.lic != nil {
		if locked, lmsg := h.lic.IsLocked(); locked {
			fail(w, http.StatusLocked, lmsg)
			return
		}
	}
	sftpDLTicketMu.Lock()
	for k, v := range sftpDLTickets {
		if now.After(v.expires) {
			delete(sftpDLTickets, k)
		}
	}
	sftpDLTickets[tok] = sftpDLTicketEntry{
		handler:  h,
		user:     user,
		target:   req.Target,
		custom:   req.Custom,
		filePath: p,
		isDir:    req.IsDir,
		expires:  now.Add(45 * time.Second),
	}
	sftpDLTicketMu.Unlock()
	fname := path.Base(p)
	if req.IsDir {
		fname += ".tar.gz"
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ticket": tok, "filename": fname})
}

// ── HTTP Handler 1: Unified SFTP Directory & File Operations ─────────────────

func (h *Handler) handleSFTPOps(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target  string          `json:"target"` // "local" | "<server_id>" | "custom"
		Custom  *sftpCustomSpec `json:"custom"`
		Action  string          `json:"action"` // list | stat | read | write | mkdir | touch | rename | copy | chmod | delete | batch_delete | compress | extract
		Path    string          `json:"path"`
		Paths   []string        `json:"paths"`
		NewPath string          `json:"new_path"`
		Content string          `json:"content"`
		Mode    string          `json:"mode"` // octal e.g. "0755"
	}
	if !readJSON(w, r, &req) {
		return
	}
	rt, code, msg := h.resolveSFTPTarget(r, req.Target, req.Custom)
	if code != 0 {
		fail(w, code, msg)
		return
	}
	p := cleanRemotePath(req.Path)
	if p == "" {
		fail(w, http.StatusBadRequest, "invalid path")
		return
	}

	if rt.IsLocal {
		h.execLocalSFTPOp(w, req.Action, p, req.Paths, req.NewPath, req.Content, req.Mode)
		return
	}

	// Remote SSH / Native SFTP v3 path
	if rt.HasSSH {
		cli, cleanup, err := rt.dialSSH(r.Context())
		if err != nil {
			fail(w, http.StatusBadGateway, "SSH connect failed: "+err.Error())
			return
		}
		defer cleanup()

		switch req.Action {
		case "", "list":
			if sc, serr := openSFTP(cli); serr == nil {
				defer sc.Close()
				realP := p
				if rp, rerr := sc.Realpath(p); rerr == nil && rp != "" {
					realP = rp
				}
				items, lerr := sc.ReadDir(realP)
				if lerr != nil {
					fail(w, http.StatusBadRequest, lerr.Error())
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": realP, "protocol": "sftp", "items": items})
				return
			}
			// Fallback to streaming SSH list
			items, lerr := sshListDirFallback(cli, p)
			if lerr != nil {
				fail(w, http.StatusBadRequest, lerr.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p, "protocol": "ssh", "items": items})
			return

		case "stat":
			if sc, serr := openSFTP(cli); serr == nil {
				defer sc.Close()
				st, err := sc.Stat(p, false)
				if err != nil {
					fail(w, http.StatusNotFound, err.Error())
					return
				}
				typ := "file"
				if st.Mode&0o170000 == 0o040000 {
					typ = "dir"
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"ok": true, "path": p,
					"info": sftpEntry{
						Name: path.Base(p), Type: typ, Size: int64(st.Size),
						Mode: fmt.Sprintf("%04o", st.Mode&0o7777), Perm: formatPosixPerm(st.Mode),
						MTime: int64(st.MTime), UID: st.UID, GID: st.GID,
						IsLink: st.Mode&0o170000 == 0o120000,
					},
				})
				return
			}
			fail(w, http.StatusBadGateway, "SFTP subsystem unavailable")
			return

		case "read":
			var buf strings.Builder
			if sc, serr := openSFTP(cli); serr == nil {
				defer sc.Close()
				st, stErr := sc.Stat(p, true)
				if stErr == nil && st.Size > sftpMaxEditBytes {
					fail(w, http.StatusRequestEntityTooLarge, "file is larger than 512 KB editor limit — use Download instead")
					return
				}
				if _, err := sc.ReadFileTo(p, &buf, sftpMaxEditBytes); err != nil {
					fail(w, http.StatusBadRequest, err.Error())
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p, "content": buf.String()})
				return
			}
			cw := &countingLimitWriter{w: &buf, max: sftpMaxEditBytes}
			if err := sshStreamCmd(cli, fmt.Sprintf("head -c %d -- %s", sftpMaxEditBytes, sshclient.ShQuote(p)), nil, cw); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p, "content": buf.String()})
			return

		case "write":
			if len(req.Content) > sftpMaxEditBytes*2 {
				fail(w, http.StatusRequestEntityTooLarge, "editor content too large")
				return
			}
			if sc, serr := openSFTP(cli); serr == nil {
				defer sc.Close()
				perm := uint32(0o644)
				if st, err := sc.Stat(p, false); err == nil && st.Mode&0o7777 != 0 {
					perm = st.Mode & 0o7777
				}
				if _, err := sc.WriteFileFrom(p, strings.NewReader(req.Content), sftpMaxEditBytes*2, perm); err != nil {
					fail(w, http.StatusBadRequest, err.Error())
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Saved " + p})
				return
			}
			if err := sshStreamCmd(cli, fmt.Sprintf("cat > %s", sshclient.ShQuote(p)), strings.NewReader(req.Content), nil); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Saved " + p})
			return

		case "mkdir":
			if sc, serr := openSFTP(cli); serr == nil {
				defer sc.Close()
				if err := sc.MkdirAll(p); err != nil {
					fail(w, http.StatusBadRequest, err.Error())
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Created folder " + p})
				return
			}
			if err := sshStreamCmd(cli, fmt.Sprintf("mkdir -p -- %s", sshclient.ShQuote(p)), nil, nil); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Created folder " + p})
			return

		case "touch":
			if sc, serr := openSFTP(cli); serr == nil {
				defer sc.Close()
				if err := sc.MkdirAll(path.Dir(p)); err != nil {
					fail(w, http.StatusBadRequest, err.Error())
					return
				}
				if _, err := sc.WriteFileFrom(p, strings.NewReader(""), 1024, 0o644); err != nil {
					fail(w, http.StatusBadRequest, err.Error())
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Created file " + p})
				return
			}
			if err := sshStreamCmd(cli, fmt.Sprintf("mkdir -p -- %s && touch -- %s", sshclient.ShQuote(path.Dir(p)), sshclient.ShQuote(p)), nil, nil); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Created file " + p})
			return

		case "rename":
			np := cleanRemotePath(req.NewPath)
			if np == "" {
				fail(w, http.StatusBadRequest, "new_path is required")
				return
			}
			if sc, serr := openSFTP(cli); serr == nil {
				defer sc.Close()
				if err := sc.Rename(p, np); err != nil {
					fail(w, http.StatusBadRequest, err.Error())
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Renamed to " + np})
				return
			}
			if err := sshStreamCmd(cli, fmt.Sprintf("mv -- %s %s", sshclient.ShQuote(p), sshclient.ShQuote(np)), nil, nil); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Renamed to " + np})
			return

		case "copy":
			np := cleanRemotePath(req.NewPath)
			if np == "" {
				fail(w, http.StatusBadRequest, "new_path is required")
				return
			}
			if err := sshStreamCmd(cli, fmt.Sprintf("cp -a -- %s %s", sshclient.ShQuote(p), sshclient.ShQuote(np)), nil, nil); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Copied to " + np})
			return

		case "chmod":
			modeVal, perr := strconv.ParseUint(strings.TrimSpace(req.Mode), 8, 32)
			if perr != nil || modeVal > 0o7777 {
				fail(w, http.StatusBadRequest, "invalid octal mode (e.g. 0644 or 0755)")
				return
			}
			if sc, serr := openSFTP(cli); serr == nil {
				defer sc.Close()
				if err := sc.Chmod(p, uint32(modeVal)); err != nil {
					fail(w, http.StatusBadRequest, err.Error())
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": fmt.Sprintf("Permissions set to %04o", modeVal)})
				return
			}
			if err := sshStreamCmd(cli, fmt.Sprintf("chmod %04o -- %s", modeVal, sshclient.ShQuote(p)), nil, nil); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": fmt.Sprintf("Permissions set to %04o", modeVal)})
			return

		case "delete":
			if isProtectedRemotePath(p) {
				fail(w, http.StatusBadRequest, "refusing to delete protected system path")
				return
			}
			if err := sshStreamCmd(cli, fmt.Sprintf("rm -rf -- %s", sshclient.ShQuote(p)), nil, nil); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Deleted " + path.Base(p)})
			return

		case "batch_delete":
			if len(req.Paths) == 0 {
				fail(w, http.StatusBadRequest, "no paths provided")
				return
			}
			var qParts []string
			for _, raw := range req.Paths {
				cp := cleanRemotePath(raw)
				if cp == "" || isProtectedRemotePath(cp) {
					fail(w, http.StatusBadRequest, "refusing to delete protected path: "+raw)
					return
				}
				qParts = append(qParts, sshclient.ShQuote(cp))
			}
			if err := sshStreamCmd(cli, "rm -rf -- "+strings.Join(qParts, " "), nil, nil); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": fmt.Sprintf("Deleted %d item(s)", len(qParts))})
			return

		case "compress":
			parent := path.Dir(p)
			base := path.Base(p)
			outArc := cleanRemotePath(req.NewPath)
			if req.NewPath == "" || outArc == "" {
				outArc = path.Join(parent, base+".tar.gz")
			}
			if err := sshStreamCmd(cli, fmt.Sprintf("tar -czf %s -C %s -- %s", sshclient.ShQuote(outArc), sshclient.ShQuote(parent), sshclient.ShQuote(base)), nil, nil); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Created archive " + path.Base(outArc)})
			return

		case "extract":
			dest := cleanRemotePath(req.NewPath)
			if req.NewPath == "" || dest == "" {
				dest = path.Dir(p)
			}
			low := strings.ToLower(p)
			var cmd string
			if strings.HasSuffix(low, ".zip") {
				cmd = fmt.Sprintf("mkdir -p -- %s && unzip -o -- %s -d %s", sshclient.ShQuote(dest), sshclient.ShQuote(p), sshclient.ShQuote(dest))
			} else {
				cmd = fmt.Sprintf("mkdir -p -- %s && tar -xf %s -C %s", sshclient.ShQuote(dest), sshclient.ShQuote(p), sshclient.ShQuote(dest))
			}
			if err := sshStreamCmd(cli, cmd, nil, nil); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Extracted to " + dest})
			return

		default:
			fail(w, http.StatusBadRequest, "unsupported SFTP action")
			return
		}
	}

	// Peer-Agent-only fallback (no SSH password saved)
	if rt.Server != nil {
		h.execPeerAgentSFTPOp(w, rt.Server, req.Action, p, req.Paths, req.NewPath, req.Content, req.Mode)
		return
	}
	fail(w, http.StatusBadRequest, "SSH credentials not saved for this server")
}

func sshListDirFallback(cli *ssh.Client, p string) ([]sftpEntry, error) {
	var out strings.Builder
	cmd := fmt.Sprintf(`if [ ! -d %s ]; then echo "DIR_NOT_FOUND" >&2; exit 1; fi
find %s -mindepth 1 -maxdepth 1 -printf '%%y\t%%Y\t%%s\t%%m\t%%T@\t%%f\n' 2>/dev/null | head -n 1000`,
		sshclient.ShQuote(p), sshclient.ShQuote(p))
	if err := sshStreamCmd(cli, cmd, nil, &out); err != nil {
		return nil, err
	}
	return parseFindListOutput(out.String()), nil
}

func parseFindListOutput(raw string) []sftpEntry {
	items := []sftpEntry{}
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimRight(ln, "\r")
		if ln == "" {
			continue
		}
		parts := strings.SplitN(ln, "\t", 6)
		if len(parts) < 6 {
			continue
		}
		typ := "file"
		if parts[0] == "d" || parts[1] == "d" {
			typ = "dir"
		}
		sz, _ := strconv.ParseInt(parts[2], 10, 64)
		mtF, _ := strconv.ParseFloat(parts[4], 64)
		modeNum, _ := strconv.ParseUint(parts[3], 8, 32)
		pm := uint32(modeNum)
		if typ == "dir" {
			pm |= 0o040000
		} else if parts[0] == "l" {
			pm |= 0o120000
		} else {
			pm |= 0o100000
		}
		items = append(items, sftpEntry{
			Name:   parts[5],
			Type:   typ,
			Size:   sz,
			Mode:   fmt.Sprintf("%04o", modeNum),
			Perm:   formatPosixPerm(pm),
			MTime:  int64(mtF),
			IsLink: parts[0] == "l",
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Type != items[j].Type {
			return items[i].Type == "dir"
		}
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})
	return items
}

func (h *Handler) execPeerAgentSFTPOp(w http.ResponseWriter, srv *db.Server, action, p string, paths []string, newPath, content, mode string) {
	switch action {
	case "", "list":
		cmd := fmt.Sprintf(`if [ ! -d %s ]; then echo "DIR_NOT_FOUND" >&2; exit 1; fi
find %s -mindepth 1 -maxdepth 1 -printf '%%y\t%%Y\t%%s\t%%m\t%%T@\t%%f\n' 2>/dev/null | head -n 500`,
			sshclient.ShQuote(p), sshclient.ShQuote(p))
		res := h.runOnServer(srv, cmd, 15*time.Second)
		if res.Err != nil && strings.TrimSpace(res.Output) == "" {
			fail(w, http.StatusBadRequest, res.Err.Error())
			return
		}
		if strings.Contains(res.Output, "DIR_NOT_FOUND") {
			fail(w, http.StatusNotFound, "directory not found: "+p)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p, "protocol": "agent", "items": parseFindListOutput(res.Output)})
	case "read":
		cmd := fmt.Sprintf(`head -c 160000 -- %s 2>&1`, sshclient.ShQuote(p))
		res := h.runOnServer(srv, cmd, 15*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "path": p, "content": res.Output})
	case "write":
		// Chunked heredoc write safe for Agent 64KB request limit
		const chunk = 30 * 1024
		rawBytes := []byte(content)
		if r0 := h.runOnServer(srv, fmt.Sprintf("mkdir -p -- %s && : > %s", sshclient.ShQuote(path.Dir(p)), sshclient.ShQuote(p)), 10*time.Second); r0.Err != nil {
			fail(w, http.StatusBadGateway, r0.Err.Error())
			return
		}
		for off := 0; off < len(rawBytes); off += chunk {
			end := off + chunk
			if end > len(rawBytes) {
				end = len(rawBytes)
			}
			b64 := encodeStdBase64(rawBytes[off:end])
			cmd := fmt.Sprintf("base64 -d << 'MC_WR_EOF' >> %s\n%s\nMC_WR_EOF", sshclient.ShQuote(p), b64)
			if res := h.runOnServer(srv, cmd, 20*time.Second); res.Err != nil {
				fail(w, http.StatusBadGateway, res.Err.Error())
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Saved " + p})
	case "mkdir":
		res := h.runOnServer(srv, fmt.Sprintf("mkdir -p -- %s 2>&1", sshclient.ShQuote(p)), 15*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "message": "Created folder " + p})
	case "touch":
		res := h.runOnServer(srv, fmt.Sprintf("mkdir -p -- %s && touch -- %s 2>&1", sshclient.ShQuote(path.Dir(p)), sshclient.ShQuote(p)), 15*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "message": "Created file " + p})
	case "rename":
		np := cleanRemotePath(newPath)
		if np == "" {
			fail(w, http.StatusBadRequest, "new_path is required")
			return
		}
		res := h.runOnServer(srv, fmt.Sprintf("mv -- %s %s 2>&1", sshclient.ShQuote(p), sshclient.ShQuote(np)), 15*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "message": "Renamed to " + np})
	case "copy":
		np := cleanRemotePath(newPath)
		if np == "" {
			fail(w, http.StatusBadRequest, "new_path is required")
			return
		}
		res := h.runOnServer(srv, fmt.Sprintf("cp -a -- %s %s 2>&1", sshclient.ShQuote(p), sshclient.ShQuote(np)), 25*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "message": "Copied to " + np})
	case "chmod":
		modeVal, perr := strconv.ParseUint(strings.TrimSpace(mode), 8, 32)
		if perr != nil || modeVal > 0o7777 {
			fail(w, http.StatusBadRequest, "invalid octal mode")
			return
		}
		res := h.runOnServer(srv, fmt.Sprintf("chmod %04o -- %s 2>&1", modeVal, sshclient.ShQuote(p)), 15*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "message": fmt.Sprintf("Permissions set to %04o", modeVal)})
	case "delete":
		if isProtectedRemotePath(p) {
			fail(w, http.StatusBadRequest, "refusing to delete protected system path")
			return
		}
		res := h.runOnServer(srv, fmt.Sprintf("rm -rf -- %s 2>&1", sshclient.ShQuote(p)), 20*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "message": "Deleted " + path.Base(p)})
	case "batch_delete":
		var qParts []string
		for _, raw := range paths {
			cp := cleanRemotePath(raw)
			if cp == "" || isProtectedRemotePath(cp) {
				fail(w, http.StatusBadRequest, "refusing to delete protected path")
				return
			}
			qParts = append(qParts, sshclient.ShQuote(cp))
		}
		if len(qParts) == 0 {
			fail(w, http.StatusBadRequest, "no paths provided")
			return
		}
		res := h.runOnServer(srv, "rm -rf -- "+strings.Join(qParts, " "), 25*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "message": fmt.Sprintf("Deleted %d item(s)", len(qParts))})
	default:
		fail(w, http.StatusBadRequest, "save SSH credentials on this server for full SFTP operations")
	}
}

func (h *Handler) execLocalSFTPOp(w http.ResponseWriter, action, p string, paths []string, newPath, content, mode string) {
	lp := filepath.Clean(p)
	switch action {
	case "", "list":
		entries, err := os.ReadDir(lp)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		items := make([]sftpEntry, 0, len(entries))
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				continue
			}
			typ := "file"
			sz := info.Size()
			isLink := e.Type()&os.ModeSymlink != 0
			linkTarget := ""
			if e.IsDir() {
				typ = "dir"
			} else if isLink {
				full := filepath.Join(lp, e.Name())
				if st, serr := os.Stat(full); serr == nil {
					if st.IsDir() {
						typ = "dir"
					} else {
						sz = st.Size()
					}
				}
				linkTarget, _ = os.Readlink(full)
			}
			oct, perm := formatGoFileMode(info.Mode())
			items = append(items, sftpEntry{
				Name: e.Name(), Type: typ, Size: sz, Mode: oct, Perm: perm,
				MTime: info.ModTime().Unix(), IsLink: isLink, LinkTarget: linkTarget,
			})
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].Type != items[j].Type {
				return items[i].Type == "dir"
			}
			return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
		})
		if len(items) > 1000 {
			items = items[:1000]
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": lp, "protocol": "local", "items": items})
	case "stat":
		info, err := os.Lstat(lp)
		if err != nil {
			fail(w, http.StatusNotFound, err.Error())
			return
		}
		typ := "file"
		if info.IsDir() {
			typ = "dir"
		}
		oct, perm := formatGoFileMode(info.Mode())
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "path": lp,
			"info": sftpEntry{
				Name: filepath.Base(lp), Type: typ, Size: info.Size(),
				Mode: oct, Perm: perm, MTime: info.ModTime().Unix(),
				IsLink: info.Mode()&os.ModeSymlink != 0,
			},
		})
	case "read":
		info, err := os.Stat(lp)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if info.Size() > sftpMaxEditBytes {
			fail(w, http.StatusRequestEntityTooLarge, "file is larger than 512 KB editor limit — use Download instead")
			return
		}
		data, err := os.ReadFile(lp)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": lp, "content": string(data)})
	case "write":
		if err := os.MkdirAll(filepath.Dir(lp), 0o755); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		perm := os.FileMode(0o644)
		if info, err := os.Stat(lp); err == nil {
			perm = info.Mode().Perm()
		}
		if err := os.WriteFile(lp, []byte(content), perm); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Saved " + lp})
	case "mkdir":
		if err := os.MkdirAll(lp, 0o755); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Created folder " + lp})
	case "touch":
		if err := os.MkdirAll(filepath.Dir(lp), 0o755); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		f, err := os.OpenFile(lp, os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = f.Close()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Created file " + lp})
	case "rename":
		np := cleanRemotePath(newPath)
		if np == "" {
			fail(w, http.StatusBadRequest, "new_path is required")
			return
		}
		if err := os.Rename(lp, filepath.Clean(np)); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Renamed to " + np})
	case "copy":
		np := cleanRemotePath(newPath)
		if np == "" {
			fail(w, http.StatusBadRequest, "new_path is required")
			return
		}
		if err := copyLocalRecursive(lp, filepath.Clean(np)); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Copied to " + np})
	case "chmod":
		modeVal, perr := strconv.ParseUint(strings.TrimSpace(mode), 8, 32)
		if perr != nil || modeVal > 0o7777 {
			fail(w, http.StatusBadRequest, "invalid octal mode")
			return
		}
		if err := os.Chmod(lp, os.FileMode(modeVal)); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": fmt.Sprintf("Permissions set to %04o", modeVal)})
	case "delete":
		if isProtectedFMPath(lp) {
			fail(w, http.StatusBadRequest, "refusing to delete protected system path")
			return
		}
		if err := os.RemoveAll(lp); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Deleted " + filepath.Base(lp)})
	case "batch_delete":
		if len(paths) == 0 {
			fail(w, http.StatusBadRequest, "no paths provided")
			return
		}
		for _, raw := range paths {
			cp := filepath.Clean(cleanRemotePath(raw))
			if cp == "" || isProtectedFMPath(cp) {
				fail(w, http.StatusBadRequest, "refusing to delete protected path: "+raw)
				return
			}
			if err := os.RemoveAll(cp); err != nil {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": fmt.Sprintf("Deleted %d item(s)", len(paths))})
	case "compress":
		outArc := cleanRemotePath(newPath)
		if newPath == "" || outArc == "" {
			outArc = lp + ".tar.gz"
		}
		f, err := os.OpenFile(filepath.Clean(outArc), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, terr := streamTarLocalDir(lp, f, sftpMaxTransferBytes)
		_ = f.Close()
		if terr != nil {
			_ = os.Remove(filepath.Clean(outArc))
			fail(w, http.StatusInternalServerError, terr.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Created archive " + filepath.Base(outArc)})
	case "extract":
		dest := cleanRemotePath(newPath)
		if newPath == "" || dest == "" {
			dest = filepath.Dir(lp)
		}
		f, err := os.Open(lp)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		err = extractTarGzStreamSafe(f, filepath.Clean(dest), sftpMaxTransferBytes)
		_ = f.Close()
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Extracted to " + dest})
	default:
		fail(w, http.StatusBadRequest, "unsupported SFTP action")
	}
}

// ── HTTP Handler 2: Streaming Multipart SFTP Upload (Zero Full-File RAM Buffer) ─

func (h *Handler) handleSFTPUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, sftpMaxUploadBytes+(4<<20))
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		fail(w, http.StatusBadRequest, "failed to parse upload (max 256MB): "+err.Error())
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	target := strings.TrimSpace(r.FormValue("target"))
	var custom *sftpCustomSpec
	if target == "custom" {
		pInt, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("custom_port")))
		profID, _ := strconv.ParseInt(strings.TrimSpace(r.FormValue("custom_profile_id")), 10, 64)
		custom = &sftpCustomSpec{
			Host:         r.FormValue("custom_host"),
			Port:         pInt,
			Username:     r.FormValue("custom_username"),
			Password:     r.FormValue("custom_password"),
			SSHProfileID: profID,
			UseOutbound:  r.FormValue("custom_use_outbound") == "1" || r.FormValue("custom_use_outbound") == "true",
		}
	}
	rt, code, msg := h.resolveSFTPTarget(r, target, custom)
	if code != 0 {
		fail(w, code, msg)
		return
	}
	dir := cleanRemotePath(r.FormValue("path"))
	if dir == "" {
		dir = "/root"
	}
	files := r.MultipartForm.File["file"]
	relPaths := r.MultipartForm.Value["relpath"]
	emptyDirs := r.MultipartForm.Value["empty_dir"]
	if len(files) == 0 && len(emptyDirs) == 0 {
		fail(w, http.StatusBadRequest, "no file or folder provided")
		return
	}

	uploaded := make([]string, 0, len(files))
	var totalBytes int64

	if rt.IsLocal {
		lp := filepath.Clean(dir)
		if err := os.MkdirAll(lp, 0o755); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, ed := range emptyDirs {
			if rel := sanitizeUploadRelPath(ed); rel != "" {
				_ = os.MkdirAll(filepath.Join(lp, filepath.FromSlash(rel)), 0o755)
			}
		}
		for idx, fh := range files {
			rel := ""
			if idx < len(relPaths) {
				rel = sanitizeUploadRelPath(relPaths[idx])
			}
			if rel == "" {
				rel = sanitizeUploadRelPath(filepath.Base(fh.Filename))
			}
			if rel == "" {
				continue
			}
			src, err := fh.Open()
			if err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			dest := filepath.Join(lp, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				_ = src.Close()
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			tmpDest := dest + ".mcsftp.tmp"
			dst, err := os.OpenFile(tmpDest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				_ = src.Close()
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			n, cerr := io.Copy(dst, io.LimitReader(src, sftpMaxUploadBytes+1))
			_ = src.Close()
			_ = dst.Close()
			if cerr != nil || n > sftpMaxUploadBytes {
				_ = os.Remove(tmpDest)
				if n > sftpMaxUploadBytes {
					fail(w, http.StatusRequestEntityTooLarge, "file exceeds 256MB upload limit")
					return
				}
				fail(w, http.StatusInternalServerError, cerr.Error())
				return
			}
			if err := os.Rename(tmpDest, dest); err != nil {
				_ = os.Remove(tmpDest)
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			totalBytes += n
			uploaded = append(uploaded, rel)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "files": uploaded, "bytes": totalBytes,
			"message": fmt.Sprintf("Uploaded %d file(s) to %s", len(uploaded), lp),
		})
		return
	}

	// Remote SSH / Native SFTP streaming upload (reuses a single SSH+SFTP session for the entire batch!)
	if rt.HasSSH {
		cli, cleanup, err := rt.dialSSH(r.Context())
		if err != nil {
			fail(w, http.StatusBadGateway, "SSH connect failed: "+err.Error())
			return
		}
		defer cleanup()

		sc, scErr := openSFTP(cli)
		if sc != nil {
			defer sc.Close()
		}

		for _, ed := range emptyDirs {
			if rel := sanitizeUploadRelPath(ed); rel != "" {
				fullDir := path.Join(dir, rel)
				if sc != nil {
					_ = sc.MkdirAll(fullDir)
				} else {
					_ = sshStreamCmd(cli, fmt.Sprintf("mkdir -p -- %s", sshclient.ShQuote(fullDir)), nil, nil)
				}
			}
		}
		for idx, fh := range files {
			rel := ""
			if idx < len(relPaths) {
				rel = sanitizeUploadRelPath(relPaths[idx])
			}
			if rel == "" {
				rel = sanitizeUploadRelPath(filepath.Base(fh.Filename))
			}
			if rel == "" {
				continue
			}
			src, err := fh.Open()
			if err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			dest := path.Join(dir, rel)
			var n int64
			var werr error
			if sc != nil && scErr == nil {
				if err := sc.MkdirAll(path.Dir(dest)); err != nil {
					_ = src.Close()
					fail(w, http.StatusBadGateway, "mkdir failed for "+rel+": "+err.Error())
					return
				}
				n, werr = sc.WriteFileFrom(dest, src, sftpMaxUploadBytes, 0o644)
			} else {
				cr := &countingLimitReader{r: src, max: sftpMaxUploadBytes}
				werr = sshStreamCmd(cli, fmt.Sprintf("mkdir -p -- %s && cat > %s", sshclient.ShQuote(path.Dir(dest)), sshclient.ShQuote(dest)), cr, nil)
				n = cr.n
			}
			_ = src.Close()
			if werr != nil {
				fail(w, http.StatusBadGateway, "upload failed for "+rel+": "+werr.Error())
				return
			}
			totalBytes += n
			uploaded = append(uploaded, rel)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "files": uploaded, "bytes": totalBytes,
			"message": fmt.Sprintf("Uploaded %d file(s) to %s", len(uploaded), dir),
		})
		return
	}

	fail(w, http.StatusBadRequest, "SSH credentials not saved for this server (save SSH password once via Terminal Auth to upload files via SFTP)")
}

// ── HTTP Handler 3: Streaming SFTP Download (POST Bearer OR GET One-Time Ticket) ─

func (h *Handler) handleSFTPDownloadPost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target string          `json:"target"`
		Custom *sftpCustomSpec `json:"custom"`
		Path   string          `json:"path"`
		IsDir  bool            `json:"is_dir"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	rt, code, msg := h.resolveSFTPTarget(r, req.Target, req.Custom)
	if code != 0 {
		fail(w, code, msg)
		return
	}
	h.serveSFTPDownload(w, r, rt, req.Path, req.IsDir)
}

func (h *Handler) handleSFTPDownloadGet(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if tok == "" {
		fail(w, http.StatusUnauthorized, "missing download ticket")
		return
	}
	now := time.Now()
	if h.lic != nil {
		if locked, lmsg := h.lic.IsLocked(); locked {
			fail(w, http.StatusLocked, lmsg)
			return
		}
	}
	sftpDLTicketMu.Lock()
	ent, ok := sftpDLTickets[tok]
	if ok && ent.handler == h {
		delete(sftpDLTickets, tok)
	} else {
		ok = false
	}
	sftpDLTicketMu.Unlock()
	if !ok || now.After(ent.expires) {
		fail(w, http.StatusUnauthorized, "invalid or expired download ticket")
		return
	}
	r.Header.Set("X-MC-User", ent.user)
	rt, code, msg := h.resolveSFTPTarget(r, ent.target, ent.custom)
	if code != 0 {
		fail(w, code, msg)
		return
	}
	h.serveSFTPDownload(w, r, rt, ent.filePath, ent.isDir)
}

func (h *Handler) serveSFTPDownload(w http.ResponseWriter, r *http.Request, rt *resolvedSFTPTarget, rawPath string, wantDir bool) {
	p := cleanRemotePath(rawPath)
	if p == "" {
		fail(w, http.StatusBadRequest, "path is required")
		return
	}
	if wantDir && p == "/" {
		fail(w, http.StatusBadRequest, "cannot archive root filesystem")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if rt.IsLocal {
		lp := filepath.Clean(p)
		info, err := os.Stat(lp)
		if err != nil {
			fail(w, http.StatusNotFound, "path not found")
			return
		}
		if info.IsDir() || wantDir {
			if !info.IsDir() || lp == "/" {
				fail(w, http.StatusBadRequest, "invalid directory path")
				return
			}
			fname := filepath.Base(lp) + ".tar.gz"
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": fname}))
			_, _ = streamTarLocalDir(lp, w, sftpMaxDownloadBytes)
			return
		}
		if info.Size() > sftpMaxDownloadBytes {
			fail(w, http.StatusRequestEntityTooLarge, "file exceeds 256MB web download limit")
			return
		}
		f, err := os.Open(lp)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer f.Close()
		fname := filepath.Base(lp)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": fname}))
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
		_, _ = io.Copy(w, f)
		return
	}

	if !rt.HasSSH {
		fail(w, http.StatusBadRequest, "SSH credentials not saved for this server (save SSH password once via Terminal Auth for SFTP download)")
		return
	}
	cli, cleanup, err := rt.dialSSH(r.Context())
	if err != nil {
		fail(w, http.StatusBadGateway, "SSH connect failed: "+err.Error())
		return
	}
	defer cleanup()

	if wantDir {
		fname := path.Base(p) + ".tar.gz"
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": fname}))
		cw := &countingLimitWriter{w: w, max: sftpMaxDownloadBytes}
		cmd := fmt.Sprintf("tar -czf - -C %s -- %s", sshclient.ShQuote(path.Dir(p)), sshclient.ShQuote(path.Base(p)))
		_ = sshStreamCmd(cli, cmd, nil, cw)
		return
	}

	if sc, serr := openSFTP(cli); serr == nil {
		defer sc.Close()
		st, stErr := sc.Stat(p, true)
		if stErr != nil {
			fail(w, http.StatusNotFound, stErr.Error())
			return
		}
		if st.Mode&0o170000 == 0o040000 {
			fname := path.Base(p) + ".tar.gz"
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": fname}))
			cw := &countingLimitWriter{w: w, max: sftpMaxDownloadBytes}
			cmd := fmt.Sprintf("tar -czf - -C %s -- %s", sshclient.ShQuote(path.Dir(p)), sshclient.ShQuote(path.Base(p)))
			_ = sshStreamCmd(cli, cmd, nil, cw)
			return
		}
		if int64(st.Size) > sftpMaxDownloadBytes {
			fail(w, http.StatusRequestEntityTooLarge, "file exceeds 256MB download limit")
			return
		}
		fname := path.Base(p)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": fname}))
		w.Header().Set("Content-Length", strconv.FormatUint(st.Size, 10))
		_, _ = sc.ReadFileTo(p, w, sftpMaxDownloadBytes)
		return
	}

	// Streaming SSH fallback
	fname := path.Base(p)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": fname}))
	cw := &countingLimitWriter{w: w, max: sftpMaxDownloadBytes}
	_ = sshStreamCmd(cli, fmt.Sprintf("cat -- %s", sshclient.ShQuote(p)), nil, cw)
}

// ── HTTP Handler 4: Streaming Server-to-Server Copy / Move (Batch Supported) ─

func (h *Handler) handleSFTPTransfer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SrcTarget string          `json:"src_target"` // "local" | "<id>" | "custom"
		SrcCustom *sftpCustomSpec `json:"src_custom"`
		SrcPath   string          `json:"src_path"`
		SrcPaths  []string        `json:"src_paths"`
		DstTarget string          `json:"dst_target"` // "local" | "<id>" | "custom"
		DstCustom *sftpCustomSpec `json:"dst_custom"`
		DstDir    string          `json:"dst_dir"`  // destination directory (for single or batch)
		DstPath   string          `json:"dst_path"` // optional explicit destination file path (single)
		Move      bool            `json:"move"`     // delete source after successful transfer
	}
	if !readJSON(w, r, &req) {
		return
	}
	srcRT, code, msg := h.resolveSFTPTarget(r, req.SrcTarget, req.SrcCustom)
	if code != 0 {
		fail(w, code, "source: "+msg)
		return
	}
	dstRT, code, msg := h.resolveSFTPTarget(r, req.DstTarget, req.DstCustom)
	if code != 0 {
		fail(w, code, "destination: "+msg)
		return
	}

	items := req.SrcPaths
	if len(items) == 0 && strings.TrimSpace(req.SrcPath) != "" {
		items = []string{req.SrcPath}
	}
	if len(items) == 0 {
		fail(w, http.StatusBadRequest, "source path is required")
		return
	}

	var totalBytes int64
	transferred := make([]string, 0, len(items))

	for _, rawSrc := range items {
		sp := cleanRemotePath(rawSrc)
		if sp == "" || sp == "/" {
			fail(w, http.StatusBadRequest, "invalid source path: "+rawSrc)
			return
		}
		var dp string
		if len(items) == 1 && strings.TrimSpace(req.DstPath) != "" {
			if strings.HasSuffix(strings.TrimSpace(req.DstPath), "/") {
				dp = path.Join(cleanRemotePath(req.DstPath), path.Base(sp))
			} else {
				dp = cleanRemotePath(req.DstPath)
			}
		} else {
			dd := cleanRemotePath(req.DstDir)
			if dd == "" {
				fail(w, http.StatusBadRequest, "destination directory is required")
				return
			}
			dp = path.Join(dd, path.Base(sp))
		}
		if dp == "" || isProtectedRemotePath(dp) {
			fail(w, http.StatusBadRequest, "invalid or protected destination path: "+dp)
			return
		}
		sameEndpoint := (req.SrcTarget == req.DstTarget && req.SrcTarget != "custom") ||
			(!srcRT.IsLocal && !dstRT.IsLocal && strings.EqualFold(srcRT.SSHTarget.Host, dstRT.SSHTarget.Host) && srcRT.SSHTarget.Port == dstRT.SSHTarget.Port)
		if sameEndpoint && (sp == dp || strings.HasPrefix(dp, sp+"/")) {
			fail(w, http.StatusBadRequest, "source and destination cannot be identical or nested")
			return
		}

		n, err := h.transferOneItem(r.Context(), srcRT, sp, dstRT, dp, req.Move)
		if err != nil {
			fail(w, http.StatusBadGateway, fmt.Sprintf("transfer failed for %s: %v", path.Base(sp), err))
			return
		}
		totalBytes += n
		transferred = append(transferred, path.Base(sp))
	}

	verb := "Copied"
	if req.Move {
		verb = "Moved"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"items":   transferred,
		"bytes":   totalBytes,
		"message": fmt.Sprintf("%s %d item(s) (%s) %s -> %s", verb, len(transferred), fmtTunBytes(uint64(totalBytes)), srcRT.Label, dstRT.Label),
	})
}

func (h *Handler) transferOneItem(ctx context.Context, srcRT *resolvedSFTPTarget, sp string, dstRT *resolvedSFTPTarget, dp string, move bool) (int64, error) {
	// Detect if source is a directory
	isDir := false
	if srcRT.IsLocal {
		info, err := os.Stat(filepath.Clean(sp))
		if err != nil {
			return 0, err
		}
		isDir = info.IsDir()
	} else {
		cli, cleanup, err := srcRT.dialSSH(ctx)
		if err != nil {
			return 0, err
		}
		if sc, serr := openSFTP(cli); serr == nil {
			st, stErr := sc.Stat(sp, true)
			sc.Close()
			cleanup()
			if stErr != nil {
				return 0, stErr
			}
			isDir = st.Mode&0o170000 == 0o040000
		} else {
			var out strings.Builder
			err2 := sshStreamCmd(cli, fmt.Sprintf("if [ -d %s ]; then echo D; elif [ -f %s ]; then echo F; else echo N; fi", sshclient.ShQuote(sp), sshclient.ShQuote(sp)), nil, &out)
			cleanup()
			if err2 != nil {
				return 0, err2
			}
			switch strings.TrimSpace(out.String()) {
			case "D":
				isDir = true
			case "F":
				isDir = false
			default:
				return 0, errors.New("source path not found")
			}
		}
	}

	// Fast path: local -> local
	if srcRT.IsLocal && dstRT.IsLocal {
		lpSrc := filepath.Clean(sp)
		lpDst := filepath.Clean(dp)
		if isDir && (lpDst == lpSrc || strings.HasPrefix(lpDst, lpSrc+string(filepath.Separator))) {
			return 0, errors.New("cannot copy a folder into itself")
		}
		if move {
			if err := os.MkdirAll(filepath.Dir(lpDst), 0o755); err != nil {
				return 0, err
			}
			if err := os.Rename(lpSrc, lpDst); err == nil {
				return 0, nil
			}
		}
		if err := copyLocalRecursive(lpSrc, lpDst); err != nil {
			return 0, err
		}
		if move && !isProtectedFMPath(lpSrc) {
			_ = os.RemoveAll(lpSrc)
		}
		return 0, nil
	}

	// Fast path: same remote server move (atomic rename, avoids tar-pipe + rm -rf data loss on renamed dirs!)
	if move && !srcRT.IsLocal && !dstRT.IsLocal && strings.EqualFold(srcRT.SSHTarget.Host, dstRT.SSHTarget.Host) && srcRT.SSHTarget.Port == dstRT.SSHTarget.Port {
		if isDir && (dp == sp || strings.HasPrefix(dp, sp+"/")) {
			return 0, errors.New("cannot move a folder into itself")
		}
		if cli, cleanup, err := srcRT.dialSSH(ctx); err == nil {
			defer cleanup()
			mvCmd := fmt.Sprintf("mkdir -p -- %s && mv -f -- %s %s", sshclient.ShQuote(path.Dir(dp)), sshclient.ShQuote(sp), sshclient.ShQuote(dp))
			if err := sshStreamCmd(cli, mvCmd, nil, nil); err != nil {
				return 0, err
			}
			return 0, nil
		}
	}

	// Streaming io.Pipe transfer between Source and Destination (zero full-file RAM buffering!)
	pr, pw := io.Pipe()
	var srcBytes int64
	srcErrCh := make(chan error, 1)

	go func() {
		var n int64
		var err error
		if srcRT.IsLocal {
			if isDir {
				n, err = streamTarLocalDir(filepath.Clean(sp), pw, sftpMaxTransferBytes)
			} else {
				f, ferr := os.Open(filepath.Clean(sp))
				if ferr != nil {
					err = ferr
				} else {
					n, err = io.Copy(pw, io.LimitReader(f, sftpMaxTransferBytes+1))
					_ = f.Close()
					if err == nil && n > sftpMaxTransferBytes {
						err = errors.New("source file exceeds 256MB transfer limit")
					}
				}
			}
		} else {
			if isDir {
				n, err = h.streamTarRemoteDir(ctx, srcRT, sp, pw, sftpMaxTransferBytes)
			} else {
				n, err = h.streamReadRemoteFile(ctx, srcRT, sp, pw, sftpMaxTransferBytes)
			}
		}
		srcBytes = n
		if err != nil {
			_ = pw.CloseWithError(err)
		} else {
			_ = pw.Close()
		}
		srcErrCh <- err
	}()

	var dstErr error
	if dstRT.IsLocal {
		if isDir {
			dstErr = extractTarGzStreamSafe(pr, filepath.Dir(filepath.Clean(dp)), sftpMaxTransferBytes)
		} else {
			lpDst := filepath.Clean(dp)
			if err := os.MkdirAll(filepath.Dir(lpDst), 0o755); err != nil {
				dstErr = err
			} else {
				tmp := lpDst + ".mcsftp.tmp"
				f, ferr := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
				if ferr != nil {
					dstErr = ferr
				} else {
					_, cerr := io.Copy(f, pr)
					_ = f.Close()
					if cerr != nil {
						_ = os.Remove(tmp)
						dstErr = cerr
					} else if rerr := os.Rename(tmp, lpDst); rerr != nil {
						_ = os.Remove(tmp)
						dstErr = rerr
					}
				}
			}
		}
	} else {
		if isDir {
			_, dstErr = h.streamUntarRemoteDir(ctx, dstRT, path.Dir(dp), pr, sftpMaxTransferBytes)
		} else {
			_, dstErr = h.streamWriteRemoteFile(ctx, dstRT, dp, pr, sftpMaxTransferBytes, 0o644)
		}
	}
	_ = pr.Close()
	srcErr := <-srcErrCh
	if dstErr != nil {
		return srcBytes, dstErr
	}
	if srcErr != nil {
		return srcBytes, srcErr
	}

	if move && !isProtectedRemotePath(sp) {
		if srcRT.IsLocal {
			_ = os.RemoveAll(filepath.Clean(sp))
		} else if cli, cleanup, err := srcRT.dialSSH(ctx); err == nil {
			_ = sshStreamCmd(cli, fmt.Sprintf("rm -rf -- %s", sshclient.ShQuote(sp)), nil, nil)
			cleanup()
		}
	}
	return srcBytes, nil
}

func encodeStdBase64(b []byte) string {
	const tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	out := make([]byte, 0, ((len(b)+2)/3)*4)
	for i := 0; i < len(b); i += 3 {
		rem := len(b) - i
		var v uint32
		v |= uint32(b[i]) << 16
		if rem > 1 {
			v |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			v |= uint32(b[i+2])
		}
		out = append(out, tbl[(v>>18)&63], tbl[(v>>12)&63])
		if rem > 1 {
			out = append(out, tbl[(v>>6)&63])
		} else {
			out = append(out, '=')
		}
		if rem > 2 {
			out = append(out, tbl[v&63])
		} else {
			out = append(out, '=')
		}
	}
	return string(out)
}
