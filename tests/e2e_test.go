package e2e_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func proxyBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("UI_SOCKS5_BIN"); p != "" {
		return p
	}
	p := filepath.Join("..", "build", "ui-socks5")
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("ui-socks5 binary not found at %s (set UI_SOCKS5_BIN)", p)
	}
	return p
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func startProxyHost(t *testing.T, host string, extraArgs ...string) (addr string, stop func()) {
	t.Helper()
	port := freeTCPPort(t)
	addr = net.JoinHostPort(host, fmt.Sprintf("%d", port))
	args := append([]string{"-l", host, "-p", fmt.Sprintf("%d", port), "-t", "2", "--log-level", "warn"}, extraArgs...)
	cmd := exec.Command(proxyBinary(t), args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start ui-socks5: %v", err)
	}

	dialHost := host
	if host == "::" {
		dialHost = "127.0.0.1"
	} else if host == "0.0.0.0" {
		dialHost = "127.0.0.1"
	}
	dialAddr := net.JoinHostPort(dialHost, fmt.Sprintf("%d", port))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", dialAddr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
		t.Fatalf("ui-socks5 exited early: %s", stderr.String())
	}

	stop = func() {
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}
	t.Cleanup(stop)
	return fmt.Sprintf("%d", port), stop
}

func startProxy(t *testing.T, extraArgs ...string) (addr string, stop func()) {
	t.Helper()
	portStr, stop := startProxyHost(t, "127.0.0.1", extraArgs...)
	return "127.0.0.1:" + portStr, stop
}

func startTCPEcho(t *testing.T, network string) (addr string, closeFn func()) {
	t.Helper()
	var (
		ln  net.Listener
		err error
	)
	if network == "tcp6" {
		ln, err = net.Listen(network, "[::1]:0")
	} else {
		ln, err = net.Listen(network, "127.0.0.1:0")
	}
	if err != nil {
		t.Skipf("cannot listen on %s: %v", network, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), func() { ln.Close() }
}

func socks5Greet(t *testing.T, conn net.Conn, methods ...byte) byte {
	t.Helper()
	req := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		t.Fatalf("read greeting resp: %v", err)
	}
	if resp[0] != 0x05 {
		t.Fatalf("unexpected SOCKS version: 0x%02x", resp[0])
	}
	return resp[1]
}

func socks5AuthUserPass(t *testing.T, conn net.Conn, user, pass string) byte {
	t.Helper()
	buf := make([]byte, 0, 3+len(user)+len(pass))
	buf = append(buf, 0x01, byte(len(user)))
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, pass...)
	if _, err := conn.Write(buf); err != nil {
		t.Fatalf("write auth req: %v", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		t.Fatalf("read auth resp: %v", err)
	}
	if resp[0] != 0x01 {
		t.Fatalf("unexpected auth version: 0x%02x", resp[0])
	}
	return resp[1]
}

func readSocks5Reply(t *testing.T, conn net.Conn) (rep byte, bndAddr string, bndPort uint16) {
	t.Helper()
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read reply header: %v", err)
	}
	if hdr[0] != 0x05 {
		t.Fatalf("unexpected reply version: 0x%02x", hdr[0])
	}
	rep = hdr[1]
	switch hdr[3] {
	case 0x01:
		var ip4 [4]byte
		if _, err := io.ReadFull(conn, ip4[:]); err != nil {
			t.Fatalf("read ipv4 bnd: %v", err)
		}
		bndAddr = net.IP(ip4[:]).String()
	case 0x04:
		var ip6 [16]byte
		if _, err := io.ReadFull(conn, ip6[:]); err != nil {
			t.Fatalf("read ipv6 bnd: %v", err)
		}
		bndAddr = net.IP(ip6[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			t.Fatalf("read domain len: %v", err)
		}
		d := make([]byte, l[0])
		if _, err := io.ReadFull(conn, d); err != nil {
			t.Fatalf("read domain: %v", err)
		}
		bndAddr = string(d)
	default:
		t.Fatalf("unexpected reply atyp: 0x%02x", hdr[3])
	}
	var pb [2]byte
	if _, err := io.ReadFull(conn, pb[:]); err != nil {
		t.Fatalf("read bnd port: %v", err)
	}
	bndPort = binary.BigEndian.Uint16(pb[:])
	return rep, bndAddr, bndPort
}

func sendSocks5ReqIPv4(t *testing.T, conn net.Conn, cmd byte, ip net.IP, port uint16) {
	t.Helper()
	ip4 := ip.To4()
	if ip4 == nil {
		t.Fatalf("not ipv4: %v", ip)
	}
	req := make([]byte, 10)
	req[0], req[1], req[2], req[3] = 0x05, cmd, 0x00, 0x01
	copy(req[4:8], ip4)
	binary.BigEndian.PutUint16(req[8:10], port)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write ipv4 req: %v", err)
	}
}

func sendSocks5ReqIPv6(t *testing.T, conn net.Conn, cmd byte, ip net.IP, port uint16) {
	t.Helper()
	ip6 := ip.To16()
	req := make([]byte, 22)
	req[0], req[1], req[2], req[3] = 0x05, cmd, 0x00, 0x04
	copy(req[4:20], ip6)
	binary.BigEndian.PutUint16(req[20:22], port)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write ipv6 req: %v", err)
	}
}

func sendSocks5ReqDomain(t *testing.T, conn net.Conn, cmd byte, host string, port uint16) {
	t.Helper()
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, cmd, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], port)
	req = append(req, pb[:]...)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write domain req: %v", err)
	}
}

func dialProxy(t *testing.T, proxyAddr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

func TestNoAuthAndUnsupportedMethod(t *testing.T) {
	proxyAddr, _ := startProxy(t)

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	if m := socks5Greet(t, c, 0x00); m != 0x00 {
		t.Fatalf("expected NO_AUTH (0x00), got 0x%02x", m)
	}

	c2 := dialProxy(t, proxyAddr)
	defer c2.Close()
	if m := socks5Greet(t, c2, 0x01, 0x02); m != 0xFF {
		t.Fatalf("expected NO ACCEPTABLE METHODS (0xFF), got 0x%02x", m)
	}
}

func TestUserPassAuth(t *testing.T) {
	proxyAddr, _ := startProxy(t, "-u", "alice:s3cr3t", "-u", "bob:p@ss")
	echoAddr, _ := startTCPEcho(t, "tcp4")
	_, portStr, _ := net.SplitHostPort(echoAddr)
	var echoPort uint16
	fmt.Sscanf(portStr, "%d", &echoPort)

	// 1. Valid auth + CONNECT
	c := dialProxy(t, proxyAddr)
	defer c.Close()
	if m := socks5Greet(t, c, 0x00, 0x02); m != 0x02 {
		t.Fatalf("expected USERPASS (0x02), got 0x%02x", m)
	}
	if st := socks5AuthUserPass(t, c, "alice", "s3cr3t"); st != 0x00 {
		t.Fatalf("expected auth ok (0x00), got 0x%02x", st)
	}
	sendSocks5ReqIPv4(t, c, 0x01, net.ParseIP("127.0.0.1"), echoPort)
	if rep, _, _ := readSocks5Reply(t, c); rep != 0x00 {
		t.Fatalf("expected REP OK, got 0x%02x", rep)
	}
	msg := []byte("hello auth")
	_, _ = c.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: got=%q err=%v", got, err)
	}

	// 2. Wrong password
	c2 := dialProxy(t, proxyAddr)
	defer c2.Close()
	if m := socks5Greet(t, c2, 0x02); m != 0x02 {
		t.Fatalf("expected USERPASS, got 0x%02x", m)
	}
	if st := socks5AuthUserPass(t, c2, "alice", "wrong"); st == 0x00 {
		t.Fatalf("expected auth failure for wrong password")
	}

	// 3. Only NO_AUTH offered when auth required
	c3 := dialProxy(t, proxyAddr)
	defer c3.Close()
	if m := socks5Greet(t, c3, 0x00); m != 0xFF {
		t.Fatalf("expected 0xFF when NO_AUTH not allowed, got 0x%02x", m)
	}
}

func TestConnectIPv4IPv6DomainAndLargePayload(t *testing.T) {
	proxyAddr, _ := startProxy(t)
	echo4Addr, _ := startTCPEcho(t, "tcp4")
	_, port4Str, _ := net.SplitHostPort(echo4Addr)
	var port4 uint16
	fmt.Sscanf(port4Str, "%d", &port4)

	// IPv4 + 1 MiB random payload SHA-256 verification
	t.Run("IPv4_1MiB", func(t *testing.T) {
		c := dialProxy(t, proxyAddr)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if m := socks5Greet(t, c, 0x00); m != 0x00 {
			t.Fatalf("greet failed: 0x%02x", m)
		}
		sendSocks5ReqIPv4(t, c, 0x01, net.ParseIP("127.0.0.1"), port4)
		if rep, _, _ := readSocks5Reply(t, c); rep != 0x00 {
			t.Fatalf("CONNECT ipv4 failed: 0x%02x", rep)
		}

		payload := make([]byte, 1<<20)
		_, _ = rand.Read(payload)
		wantSum := sha256.Sum256(payload)

		errCh := make(chan error, 1)
		go func() {
			_, err := c.Write(payload)
			errCh <- err
		}()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("read echoed 1MiB: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("write 1MiB: %v", err)
		}
		if gotSum := sha256.Sum256(got); gotSum != wantSum {
			t.Fatalf("1MiB SHA-256 mismatch")
		}
	})

	// Domain (localhost)
	t.Run("Domain_localhost", func(t *testing.T) {
		c := dialProxy(t, proxyAddr)
		defer c.Close()
		if m := socks5Greet(t, c, 0x00); m != 0x00 {
			t.Fatalf("greet failed: 0x%02x", m)
		}
		sendSocks5ReqDomain(t, c, 0x01, "localhost", port4)
		if rep, _, _ := readSocks5Reply(t, c); rep != 0x00 {
			t.Fatalf("CONNECT localhost failed: 0x%02x", rep)
		}
		msg := []byte("domain-ok")
		_, _ = c.Write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("domain echo mismatch: got=%q err=%v", got, err)
		}
	})

	// IPv6 ([::1])
	t.Run("IPv6_loopback", func(t *testing.T) {
		echo6Addr, _ := startTCPEcho(t, "tcp6")
		_, port6Str, _ := net.SplitHostPort(echo6Addr)
		var port6 uint16
		fmt.Sscanf(port6Str, "%d", &port6)

		c := dialProxy(t, proxyAddr)
		defer c.Close()
		if m := socks5Greet(t, c, 0x00); m != 0x00 {
			t.Fatalf("greet failed: 0x%02x", m)
		}
		sendSocks5ReqIPv6(t, c, 0x01, net.ParseIP("::1"), port6)
		if rep, _, _ := readSocks5Reply(t, c); rep != 0x00 {
			t.Fatalf("CONNECT [::1] failed: 0x%02x", rep)
		}
		msg := []byte("ipv6-ok")
		_, _ = c.Write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("ipv6 echo mismatch: got=%q err=%v", got, err)
		}
	})
}

func TestConnectHalfClose(t *testing.T) {
	proxyAddr, _ := startProxy(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		data, _ := io.ReadAll(c) // wait for client SHUT_WR EOF
		_, _ = c.Write(append([]byte("ECHO:"), data...))
	}()

	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	c := dialProxy(t, proxyAddr)
	defer c.Close()
	if m := socks5Greet(t, c, 0x00); m != 0x00 {
		t.Fatalf("greet failed: 0x%02x", m)
	}
	sendSocks5ReqIPv4(t, c, 0x01, net.ParseIP("127.0.0.1"), port)
	if rep, _, _ := readSocks5Reply(t, c); rep != 0x00 {
		t.Fatalf("CONNECT failed: 0x%02x", rep)
	}
	_, _ = c.Write([]byte("half-close-payload"))
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	resp, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("ReadAll after CloseWrite: %v", err)
	}
	want := "ECHO:half-close-payload"
	if string(resp) != want {
		t.Fatalf("half-close mismatch: got %q, want %q", string(resp), want)
	}
}

func TestErrorReplies(t *testing.T) {
	proxyAddr, _ := startProxy(t)

	// Connection refused (0x05)
	closedPort := uint16(freeTCPPort(t))
	c := dialProxy(t, proxyAddr)
	defer c.Close()
	socks5Greet(t, c, 0x00)
	sendSocks5ReqIPv4(t, c, 0x01, net.ParseIP("127.0.0.1"), closedPort)
	if rep, _, _ := readSocks5Reply(t, c); rep != 0x05 {
		t.Fatalf("expected CONN_REFUSED (0x05), got 0x%02x", rep)
	}

	// Unsupported CMD (0x07)
	c2 := dialProxy(t, proxyAddr)
	defer c2.Close()
	socks5Greet(t, c2, 0x00)
	sendSocks5ReqIPv4(t, c2, 0x09, net.ParseIP("127.0.0.1"), 80)
	if rep, _, _ := readSocks5Reply(t, c2); rep != 0x07 {
		t.Fatalf("expected CMD_UNSUPP (0x07), got 0x%02x", rep)
	}

	// Unsupported ATYP (0x08)
	c3 := dialProxy(t, proxyAddr)
	defer c3.Close()
	socks5Greet(t, c3, 0x00)
	_, _ = c3.Write([]byte{0x05, 0x01, 0x00, 0x09, 0, 0, 0, 0, 0, 0})
	if rep, _, _ := readSocks5Reply(t, c3); rep != 0x08 {
		t.Fatalf("expected ATYP_UNSUPP (0x08), got 0x%02x", rep)
	}
}

func TestBindTwoReplyAndPeerFilter(t *testing.T) {
	proxyAddr, _ := startProxy(t)

	// 1. Valid BIND with unspecified IP (accepts 127.0.0.1)
	c := dialProxy(t, proxyAddr)
	defer c.Close()
	socks5Greet(t, c, 0x00)
	sendSocks5ReqIPv4(t, c, 0x02, net.IPv4zero, 0)
	rep1, _, bndPort := readSocks5Reply(t, c)
	if rep1 != 0x00 || bndPort == 0 {
		t.Fatalf("BIND reply1 failed: rep=0x%02x port=%d", rep1, bndPort)
	}

	peerDone := make(chan string, 1)
	go func() {
		pc, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", bndPort), 2*time.Second)
		if err != nil {
			peerDone <- "dial-err:" + err.Error()
			return
		}
		defer pc.Close()
		buf := make([]byte, 9)
		_, _ = io.ReadFull(pc, buf)
		_, _ = pc.Write([]byte("from-peer"))
		peerDone <- string(buf)
	}()

	rep2, peerIP, _ := readSocks5Reply(t, c)
	if rep2 != 0x00 || peerIP != "127.0.0.1" {
		t.Fatalf("BIND reply2 failed: rep=0x%02x peer=%s", rep2, peerIP)
	}
	_, _ = c.Write([]byte("to-target"))
	got := make([]byte, 9)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "from-peer" {
		t.Fatalf("BIND relay client read: got=%q err=%v", got, err)
	}
	if pgot := <-peerDone; pgot != "to-target" {
		t.Fatalf("BIND relay peer read: got=%q", pgot)
	}

	// 2. Peer mismatch rejection (expect 10.255.255.1, connect from 127.0.0.1)
	c2 := dialProxy(t, proxyAddr)
	defer c2.Close()
	socks5Greet(t, c2, 0x00)
	sendSocks5ReqIPv4(t, c2, 0x02, net.ParseIP("10.255.255.1"), 0)
	rep1, _, bndPort2 := readSocks5Reply(t, c2)
	if rep1 != 0x00 || bndPort2 == 0 {
		t.Fatalf("BIND mismatch reply1 failed: rep=0x%02x", rep1)
	}
	go func() {
		pc, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", bndPort2), 2*time.Second)
		if err == nil {
			time.Sleep(100 * time.Millisecond)
			pc.Close()
		}
	}()
	rep2, _, _ = readSocks5Reply(t, c2)
	if rep2 != 0x02 {
		t.Fatalf("expected NOT_ALLOWED (0x02) for mismatched peer, got 0x%02x", rep2)
	}
}

func TestUDPAssociate(t *testing.T) {
	proxyAddr, _ := startProxy(t)

	// Start UDP echo backend
	backend, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := backend.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = backend.WriteTo(buf[:n], from)
		}
	}()
	bPort := uint16(backend.LocalAddr().(*net.UDPAddr).Port)

	// Control TCP connection
	ctrl := dialProxy(t, proxyAddr)
	defer ctrl.Close()
	socks5Greet(t, ctrl, 0x00)
	sendSocks5ReqIPv4(t, ctrl, 0x03, net.IPv4zero, 0)
	rep, bndIP, relayPort := readSocks5Reply(t, ctrl)
	if rep != 0x00 || relayPort == 0 {
		t.Fatalf("UDP ASSOCIATE failed: rep=0x%02x ip=%s port=%d", rep, bndIP, relayPort)
	}

	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}
	uc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(2 * time.Second))

	makePkt := func(frag byte, payload []byte) []byte {
		p := make([]byte, 10+len(payload))
		p[2], p[3] = frag, 0x01
		copy(p[4:8], net.ParseIP("127.0.0.1").To4())
		binary.BigEndian.PutUint16(p[8:10], bPort)
		copy(p[10:], payload)
		return p
	}

	// 1. Normal echo
	want := []byte("udp-hello-socks5")
	if _, err := uc.WriteTo(makePkt(0, want), relayAddr); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	buf := make([]byte, 2048)
	n, _, err := uc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if n != 10+len(want) || !bytes.Equal(buf[10:n], want) {
		t.Fatalf("udp echo mismatch: n=%d payload=%q", n, buf[10:n])
	}

	// 2. Fragmented packet (FRAG != 0) must be dropped
	_ = uc.SetDeadline(time.Now().Add(250 * time.Millisecond))
	if _, err := uc.WriteTo(makePkt(1, []byte("frag")), relayAddr); err != nil {
		t.Fatalf("udp frag write: %v", err)
	}
	if _, _, err := uc.ReadFrom(buf); err == nil {
		t.Fatalf("expected fragmented UDP packet to be dropped")
	}

	// 3. Closing TCP control connection must tear down the UDP association
	_ = ctrl.Close()
	time.Sleep(150 * time.Millisecond)
	_ = uc.SetDeadline(time.Now().Add(250 * time.Millisecond))
	_, _ = uc.WriteTo(makePkt(0, []byte("after-close")), relayAddr)
	if _, _, err := uc.ReadFrom(buf); err == nil {
		t.Fatalf("expected UDP packet after control TCP close to be dropped")
	}
}

func TestFreedomInterfaceBind(t *testing.T) {
	proxyAddr, _ := startProxy(t, "-i", "lo")
	echoAddr, _ := startTCPEcho(t, "tcp4")
	_, portStr, _ := net.SplitHostPort(echoAddr)
	var port uint16
	fmt.Sscanf(portStr, "%d", &port)

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	socks5Greet(t, c, 0x00)
	sendSocks5ReqIPv4(t, c, 0x01, net.ParseIP("127.0.0.1"), port)
	if rep, _, _ := readSocks5Reply(t, c); rep != 0x00 {
		t.Fatalf("CONNECT with -i lo failed: 0x%02x", rep)
	}
	msg := []byte("freedom-lo")
	_, _ = c.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("freedom echo mismatch: got=%q err=%v", got, err)
	}
}

func TestDualStackAndCrossFamilyUDP(t *testing.T) {
	// Skip cleanly if IPv6 loopback is unavailable.
	ln6Probe, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	ln6Probe.Close()

	portStr, _ := startProxyHost(t, "::")
	proxy4 := "127.0.0.1:" + portStr
	proxy6 := "[::1]:" + portStr

	echo4Addr, _ := startTCPEcho(t, "tcp4")
	echo6Addr, _ := startTCPEcho(t, "tcp6")
	_, p4s, _ := net.SplitHostPort(echo4Addr)
	_, p6s, _ := net.SplitHostPort(echo6Addr)
	var p4, p6 uint16
	fmt.Sscanf(p4s, "%d", &p4)
	fmt.Sscanf(p6s, "%d", &p6)

	// 1. Dual-stack CONNECT matrix: {v4 client, v6 client} x {v4 target, v6 target}
	for _, tc := range []struct {
		name      string
		proxy     string
		targetV6  bool
		targetPrt uint16
	}{
		{"v4_to_v4", proxy4, false, p4},
		{"v4_to_v6", proxy4, true, p6},
		{"v6_to_v4", proxy6, false, p4},
		{"v6_to_v6", proxy6, true, p6},
	} {
		t.Run("CONNECT_"+tc.name, func(t *testing.T) {
			c := dialProxy(t, tc.proxy)
			defer c.Close()
			if m := socks5Greet(t, c, 0x00); m != 0x00 {
				t.Fatalf("greet failed: 0x%02x", m)
			}
			if tc.targetV6 {
				sendSocks5ReqIPv6(t, c, 0x01, net.ParseIP("::1"), tc.targetPrt)
			} else {
				sendSocks5ReqIPv4(t, c, 0x01, net.ParseIP("127.0.0.1"), tc.targetPrt)
			}
			if rep, _, _ := readSocks5Reply(t, c); rep != 0x00 {
				t.Fatalf("CONNECT %s failed: 0x%02x", tc.name, rep)
			}
			msg := []byte("dual-" + tc.name)
			if _, err := c.Write(msg); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("echo mismatch: got=%q err=%v", got, err)
			}
		})
	}

	// 2. Dual-stack BIND [::]:0 accepting IPv6 peer
	t.Run("BIND_IPv6", func(t *testing.T) {
		c := dialProxy(t, proxy6)
		defer c.Close()
		socks5Greet(t, c, 0x00)
		sendSocks5ReqIPv6(t, c, 0x02, net.IPv6zero, 0)
		rep1, _, bndPort := readSocks5Reply(t, c)
		if rep1 != 0x00 || bndPort == 0 {
			t.Fatalf("BIND [::]:0 reply1 failed: rep=0x%02x port=%d", rep1, bndPort)
		}
		peerDone := make(chan string, 1)
		go func() {
			pc, err := net.DialTimeout("tcp6", fmt.Sprintf("[::1]:%d", bndPort), 2*time.Second)
			if err != nil {
				peerDone <- "err:" + err.Error()
				return
			}
			defer pc.Close()
			buf := make([]byte, 5)
			_, _ = io.ReadFull(pc, buf)
			_, _ = pc.Write([]byte("v6ack"))
			peerDone <- string(buf)
		}()
		rep2, _, _ := readSocks5Reply(t, c)
		if rep2 != 0x00 {
			t.Fatalf("BIND [::]:0 reply2 failed: rep=0x%02x", rep2)
		}
		_, _ = c.Write([]byte("v6req"))
		got := make([]byte, 5)
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "v6ack" {
			t.Fatalf("BIND v6 client read: got=%q err=%v", got, err)
		}
		if pgot := <-peerDone; pgot != "v6req" {
			t.Fatalf("BIND v6 peer read: got=%q", pgot)
		}
	})

	// 3. Cross-family UDP ASSOCIATE (single association relays BOTH IPv4 & IPv6 targets)
	u4Backend, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u4Backend.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := u4Backend.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = u4Backend.WriteTo(buf[:n], from)
		}
	}()
	u4Port := uint16(u4Backend.LocalAddr().(*net.UDPAddr).Port)

	u6Backend, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u6Backend.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := u6Backend.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = u6Backend.WriteTo(buf[:n], from)
		}
	}()
	u6Port := uint16(u6Backend.LocalAddr().(*net.UDPAddr).Port)

	makeV4Pkt := func(port uint16, payload []byte) []byte {
		p := make([]byte, 10+len(payload))
		p[3] = 0x01
		copy(p[4:8], net.ParseIP("127.0.0.1").To4())
		binary.BigEndian.PutUint16(p[8:10], port)
		copy(p[10:], payload)
		return p
	}
	makeV6Pkt := func(port uint16, payload []byte) []byte {
		p := make([]byte, 22+len(payload))
		p[3] = 0x04
		copy(p[4:20], net.ParseIP("::1").To16())
		binary.BigEndian.PutUint16(p[20:22], port)
		copy(p[22:], payload)
		return p
	}

	t.Run("UDP_v4_assoc_cross_family", func(t *testing.T) {
		ctrl := dialProxy(t, proxy4)
		defer ctrl.Close()
		socks5Greet(t, ctrl, 0x00)
		sendSocks5ReqIPv4(t, ctrl, 0x03, net.IPv4zero, 0)
		rep, _, relayPort := readSocks5Reply(t, ctrl)
		if rep != 0x00 || relayPort == 0 {
			t.Fatalf("UDP ASSOCIATE v4 failed: rep=0x%02x port=%d", rep, relayPort)
		}
		uc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer uc.Close()
		_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
		relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}
		buf := make([]byte, 2048)

		// IPv4 target
		want4 := []byte("cross-v4-to-v4")
		_, _ = uc.WriteTo(makeV4Pkt(u4Port, want4), relayAddr)
		n, _, err := uc.ReadFrom(buf)
		if err != nil || buf[3] != 0x01 || !bytes.Equal(buf[10:n], want4) {
			t.Fatalf("v4->v4 udp failed: err=%v atyp=0x%02x payload=%q", err, buf[3], buf[10:n])
		}

		// IPv6 target via SAME IPv4 association
		want6 := []byte("cross-v4-to-v6")
		_, _ = uc.WriteTo(makeV6Pkt(u6Port, want6), relayAddr)
		n, _, err = uc.ReadFrom(buf)
		if err != nil || buf[3] != 0x04 || !bytes.Equal(buf[22:n], want6) {
			t.Fatalf("v4->v6 udp failed: err=%v atyp=0x%02x n=%d", err, buf[3], n)
		}
	})

	t.Run("UDP_v6_assoc_cross_family", func(t *testing.T) {
		ctrl := dialProxy(t, proxy6)
		defer ctrl.Close()
		socks5Greet(t, ctrl, 0x00)
		sendSocks5ReqIPv6(t, ctrl, 0x03, net.IPv6zero, 0)
		rep, _, relayPort := readSocks5Reply(t, ctrl)
		if rep != 0x00 || relayPort == 0 {
			t.Fatalf("UDP ASSOCIATE v6 failed: rep=0x%02x port=%d", rep, relayPort)
		}
		uc, err := net.ListenPacket("udp6", "[::1]:0")
		if err != nil {
			t.Fatal(err)
		}
		defer uc.Close()
		_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
		relayAddr := &net.UDPAddr{IP: net.ParseIP("::1"), Port: int(relayPort)}
		buf := make([]byte, 2048)

		// IPv6 target
		want6 := []byte("cross-v6-to-v6")
		_, _ = uc.WriteTo(makeV6Pkt(u6Port, want6), relayAddr)
		n, _, err := uc.ReadFrom(buf)
		if err != nil || buf[3] != 0x04 || !bytes.Equal(buf[22:n], want6) {
			t.Fatalf("v6->v6 udp failed: err=%v atyp=0x%02x n=%d", err, buf[3], n)
		}

		// IPv4 target via SAME IPv6 association
		want4 := []byte("cross-v6-to-v4")
		_, _ = uc.WriteTo(makeV4Pkt(u4Port, want4), relayAddr)
		n, _, err = uc.ReadFrom(buf)
		if err != nil || buf[3] != 0x01 || !bytes.Equal(buf[10:n], want4) {
			t.Fatalf("v6->v4 udp failed: err=%v atyp=0x%02x n=%d", err, buf[3], n)
		}
	})
}

func TestConcurrentCPSStress(t *testing.T) {
	proxyAddr, _ := startProxy(t)
	echoAddr, _ := startTCPEcho(t, "tcp4")
	_, portStr, _ := net.SplitHostPort(echoAddr)
	var port uint16
	fmt.Sscanf(portStr, "%d", &port)

	const workers = 4
	const perWorker = 100
	var okCount atomic.Int32
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := []byte("ping-0123456789")
			got := make([]byte, len(payload))
			for i := 0; i < perWorker; i++ {
				c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
				if err != nil {
					t.Errorf("w%d i%d dial: %v", id, i, err)
					return
				}
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := c.Write([]byte{5, 1, 0}); err != nil {
					c.Close()
					t.Errorf("w%d i%d greet write: %v", id, i, err)
					return
				}
				var gr [2]byte
				if _, err := io.ReadFull(c, gr[:]); err != nil || gr[1] != 0 {
					c.Close()
					t.Errorf("w%d i%d greet read: %v %v", id, i, gr, err)
					return
				}
				req := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
				if _, err := c.Write(req); err != nil {
					c.Close()
					t.Errorf("w%d i%d req write: %v", id, i, err)
					return
				}
				var rr [10]byte
				if _, err := io.ReadFull(c, rr[:]); err != nil || rr[1] != 0 {
					c.Close()
					t.Errorf("w%d i%d req read: %v %v", id, i, rr, err)
					return
				}
				if _, err := c.Write(payload); err != nil {
					c.Close()
					t.Errorf("w%d i%d payload write: %v", id, i, err)
					return
				}
				if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, payload) {
					c.Close()
					t.Errorf("w%d i%d echo read: %v %q", id, i, err, got)
					return
				}
				c.Close()
				okCount.Add(1)
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	total := int32(workers * perWorker)
	if okCount.Load() != total {
		t.Fatalf("CPS stress: %d/%d succeeded", okCount.Load(), total)
	}
	t.Logf("CPS stress: %d/%d in %v (%.0f conn/s)", total, total, elapsed, float64(total)/elapsed.Seconds())
}

func mustAddrPort(s string) (ap interface{ Port() uint16 }) {
	h, p, err := net.SplitHostPort(s)
	_ = h
	if err != nil {
		panic(err)
	}
	var port uint16
	fmt.Sscanf(p, "%d", &port)
	return portHolder(port)
}

type portHolder uint16

func (p portHolder) Port() uint16 { return uint16(p) }
