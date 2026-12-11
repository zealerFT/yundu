package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

var associateRequest = []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}

func challengeHeader(witness string) []byte {
	addr, err := netip.ParseAddrPort(witness)
	if err != nil || !addr.Addr().Is4() {
		return nil
	}
	ip := addr.Addr().As4()
	return []byte{0, 0, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(addr.Port() >> 8), byte(addr.Port())}
}

func greetSOCKS(control net.Conn) error {
	if _, err := control.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var method [2]byte
	if _, err := io.ReadFull(control, method[:]); err != nil || method != [2]byte{5, 0} {
		return errors.New("SOCKS5 greeting failed")
	}
	return nil
}

func associate(control net.Conn) (*net.UDPAddr, error) {
	if err := greetSOCKS(control); err != nil {
		return nil, err
	}
	if _, err := control.Write(associateRequest); err != nil {
		return nil, err
	}
	var header [4]byte
	if _, err := io.ReadFull(control, header[:]); err != nil || header[0] != 5 || header[1] != 0 {
		return nil, errors.New("UDP unavailable")
	}
	var ip net.IP
	switch header[3] {
	case 1:
		ip = make(net.IP, net.IPv4len)
	case 4:
		ip = make(net.IP, net.IPv6len)
	default:
		return nil, errors.New("expected local relay address")
	}
	if _, err := io.ReadFull(control, ip); err != nil {
		return nil, err
	}
	var port uint16
	if err := binary.Read(control, binary.BigEndian, &port); err != nil || port == 0 {
		return nil, errors.New("invalid relay port")
	}
	if ip.IsUnspecified() {
		ip = net.IPv4(127, 0, 0, 1)
	}
	if !ip.IsLoopback() {
		return nil, errors.New("relay must be local")
	}
	return &net.UDPAddr{IP: ip, Port: int(port)}, nil
}

func (gate *gateway) serveUDP(client net.Conn, reader *bufio.Reader) {
	var greeting [2]byte
	if _, err := io.ReadFull(reader, greeting[:]); err != nil || greeting[0] != 5 || greeting[1] == 0 {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(reader, methods); err != nil || !bytes.Contains(methods, []byte{0}) {
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	var request [10]byte
	if _, err := io.ReadFull(reader, request[:]); err != nil || !bytes.Equal(request[:4], associateRequest[:4]) {
		return
	}
	fail := func() { client.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if gate.gemini {
		gate.serveGeminiDNSUDP(client, reader)
		return
	}
	if gate.socks == "" {
		fail()
		return
	}
	control, err := net.DialTimeout("tcp4", gate.socks, 3*time.Second)
	if err != nil {
		fail()
		return
	}
	if !gate.admit(control) {
		control.Close()
		return
	}
	defer gate.release(control)
	control.SetDeadline(time.Now().Add(4 * time.Second))
	addr, err := associate(control)
	if err != nil {
		fail()
		return
	}
	remote, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		fail()
		return
	}
	if !gate.admit(remote) {
		remote.Close()
		return
	}
	defer gate.release(remote)
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		fail()
		return
	}
	if !gate.admit(local) {
		local.Close()
		return
	}
	defer gate.release(local)
	port := local.LocalAddr().(*net.UDPAddr).Port
	if _, err := client.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}); err != nil {
		return
	}
	client.SetDeadline(time.Time{})
	control.SetDeadline(time.Time{})
	var sender netip.AddrPort
	var lock sync.Mutex
	header := challengeHeader(gate.witness)
	go func() {
		buffer := make([]byte, 65535)
		for {
			count, source, err := local.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			lock.Lock()
			if !sender.IsValid() {
				sender = source
			}
			allowed := sender == source
			lock.Unlock()
			if allowed {
				if len(header) != 0 && bytes.HasPrefix(buffer[:count], header) && string(buffer[len(header):count]) == "CHECK\n" {
					answer := append(append([]byte(nil), header...), gate.secret...)
					local.WriteToUDPAddrPort(append(answer, '\n'), source)
					continue
				}
				if _, err := remote.Write(buffer[:count]); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		buffer := make([]byte, 65535)
		for {
			count, err := remote.Read(buffer)
			if err != nil {
				return
			}
			lock.Lock()
			target := sender
			lock.Unlock()
			if target.IsValid() {
				if _, err := local.WriteToUDPAddrPort(buffer[:count], target); err != nil {
					return
				}
			}
		}
	}()
	go func() { io.Copy(io.Discard, control); client.Close() }()
	io.Copy(io.Discard, reader)
}

func checkUDP(port string) error {
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return errors.New("invalid test port")
	}
	control, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", port), 2*time.Second)
	if err != nil {
		return err
	}
	defer control.Close()
	control.SetDeadline(time.Now().Add(5 * time.Second))
	relay, err := associate(control)
	if err != nil {
		return err
	}
	output, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		return err
	}
	defer output.Close()
	output.SetDeadline(time.Now().Add(3 * time.Second))
	header := []byte{0, 0, 0, 1, 1, 1, 1, 1, 0, 53}
	request := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	if _, err := rand.Read(request[:2]); err != nil {
		return err
	}
	if _, err := output.Write(append(header, request...)); err != nil {
		return err
	}
	var response [2048]byte
	count, err := output.Read(response[:])
	if err != nil {
		return err
	}
	if count < len(header)+len(request) || !bytes.Equal(response[:10], header) || !bytes.Equal(response[10:12], request[:2]) || response[12]&128 == 0 || !bytes.Equal(response[22:22+len(request)-12], request[12:]) {
		return errors.New("UDP challenge failed")
	}
	return nil
}
