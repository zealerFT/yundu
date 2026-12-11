package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const geminiDoH = "https://dns.google/dns-query"
const dnsMedia = "application/dns-message"

func tokenResolver(port string, input io.Reader, dial func(context.Context, string, string) (net.Conn, error)) (*net.Resolver, error) {
	number, err := strconv.Atoi(port)
	if err != nil || number < 20000 || number >= 50000 {
		return nil, errors.New("invalid DNS challenge port")
	}
	secret, err := io.ReadAll(io.LimitReader(input, 61))
	if err != nil || len(secret) != 60 {
		return nil, errors.New("missing DNS challenge")
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		connection, err := dial(ctx, "tcp4", net.JoinHostPort(witnessIP, port))
		if err != nil {
			return nil, err
		}
		deadline := time.Now().Add(3 * time.Second)
		if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
			deadline = limit
		}
		connection.SetDeadline(deadline)
		var proof [61]byte
		if _, err = io.WriteString(connection, "DNS\n"); err == nil {
			_, err = io.ReadFull(connection, proof[:])
		}
		if err != nil || proof[60] != '\n' || !bytes.Equal(proof[:60], secret) {
			connection.Close()
			return nil, errors.New("DNS challenge failed")
		}
		connection.SetDeadline(time.Time{})
		return connection, nil
	}}, nil
}

type dnsProxyConn struct {
	net.Conn
	gate *gateway
}

func (connection *dnsProxyConn) Close() error {
	connection.gate.release(connection.Conn)
	return nil
}

func (gate *gateway) newGeminiDNSClient() *http.Client {
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		if address != gate.upstream && address != gate.socks {
			return nil, errors.New("unexpected DNS proxy address")
		}
		connection, err := (&net.Dialer{}).DialContext(ctx, "tcp4", address)
		if err != nil {
			return nil, err
		}
		if !gate.admit(connection) {
			connection.Close()
			return nil, errors.New("DNS proxy paused")
		}
		return &dnsProxyConn{Conn: connection, gate: gate}, nil
	}, Proxy: func(*http.Request) (*url.URL, error) {
		gate.mu.Lock()
		defer gate.mu.Unlock()
		if !gate.paused {
			if gate.socks != "" && (gate.socksFirst || gate.upstream == "") {
				return &url.URL{Scheme: "socks5h", Host: gate.socks}, nil
			}
			if gate.upstream != "" {
				return &url.URL{Scheme: "http", Host: gate.upstream}, nil
			}
		}
		return nil, errors.New("selected proxy unavailable")
	}}
	return &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func dnsQuestion(message []byte) (host string, end int) {
	if len(message) < 17 || binary.BigEndian.Uint16(message[4:6]) != 1 {
		return "", 0
	}
	var labels []string
	for offset := 12; offset < len(message) && offset < 267; {
		size := int(message[offset])
		offset++
		if size == 0 {
			if len(labels) == 0 || offset+4 > len(message) {
				break
			}
			return strings.ToLower(strings.Join(labels, ".")), offset + 4
		}
		if size > 63 || offset+size >= len(message) || bytes.ContainsRune(message[offset:offset+size], '.') {
			break
		}
		labels = append(labels, string(message[offset:offset+size]))
		offset += size
	}
	return "", 0
}

func geminiDNSName(host string) bool {
	for _, domain := range []string{"google.com", "googleapis.com", "googleusercontent.com", "gstatic.com", "codeassist.google"} {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			for _, char := range host {
				if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '.' || char == '-') {
					return false
				}
			}
			return true
		}
	}
	return false
}

func dnsStatus(query []byte, end int, flags uint16) []byte {
	response := make([]byte, end)
	copy(response[0:2], query[0:2])
	binary.BigEndian.PutUint16(response[2:4], 0x8080|uint16(query[2]&1)<<8|flags)
	response[5] = 1
	copy(response[12:], query[12:end])
	return response
}

func (gate *gateway) resolveGeminiDNS(ctx context.Context, query []byte, udp bool) []byte {
	host, end := dnsQuestion(query)
	if end == 0 || query[2]&0xf8 != 0 {
		return nil
	}
	kind := binary.BigEndian.Uint16(query[end-4 : end-2])
	if !geminiDNSName(host) || binary.BigEndian.Uint16(query[end-2:end]) != 1 || (kind != 1 && kind != 28 && kind != 64 && kind != 65) {
		return dnsStatus(query, end, 5)
	}
	clean := make([]byte, end)
	clean[2], clean[5] = 1, 1
	copy(clean[12:], query[12:end])
	failure := func() []byte { return dnsStatus(query, end, 2) }
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, geminiDoH, bytes.NewReader(clean))
	if err != nil || gate.dnsClient == nil {
		return failure()
	}
	request.Header.Set("Content-Type", dnsMedia)
	request.Header.Set("Accept", dnsMedia)
	response, err := gate.dnsClient.Do(request)
	if err != nil {
		return failure()
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.EqualFold(strings.TrimSpace(strings.SplitN(response.Header.Get("Content-Type"), ";", 2)[0]), dnsMedia) {
		return failure()
	}
	answer, err := io.ReadAll(io.LimitReader(response.Body, 65536))
	answerHost, answerEnd := dnsQuestion(answer)
	if err != nil || answerEnd == 0 || len(answer) > 65535 || answer[0] != 0 || answer[1] != 0 || answer[2]&0xf8 != 0x80 || answerHost != host || !bytes.Equal(answer[answerEnd-4:answerEnd], query[end-4:end]) {
		return failure()
	}
	if udp && len(answer) > 512 {
		return dnsStatus(query, end, 0x0200)
	}
	copy(answer[:2], query[:2])
	return answer
}

func (gate *gateway) serveGeminiDNSTCP(client net.Conn, reader *bufio.Reader, witness bool) {
	var frame [2]byte
	for {
		client.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err := io.ReadFull(reader, frame[:]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(frame[:]))
		if size < 17 || size > 4096 {
			return
		}
		query := make([]byte, size)
		if _, err := io.ReadFull(reader, query); err != nil {
			return
		}
		name, _ := dnsQuestion(query)
		tracked := witness && name == "oauth2.googleapis.com" && gate.dnsEvent != nil
		if tracked {
			gate.dnsEvent("QUERY")
		}
		answer := gate.resolveGeminiDNS(context.Background(), query, false)
		if len(answer) == 0 {
			return
		}
		if tracked {
			if answer[3]&15 != 0 {
				gate.dnsEvent("FAILED")
			} else if binary.BigEndian.Uint16(answer[6:8]) > 0 {
				gate.dnsEvent("OK")
			}
		}
		binary.BigEndian.PutUint16(frame[:], uint16(len(answer)))
		if _, err := client.Write(append(frame[:], answer...)); err != nil {
			return
		}
	}
}

func dnsDatagramOffset(packet []byte) int {
	if len(packet) < 5 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return 0
	}
	var end int
	switch packet[3] {
	case 1:
		end = 10
	case 4:
		end = 22
	case 3:
		end = 7 + int(packet[4])
	default:
		return 0
	}
	if len(packet) < end+17 || binary.BigEndian.Uint16(packet[end-2:end]) != 53 {
		return 0
	}
	return end
}

func (gate *gateway) serveGeminiDNSUDP(control net.Conn, reader *bufio.Reader) {
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	if !gate.admit(local) {
		local.Close()
		return
	}
	defer gate.release(local)
	port := local.LocalAddr().(*net.UDPAddr).Port
	if _, err := control.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}); err != nil {
		return
	}
	control.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		io.Copy(io.Discard, reader)
		cancel()
		local.Close()
	}()
	var sender netip.AddrPort
	var buffer [8192]byte
	for {
		count, source, err := local.ReadFromUDPAddrPort(buffer[:])
		if err != nil {
			return
		}
		offset := dnsDatagramOffset(buffer[:count])
		if offset == 0 || !source.Addr().IsLoopback() || (sender.IsValid() && source != sender) {
			continue
		}
		sender = source
		if answer := gate.resolveGeminiDNS(ctx, buffer[offset:count], true); answer != nil {
			local.WriteToUDPAddrPort(append(buffer[:offset:offset], answer...), source)
		}
	}
}
