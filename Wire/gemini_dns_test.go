package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func geminiDNSQuery(name string) []byte {
	message := []byte{0x15, 0xe4, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		message = append(message, byte(len(label)))
		message = append(message, label...)
	}
	return append(message, 0, 0, 1, 0, 1)
}

func dnsTunnelProxy(t *testing.T, backend string, socks bool) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			peer, err := listener.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				client.SetDeadline(time.Now().Add(5 * time.Second))
				if socks {
					host, err := readSOCKSDomain(client)
					if err != nil || (host != "dns.google:443" && host != testGoogleHost+":443") {
						return
					}
					client.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				} else {
					request, err := http.ReadRequest(bufio.NewReader(client))
					if err != nil || request.Method != http.MethodConnect || (request.Host != "dns.google:443" && request.Host != testGoogleHost+":443") {
						return
					}
					io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
				}
				origin, err := net.DialTimeout("tcp4", backend, time.Second)
				if err != nil {
					return
				}
				defer origin.Close()
				go io.Copy(origin, client)
				io.Copy(client, origin)
			}(peer)
		}
	}()
	return listener.Addr().String()
}

func TestGeminiScopedDNS(t *testing.T) {
	serverTLS, clientTLS := geminiTestTLS(t)
	query := geminiDNSQuery(testGoogleHost)
	var queries atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.Host + request.URL.Path {
		case "dns.google/dns-query":
			body, err := io.ReadAll(request.Body)
			if err != nil || len(body) != len(query) || !bytes.Equal(body[2:], query[2:]) || body[0] != 0 || body[1] != 0 || request.Method != http.MethodPost || request.Header.Get("Content-Type") != dnsMedia {
				http.Error(writer, "invalid query", 400)
				return
			}
			queries.Add(1)
			body[2], body[3], body[7] = 0x81, 0x80, 1
			writer.Header().Set("Content-Type", dnsMedia)
			writer.Write(append(body, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 8))
		case testGoogleHost + "/token":
			writer.WriteHeader(400)
			io.WriteString(writer, `{"error":"invalid_request"}`)
		default:
			writer.WriteHeader(404)
		}
	}))
	server.TLS = serverTLS
	server.StartTLS()
	t.Cleanup(server.Close)
	gate := &gateway{gemini: true, clients: make(map[net.Conn]struct{}), upstream: dnsTunnelProxy(t, server.Listener.Addr().String(), false), socks: dnsTunnelProxy(t, server.Listener.Addr().String(), true)}
	gate.witness, gate.secret = net.JoinHostPort(witnessIP, "24003"), strings.Repeat("a", 60)
	var receipts atomic.Int32
	gate.dnsEvent = func(event string) {
		if event == "OK" {
			receipts.Add(1)
		}
	}
	gate.dnsClient = gate.newGeminiDNSClient()
	gate.dnsClient.Transport.(*http.Transport).TLSClientConfig = clientTLS
	t.Cleanup(func() { gate.pause(true) })

	for _, route := range []string{"HTTP", "SOCKS5"} {
		t.Run(route, func(t *testing.T) {
			if route == "SOCKS5" && !gate.selectGeminiSOCKS() {
				t.Fatal("cannot select SOCKS5")
			}
			control, _ := attach(t, gate)
			relay, err := associate(control)
			if err != nil {
				t.Fatal(err)
			}
			client, err := net.DialUDP("udp4", nil, relay)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.SetDeadline(time.Now().Add(4 * time.Second))
			forbidden := []byte{0, 0, 0, 1, 192, 0, 2, 1, 1, 187}
			header := []byte{0, 0, 0, 1, 192, 0, 2, 1, 0, 53}
			client.Write(append(forbidden, query...))
			before := queries.Load()
			outside := geminiDNSQuery("intranet.example")
			client.Write(append(header, outside...))
			var buffer [1500]byte
			count, err := client.Read(buffer[:])
			if err != nil || count < 22 || !bytes.Equal(buffer[:10], header) || buffer[13]&15 != 5 || queries.Load() != before {
				t.Fatalf("unexpected packet or unrelated query escaped: len=%d err=%v", count, err)
			}
			client.Write(append(header, query...))
			count, err = client.Read(buffer[:])
			if err != nil || count != 10+len(query)+16 || !bytes.Equal(buffer[:12], append(header, query[:2]...)) || buffer[13]&15 != 0 || queries.Load() != before+1 {
				t.Fatalf("scoped UDP lookup: len=%d err=%v", count, err)
			}
			ip := net.IP(buffer[count-4 : count]).String()
			if err := geminiEndpoint(transparentTokenClient(gate, net.JoinHostPort(ip, "443"), clientTLS)); err != nil {
				t.Fatalf("authorization after scoped lookup: %v", err)
			}
			stream, reader := attach(t, gate)
			if _, err := connectHTTP(stream, "[2001:db8::1]:53"); err != nil {
				t.Fatal(err)
			}
			stream.Write(append([]byte{0, byte(len(query))}, query...))
			var size [2]byte
			if _, err := io.ReadFull(reader, size[:]); err != nil {
				t.Fatal(err)
			}
			answer := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(reader, answer); err != nil || len(answer) != len(query)+16 || answer[3]&15 != 0 || !bytes.Equal(answer[:2], query[:2]) {
				t.Fatalf("TCP lookup: %v", err)
			}
			dial := func(_ context.Context, network, address string) (net.Conn, error) {
				if network != "tcp4" || address != gate.witness {
					return nil, net.ErrClosed
				}
				caller, _ := attach(t, gate)
				_, err := connectHTTP(caller, address)
				return caller, err
			}
			resolver, err := tokenResolver("24003", strings.NewReader(gate.secret), dial)
			if err != nil {
				t.Fatal(err)
			}
			prior := receipts.Load()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			addresses, err := resolver.LookupIP(ctx, "ip4", testGoogleHost+".")
			if err != nil || len(addresses) != 1 || addresses[0].String() != ip || receipts.Load() != prior+1 {
				t.Fatalf("routed probe did not use this relay: %v, %v", addresses, err)
			}
			wrong, err := tokenResolver("24003", strings.NewReader(strings.Repeat("b", 60)), dial)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wrong.Dial(ctx, "udp", "unused"); err == nil || receipts.Load() != prior+1 {
				t.Fatal("another session must not satisfy the DNS check")
			}
		})
	}
	gate.pause(true)
	before := queries.Load()
	if answer := gate.resolveGeminiDNS(context.Background(), query, false); answer[3]&15 != 2 || queries.Load() != before {
		t.Fatal("paused session attempted a lookup")
	}
}
