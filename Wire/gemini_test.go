package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

const testGoogleHost = "oauth2.googleapis.com"

func geminiTestTLS(t *testing.T, extraNames ...string) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: append([]string{testGoogleHost, "dns.google"}, extraNames...), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, &tls.Config{RootCAs: roots}
}

func readSOCKSDomain(peer net.Conn) (string, error) {
	var hello [3]byte
	if _, err := io.ReadFull(peer, hello[:]); err != nil {
		return "", err
	}
	if hello != [3]byte{5, 1, 0} {
		return "", fmt.Errorf("unexpected greeting %v", hello)
	}
	if _, err := peer.Write([]byte{5, 0}); err != nil {
		return "", err
	}
	var head [5]byte
	if _, err := io.ReadFull(peer, head[:]); err != nil {
		return "", err
	}
	if head[0] != 5 || head[1] != 1 || head[3] != 3 {
		return "", fmt.Errorf("wanted SOCKS5 domain CONNECT, got %v", head)
	}
	data := make([]byte, int(head[4])+2)
	if _, err := io.ReadFull(peer, data); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s:%d", data[:len(data)-2], binary.BigEndian.Uint16(data[len(data)-2:])), nil
}

func tokenProxyFixture(t *testing.T, socks, reject bool, config *tls.Config) (string, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	seen := make(chan string, 1)
	go func() {
		peer, err := listener.Accept()
		if err != nil {
			return
		}
		defer peer.Close()
		peer.SetDeadline(time.Now().Add(4 * time.Second))
		var dest string
		if socks {
			dest, err = readSOCKSDomain(peer)
		} else {
			var req *http.Request
			req, err = http.ReadRequest(bufio.NewReader(peer))
			if err == nil && req.Method == http.MethodConnect {
				dest = req.Host
			}
		}
		if err != nil {
			return
		}
		seen <- dest
		if reject || dest != testGoogleHost+":443" {
			io.WriteString(peer, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			return
		}
		if socks {
			peer.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
		} else {
			io.WriteString(peer, "HTTP/1.1 200 Connection Established\r\n\r\n")
		}
		origin := tls.Server(peer, config)
		if err := origin.Handshake(); err != nil {
			return
		}
		request, err := http.ReadRequest(bufio.NewReader(origin))
		if err != nil || request.Host != testGoogleHost || request.Method != http.MethodPost || request.URL.Path != "/token" || request.ContentLength != 0 {
			return
		}
		body := `{"error":"invalid_request"}`
		fmt.Fprintf(origin, "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	}()
	return listener.Addr().String(), seen
}

func transparentTokenClient(gate *gateway, dest string, config *tls.Config) *http.Client {
	return &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: config, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		caller, ingress := net.Pipe()
		caller.SetDeadline(time.Now().Add(4 * time.Second))
		if !gate.admit(ingress) {
			ingress.Close()
			caller.Close()
			return nil, net.ErrClosed
		}
		go gate.serve(ingress)
		if _, err := connectHTTP(caller, dest); err != nil {
			caller.Close()
			return nil, err
		}
		return caller, nil
	}}}
}

func TestGeminiTokenThroughTransparentTunnel(t *testing.T) {
	server, client := geminiTestTLS(t)
	for _, sample := range []struct {
		title, dest             string
		socks, reject, disabled bool
	}{
		{"IPv4", "203.0.113.8:443", false, false, false},
		{"IPv6", "[2001:db8::8]:443", false, false, false},
		{"IPv6 without brackets", "2001:db8::8:443", false, false, false},
		{"HTTP rejects then SOCKS5", "203.0.113.8:443", true, true, false},
		{"SOCKS5 selected after timeout", "[2001:db8::8]:443", true, false, false},
		{"explicit domain", testGoogleHost + ":443", false, false, false},
		{"old numeric route", "203.0.113.8:443", false, false, true},
	} {
		t.Run(sample.title, func(t *testing.T) {
			httpPort, httpSeen := tokenProxyFixture(t, false, sample.reject, server)
			gate := &gateway{gemini: !sample.disabled, upstream: httpPort, clients: map[net.Conn]struct{}{}}
			t.Cleanup(func() { gate.pause(true) })
			var socksSeen <-chan string
			if sample.socks {
				gate.socks, socksSeen = tokenProxyFixture(t, true, false, server)
				if !sample.reject && !gate.selectGeminiSOCKS() {
					t.Fatal("SOCKS5 selection failed")
				}
			}
			err := geminiEndpoint(transparentTokenClient(gate, sample.dest, client))
			if sample.disabled {
				if err == nil || <-httpSeen != sample.dest {
					t.Fatal("old path should fail on IP-only CONNECT")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !sample.socks || sample.reject {
				if got := <-httpSeen; got != testGoogleHost+":443" {
					t.Fatalf("wrong HTTP destination %q", got)
				}
			} else {
				select {
				case <-httpSeen:
					t.Fatal("unused HTTP port received a request")
				default:
				}
			}
			if sample.socks && <-socksSeen != testGoogleHost+":443" {
				t.Fatal("SOCKS5 must resolve Google remotely")
			}
		})
	}
}

func TestGeminiScopedDestinations(t *testing.T) {
	for _, name := range []string{"googleapis.com.invalid", ".googleapis.com", "oauth2.googleapis.com:80", "mail.corp", "accounts.google.com.invalid", "bad\r\nHeader.googleapis.com", "bad%.googleapis.com"} {
		if googleTLSName(name) != "" {
			t.Fatalf("accepted unrelated host %q", name)
		}
	}
	for _, dest := range []string{"localhost:443", "127.0.0.1:443", "[::1]:443", "oauth2.googleapis.com:443", "203.0.113.1:80"} {
		if numericHTTPS(dest) != "" {
			t.Fatalf("matched local, explicit or non-HTTPS route %q", dest)
		}
	}
}
