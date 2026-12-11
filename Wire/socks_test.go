package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func expectBytes(connection net.Conn, expected []byte) error {
	actual := make([]byte, len(expected))
	if _, err := io.ReadFull(connection, actual); err != nil {
		return err
	}
	if !bytes.Equal(actual, expected) {
		return fmt.Errorf("unexpected bytes %x", actual)
	}
	return nil
}

func fakeSOCKSServer(connection net.Conn, tunnel bool) error {
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(3 * time.Second))
	if err := expectBytes(connection, []byte{5, 1, 0}); err != nil {
		return err
	}
	if _, err := connection.Write([]byte{5, 0}); err != nil {
		return err
	}
	port := 80
	if tunnel {
		port = 443
	}
	expected := append([]byte{5, 1, 0, 3, 12}, []byte("example.test")...)
	expected = append(expected, byte(port>>8), byte(port))
	if err := expectBytes(connection, expected); err != nil {
		return err
	}
	if _, err := connection.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1}); err != nil {
		return err
	}
	if tunnel {
		if err := expectBytes(connection, []byte("PING")); err != nil {
			return err
		}
		_, err := io.WriteString(connection, "PONG")
		return err
	}
	request, err := http.ReadRequest(bufio.NewReader(connection))
	if err != nil {
		return err
	}
	if request.RequestURI != "/resource?q=1" || request.Header.Get("Proxy-Authorization") != "" {
		return fmt.Errorf("unexpected origin request %q", request.RequestURI)
	}
	_, err = io.WriteString(connection, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPONG")
	return err
}

func TestSOCKSOnlyProvider(t *testing.T) {
	for _, method := range []string{"CONNECT", "GET"} {
		t.Run(method, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			complete := make(chan error, 1)
			go func() {
				connection, err := listener.Accept()
				if err == nil {
					err = fakeSOCKSServer(connection, method == "CONNECT")
				}
				complete <- err
			}()
			gate := &gateway{socks: listener.Addr().String(), clients: make(map[net.Conn]struct{})}
			client, reader := attach(t, gate)
			if method == "CONNECT" {
				io.WriteString(client, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\nPING")
			} else {
				io.WriteString(client, "GET http://example.test/resource?q=1 HTTP/1.1\r\nHost: example.test\r\nProxy-Authorization: Basic synthetic\r\n\r\n")
			}
			response, err := http.ReadResponse(reader, &http.Request{Method: method})
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != 200 {
				t.Fatalf("upstream returned %d", response.StatusCode)
			}
			var payload [4]byte
			if _, err = io.ReadFull(response.Body, payload[:]); err != nil || string(payload[:]) != "PONG" {
				t.Fatalf("relay payload %q: %v", payload, err)
			}
			if err := <-complete; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestExplicitUpstreamPorts(t *testing.T) {
	for _, value := range []string{"bad", "-1", "65536", "10.0.0.1:7890"} {
		if _, err := localEndpoint(value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
	endpoint, err := localEndpoint("47891")
	if err != nil || endpoint != "127.0.0.1:47891" {
		t.Fatalf("endpoint: %q, %v", endpoint, err)
	}
	if runGateway("0", "0", false) == nil {
		t.Fatal("missing both upstream ports")
	}
}
