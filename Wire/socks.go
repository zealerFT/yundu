package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

func connectSOCKS(control net.Conn, destination string) error {
	host, portText, err := net.SplitHostPort(destination)
	if err != nil {
		return err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || len(host) == 0 || len(host) > 255 {
		return errors.New("invalid destination")
	}
	if err := greetSOCKS(control); err != nil {
		return err
	}
	message := []byte{5, 1, 0}
	ip := net.ParseIP(host)
	switch {
	case ip.To4() != nil:
		message = append(message, 1)
		message = append(message, ip.To4()...)
	case ip.To16() != nil:
		message = append(message, 4)
		message = append(message, ip.To16()...)
	default:
		message = append(message, 3, byte(len(host)))
		message = append(message, host...)
	}
	message = append(message, byte(port>>8), byte(port))
	if _, err := control.Write(message); err != nil {
		return err
	}
	var header [4]byte
	if _, err := io.ReadFull(control, header[:]); err != nil || header[0] != 5 || header[1] != 0 || header[2] != 0 {
		return errors.New("SOCKS5 CONNECT rejected")
	}
	var addressBytes int64
	switch header[3] {
	case 1:
		addressBytes = 4
	case 4:
		addressBytes = 16
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(control, size[:]); err != nil {
			return err
		}
		addressBytes = int64(size[0])
	default:
		return errors.New("invalid SOCKS5 address")
	}
	_, err = io.CopyN(io.Discard, control, addressBytes+2)
	return err
}

func (gate *gateway) serveViaSOCKS(client net.Conn, first []byte, source *bufio.Reader) {
	fail := func() {
		io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
	}
	head := bytes.NewBuffer(append([]byte(nil), first...))
	for {
		line, err := source.ReadSlice('\n')
		if err != nil || head.Len()+len(line) > 65536 {
			return
		}
		head.Write(line)
		if bytes.Equal(line, []byte("\r\n")) {
			break
		}
	}
	reader := bufio.NewReader(io.MultiReader(head, source))
	request, err := http.ReadRequest(reader)
	if err != nil {
		fail()
		return
	}
	destination := request.Host
	if request.Method != http.MethodConnect {
		if request.URL.Scheme != "http" || request.URL.Hostname() == "" {
			fail()
			return
		}
		port := request.URL.Port()
		if port == "" {
			port = "80"
		}
		destination = net.JoinHostPort(request.URL.Hostname(), port)
	}
	upstream, err := net.DialTimeout("tcp4", gate.socks, 3*time.Second)
	if err != nil {
		fail()
		return
	}
	if !gate.admit(upstream) {
		upstream.Close()
		return
	}
	defer gate.release(upstream)
	upstream.SetDeadline(time.Now().Add(8 * time.Second))
	if err := connectSOCKS(upstream, destination); err != nil {
		fail()
		return
	}
	upstream.SetDeadline(time.Time{})
	if request.Method == http.MethodConnect {
		if _, err = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err == nil {
			relayStream(client, upstream, reader, upstream)
		}
		return
	}
	client.SetDeadline(time.Time{})
	request.Header.Del("Proxy-Authorization")
	request.Header.Del("Proxy-Connection")
	request.Close = true
	if err := request.Write(upstream); err != nil {
		fail()
		return
	}
	response, err := http.ReadResponse(bufio.NewReader(upstream), request)
	if err != nil {
		fail()
		return
	}
	defer response.Body.Close()
	response.Close = true
	response.Write(client)
}
