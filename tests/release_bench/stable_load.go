package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const wsRequest = "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
const wsReply = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
const requestFrame = "\x82\x81\x01\x02\x03\x04\x60"
const replyFrame = "\x82\x01a"

func origin(addr string) error {
	body := strings.Repeat("a", 1024)
	return http.ListenAndServe(addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ws" {
			if r.Method == http.MethodPost {
				io.Copy(io.Discard, r.Body)
			}
			io.WriteString(w, body)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, wsReply); err != nil {
			return
		}
		var frame [7]byte
		for {
			if _, err := io.ReadFull(rw, frame[:]); err != nil || string(frame[:]) != requestFrame {
				return
			}
			if _, err := io.WriteString(conn, replyFrame); err != nil {
				return
			}
		}
	}))
}

func tunnel(addr string, config *tls.Config) (net.Conn, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, config)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, wsRequest); err != nil {
		return nil, err
	}
	reader := bufio.NewReaderSize(conn, 512)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != 101 || response.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		return nil, fmt.Errorf("unexpected WebSocket response: %s", response.Status)
	}
	if _, err := io.WriteString(conn, requestFrame); err != nil {
		return nil, err
	}
	var frame [3]byte
	if _, err := io.ReadFull(reader, frame[:]); err != nil {
		return nil, err
	}
	if string(frame[:]) != replyFrame {
		return nil, fmt.Errorf("incorrect echo")
	}
	ok = true
	return conn, nil
}

func client(addr string, limit int, certPath string) error {
	cert, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		return fmt.Errorf("could not load local certificate")
	}
	config := &tls.Config{ServerName: "localhost", RootCAs: roots}
	type result struct {
		conn net.Conn
		err  error
	}
	held := make([]net.Conn, 0, limit)
	for len(held) < limit {
		info, err := os.ReadFile("/proc/meminfo")
		if err != nil {
			return err
		}
		_, available, ok := strings.Cut(string(info), "MemAvailable:")
		if !ok {
			return fmt.Errorf("MemAvailable missing")
		}
		free, err := strconv.Atoi(strings.Fields(available)[0])
		if err != nil || free < 700*1024 {
			break
		}
		count := min(64, limit-len(held))
		batch := make(chan result, count)
		for range count {
			go func() {
				conn, err := tunnel(addr, config)
				batch <- result{conn, err}
			}()
		}
		for range count {
			outcome := <-batch
			if outcome.err != nil {
				return outcome.err
			}
			held = append(held, outcome.conn)
		}
	}
	fmt.Println(len(held))
	_, err = bufio.NewReader(os.Stdin).ReadString('\n')
	return err
}

func main() {
	addr := net.JoinHostPort("127.0.0.1", os.Args[2])
	if os.Args[1] == "origin" {
		log.Fatal(origin(addr))
	}
	count, err := strconv.Atoi(os.Args[3])
	if err != nil {
		log.Fatal(err)
	}
	if err := client(addr, count, os.Args[4]); err != nil {
		log.Fatal(err)
	}
}
