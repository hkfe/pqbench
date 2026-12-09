// Command goserver is a minimal Go crypto/tls server for the interop matrix (docs/INTEROP.md).
//
// It uses crypto/tls defaults (TLS 1.2 and 1.3, or TLS 1.2 only with -tls12; the default curve preferences of the Go
// release it is built with) and logs every handshake outcome on stderr, one line per
// connection, so the matrix can attach the server's own reason to each probe.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:4436", "listen address")
	cert := flag.String("cert", "", "PEM certificate chain")
	key := flag.String("key", "", "PEM private key")
	tls12 := flag.Bool("tls12", false, "TLS 1.2 only (MaxVersion = TLS 1.2)")
	flag.Parse()

	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatalf("load key pair: %v", err)
	}
	cfg := &tls.Config{
		Certificates:           []tls.Certificate{pair},
		SessionTicketsDisabled: true,
	}
	if *tls12 {
		cfg.MaxVersion = tls.VersionTLS12
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	fmt.Fprintf(os.Stderr, "READY %s go=%s\n", ln.Addr(), runtime.Version())
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go serve(tls.Server(c, cfg))
	}
}

func serve(c *tls.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: handshake error: %v\n", c.RemoteAddr(), err)
		return
	}
	st := c.ConnectionState()
	fmt.Fprintf(os.Stderr, "%s: handshake ok version=%x group=%v\n", c.RemoteAddr(), st.Version, st.CurveID)
}
