// SPDX-License-Identifier: AGPL-3.0-only

// Command mock runs a TLS mock of the Keycloak device/password/refresh/revoke
// endpoints and the PlayOS account API for daemon contract tests.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/mock"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18443", "listen address")
	caOut := flag.String("ca-out", "", "write the test CA certificate PEM to this path")
	realm := flag.String("realm", "playos", "realm")
	tenant := flag.String("tenant", "playos", "tenant claim")
	username := flag.String("username", "player1", "test username")
	password := flag.String("password", "PlayerPass123!", "test password")
	sub := flag.String("sub", "acct-1", "test account sub")
	interval := flag.Int("interval", 5, "device poll interval seconds")
	expiresIn := flag.Int("expires-in", 600, "device code lifespan seconds")
	ticketSeedB64 := flag.String("ticket-seed", "", "base64url 32-byte ticket Ed25519 seed")
	certOut := flag.String("cert-out", "", "optional server cert PEM output (for debugging)")
	flag.Parse()

	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	if *ticketSeedB64 != "" {
		b, err := base64.RawURLEncoding.DecodeString(*ticketSeedB64)
		if err != nil || len(b) != 32 {
			log.Fatalf("mock: invalid --ticket-seed")
		}
		seed = b
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("mock: listen: %v", err)
	}
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	baseURL := "https://" + net.JoinHostPort(host, port)

	caCert, leafCert, err := makeCerts()
	if err != nil {
		log.Fatalf("mock: certs: %v", err)
	}
	if *caOut != "" {
		if err := os.WriteFile(*caOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}), 0600); err != nil {
			log.Fatalf("mock: write CA: %v", err)
		}
	}
	if *certOut != "" {
		_ = os.WriteFile(*certOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafCert.Raw}), 0644)
	}
	mux, _, err := mock.New(mock.Config{
		BaseURL: baseURL, Realm: *realm, Tenant: *tenant,
		Username: *username, Password: *password, Sub: *sub, Email: *username + "@example.com",
		Interval: *interval, ExpiresIn: *expiresIn, TicketSeed: seed,
	})
	if err != nil {
		log.Fatalf("mock: %v", err)
	}
	srv := &http.Server{
		Handler: mux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{leafCert.Raw},
				PrivateKey:  leafKey,
			}},
			MinVersion: tls.VersionTLS12,
		},
		ReadHeaderTimeout: 5 * time.Second,
	}
	fmt.Printf("READY %s\n", baseURL)
	_ = os.Stdout.Sync()
	if err := srv.ServeTLS(ln, "", ""); err != nil && err != http.ErrServerClosed {
		log.Fatalf("mock: %v", err)
	}
}

var leafKey *ecdsa.PrivateKey

func makeCerts() (*x509.Certificate, *x509.Certificate, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PlayOS Mock CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, err
	}
	leafKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "playos-mock"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	return caCert, leafCert, err
}
