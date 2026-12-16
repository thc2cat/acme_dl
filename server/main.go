// server.go
//
// CHANGELOG :
// - v0.26 : Incrémentation du numéro de version à v0.26.
// - v0.25 : Utilisation directe de directives //go:embed sur des variables []byte pour les certificats,
//           supprimant le besoin d'un embed.FS et de .ReadFile().
// - v0.24 : Intégration des fichiers de certificats et de la clé (server.crt, server.key, ca.crt)
//           directement dans le binaire via "embed" (embed.FS) et configuration d'un listener TLS personnalisé.
// - v0.23 : Version initiale avec lecture des certificats sur le disque et mTLS.
//

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	_ "embed" // Import blank pour l'utilisation de go:embed
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const (
	CertbotBaseDir = "/etc/letsencrypt/live"
	Port           = "8443"

	Version = "acmd_dl_server v0.26"
)

//go:embed server.crt
var serverCrtPEM []byte

//go:embed server.key
var serverKeyPEM []byte

//go:embed ca.crt
var caCrtPEM []byte

var syslogger *log.Logger

// CertificateHashes represents the SHA256 hashes of the three certificate files.
type CertificateHashes struct {
	FullchainHash string `json:"fullchain_hash"`
	PrivkeyHash   string `json:"privkey_hash"`
	ChainHash     string `json:"chain_hash"`
}

// ServerResponse is used for the /api/check response.
type ServerResponse struct {
	UpdateRequired bool               `json:"update_required"`
	Message        string             `json:"message"`
	ServerHashes   *CertificateHashes `json:"server_hashes,omitempty"`
}

func init() {
	var err error
	// Setup Syslog logging with daemon facility and info priority
	syslogger, err = initSyslog()
	if err != nil {
		log.Fatalf("Failed to initialize syslog: %v", err)
	}
	syslogger.Print("Server initialized and ready to start.")
}

// calculateFileHash reads a file and returns its SHA256 hash as a hex string.
func calculateFileHash(filePath string) (string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("failed to open file %s: %w", filePath, err)
	}
	defer file.Close()

	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", fmt.Errorf("failed to hash file %s: %w", filePath, err)
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

// getDomainPath safely constructs the path to the domain's certificate files.
func getDomainPath(domain string) string {
	// Sanitize the domain to prevent directory traversal issues
	safeDomain := filepath.Base(domain)
	return filepath.Join(CertbotBaseDir, safeDomain)
}

// getCertbotHashes calculates and returns the hashes of the server's Certbot files for a given domain.
func getCertbotHashes(domain string) (*CertificateHashes, error) {
	domainPath := getDomainPath(domain)

	fullchainPath := filepath.Join(domainPath, "fullchain.pem")
	privkeyPath := filepath.Join(domainPath, "privkey.pem")
	chainPath := filepath.Join(domainPath, "chain.pem")

	fullchainHash, err := calculateFileHash(fullchainPath)
	if err != nil {
		return nil, fmt.Errorf("error hashing fullchain.pem: %w", err)
	}

	privkeyHash, err := calculateFileHash(privkeyPath)
	if err != nil {
		return nil, fmt.Errorf("error hashing privkey.pem: %w", err)
	}

	chainHash, err := calculateFileHash(chainPath)
	if err != nil {
		return nil, fmt.Errorf("error hashing chain.pem: %w", err)
	}

	return &CertificateHashes{
		FullchainHash: fullchainHash,
		PrivkeyHash:   privkeyHash,
		ChainHash:     chainHash,
	}, nil
}

// compareHashesHandler handles the client's request to check for updates.
func compareHashesHandler(w http.ResponseWriter, r *http.Request) {

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		syslogger.Printf("Client error: Invalid method %s on /api/check", r.Method)
		return
	}

	var clientData struct {
		Domain       string            `json:"domain"`
		ClientHashes CertificateHashes `json:"hashes"`
	}

	if err := json.NewDecoder(r.Body).Decode(&clientData); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		syslogger.Printf("Client error: Failed to decode JSON body: %v", err)
		return
	}

	domain := clientData.Domain

	serverHashes, err := getCertbotHashes(domain)
	if err != nil {
		http.Error(w, "Server error: Could not retrieve server hashes", http.StatusInternalServerError)
		syslogger.Printf("Server error: Failed to get server hashes for %s: %v", domain, err)
		return
	}

	// Compare client and server hashes
	updateRequired := false
	message := "Certificates are up to date."

	sourceIP := strings.Split(r.RemoteAddr, ":")[0]

	if clientData.ClientHashes.FullchainHash != serverHashes.FullchainHash ||
		clientData.ClientHashes.PrivkeyHash != serverHashes.PrivkeyHash ||
		clientData.ClientHashes.ChainHash != serverHashes.ChainHash {
		updateRequired = true
		message = "Update required: Certificate hashes differ."
		syslogger.Printf("Update required by %s (%s) for %s. Client/Server hashes differ.", sourceIP, getCN(w, r), domain)
	} else {
		syslogger.Printf("Request from %s (%s). No update required for %s. Hashes match.", sourceIP, getCN(w, r), domain)
	}

	response := ServerResponse{
		UpdateRequired: updateRequired,
		Message:        message,
	}

	if updateRequired {
		response.ServerHashes = serverHashes
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// downloadCertHandler allows direct download of a specific certificate file.
func downloadCertHandler(w http.ResponseWriter, r *http.Request) {
	pathSegments := strings.Split(r.URL.Path, "/")
	if len(pathSegments) != 4 { // Expected /download/<domain>/<filename>
		http.Error(w, "Invalid download URL format", http.StatusBadRequest)
		syslogger.Printf("Client error: Invalid URL format on /download: %s", r.URL.Path)
		return
	}

	domain := pathSegments[2]
	fileName := pathSegments[3]

	sourceIP := strings.Split(r.RemoteAddr, ":")[0]

	if fileName != "fullchain.pem" && fileName != "privkey.pem" && fileName != "chain.pem" {
		http.Error(w, "Invalid file requested", http.StatusBadRequest)
		syslogger.Printf("Client error for %s : Invalid file name requested: %s for domain %s", sourceIP, fileName, domain)
		return
	}

	filePath := filepath.Join(getDomainPath(domain), fileName)

	http.ServeFile(w, r, filePath)
	syslogger.Printf("File served: %s for domain %s via client %s", fileName, domain, sourceIP)
}

// main configures mTLS and starts the server using embedded certificates.
func main() {
	// 1. Load the server key pair directly from embedded []byte variables
	cert, err := tls.X509KeyPair(serverCrtPEM, serverKeyPEM)
	if err != nil {
		syslogger.Fatalf("Server error: Failed to load embedded X509 key pair: %v", err)
	}

	// 2. Load CA to verify client certificates (mTLS) directly from embedded []byte variable
	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(caCrtPEM) {
		syslogger.Fatalf("Server error: Failed to append CA cert")
	}

	// 3. Configure TLS with ClientAuth
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert, // Enforce mTLS
		ClientCAs:    caCertPool,
		MinVersion:   tls.VersionTLS12,
	}

	myMux := http.NewServeMux()
	myMux.HandleFunc("/api/check", compareHashesHandler)
	myMux.HandleFunc("/download/", downloadCertHandler)

	server := &http.Server{
		Addr:      ":" + Port,
		Handler:   myMux,
		TLSConfig: tlsConfig,
	}

	syslogger.Printf("Server starting %s on port %s with mTLS enforced (embedded certs)...", Version, Port)

	// 4. Create TCP listener and wrap it with TLS
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		syslogger.Fatalf("Server error: net.Listen failed: %v", err)
	}
	defer listener.Close()

	tlsListener := tls.NewListener(listener, server.TLSConfig)

	// 5. Start the server using server.Serve
	err = server.Serve(tlsListener)
	if err != nil {
		syslogger.Fatalf("Server error: server.Serve failed: %v", err)
	}
}

// getCN extracts the Common Name from the client certificate.
func getCN(w http.ResponseWriter, r *http.Request) string {
	if r.TLS == nil {
		http.Error(w, "Non-TLS connection detected.", http.StatusBadRequest)
		return ""
	}

	certs := r.TLS.PeerCertificates

	if len(certs) == 0 {
		syslogger.Printf("Error: No client certificate found.")
		http.Error(w, "Missing client certificate.", http.StatusUnauthorized)
		return ""
	}

	clientCert := certs[0]
	commonName := clientCert.Subject.CommonName

	return commonName
}
