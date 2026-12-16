// client.go
//
// Version: v0.26
// Changelog:
// - v0.26 : Embarquement du certificat CA (tls/ca.crt) directement dans le binaire et correction du Printf de log.
// - v0.25 : Embarquement des certificats client (client.crt et client.key) et vérification de leur validité au démarrage.
// - v0.24 (2026-06-07) : Ajout de l'option -debug pour rediriger les logs vers la sortie d'erreur standard (os.Stderr).

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

//go:embed client.crt
var clientCertPEM []byte

//go:embed client.key
var clientKeyPEM []byte

//go:embed ca.crt
var caCertPEM []byte

const (
	CertbotBaseDir = "/etc/letsencrypt/live"

	// **MUST BE CHANGED**
	// ServerURL = "https://cert-server.example.com:8443"
	ServerURL = "https://acme-dl.si.uvsq.fr:8443"

	AppVersion = "v0.26"
)

var syslogger *log.Logger
var debugMode bool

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

// checkCertificateExpiration vérifie la date d'expiration du certificat client embarqué.
func checkCertificateExpiration() {
	block, _ := pem.Decode(clientCertPEM)
	if block == nil {
		fmt.Fprintln(os.Stderr, "Erreur : impossible de décoder le certificat client PEM embarqué.")
		os.Exit(1)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Erreur : impossible d'analyser le certificat client : %v\n", err)
		os.Exit(1)
	}

	now := time.Now()

	// Si le certificat est expiré
	if now.After(cert.NotAfter) {
		fmt.Println("Le certificat client a expiré. Le client doit être mis à jour.")
		os.Exit(1)
	}

	// Si il reste moins d'un mois avant expiration
	oneMonthBefore := now.AddDate(0, 1, 0)
	if cert.NotAfter.Before(oneMonthBefore) {
		fmt.Printf("AVERTISSEMENT : Le certificat client expire bientôt (le %s).\n", cert.NotAfter.Format("02/01/2006 15:04:05"))
	}
}

// calculateFileHash reads a file and returns its SHA256 hash as a hex string.
func calculateFileHash(filePath string) (string, error) {
	file, err := os.Open(filePath)
	if os.IsNotExist(err) {
		// Return a zero hash if the file doesn't exist (signals a required update)
		return hex.EncodeToString(make([]byte, 32)), nil // 32 bytes for SHA256
	}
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

// getLocalCertbotHashes calculates and returns the hashes of the local Certbot files for a given domain.
func getLocalCertbotHashes(domain string) (*CertificateHashes, error) {
	domainPath := filepath.Join(CertbotBaseDir, domain)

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

// getTLSClient creates an HTTP client configured for mTLS using embedded cert, key, and CA.
func getTLSClient() (*http.Client, error) {
	// Load client cert and key from embedded variables
	cert, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to load embedded client key pair: %w", err)
	}

	// Load CA cert from embedded variable
	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(caCertPEM) {
		return nil, fmt.Errorf("failed to append embedded CA cert")
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caCertPool,
		MinVersion:   tls.VersionTLS12,
	}

	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
	}, nil
}

// downloadAndSaveFile downloads a file from the server and saves it locally.
func downloadAndSaveFile(client *http.Client, domain, fileName, localPath string) error {
	downloadURL := fmt.Sprintf("%s/download/%s/%s", ServerURL, domain, fileName)

	resp, err := client.Get(downloadURL)
	if err != nil {
		return fmt.Errorf("failed to download %s: %w", fileName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("failed to download %s, server returned status %d: %s", fileName, resp.StatusCode, string(bodyBytes))
	}

	// Ensure the directory exists
	dir := filepath.Dir(localPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", dir, err)
	}

	// Save the file
	out, err := os.Create(localPath)
	if err != nil {
		return fmt.Errorf("failed to create local file %s: %w", localPath, err)
	}
	defer out.Close()

	_, err = io.Copy(out, resp.Body)
	if err != nil {
		return fmt.Errorf("failed to save downloaded content to %s: %w", localPath, err)
	}

	// Set file permissions to 600
	err = os.Chmod(localPath, os.FileMode(0600))
	if err != nil {
		log.Fatalf("Erreur lors de la modification des permissions (chmod): %v", err)
	}

	syslogger.Printf("Successfully downloaded and saved: %s", localPath)
	return nil
}

func main() {
	// Définition de l'option -debug
	flag.BoolVar(&debugMode, "debug", false, "Envoyer les logs vers la sortie d'erreur standard au lieu de syslog")
	flag.Parse()

	// Vérification de la date d'expiration du certificat embarqué au lancement
	checkCertificateExpiration()

	// Récupérer les arguments positionnels restants (le nom de domaine)
	args := flag.Args()
	if len(args) != 1 {
		fmt.Fprintf(os.Stderr, "Usage: %s [-debug] <domain_name>\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Version: %s\n", AppVersion)
		flag.PrintDefaults()
		os.Exit(1)
	}
	domain := args[0]

	// Initialisation du logger en fonction du mode debug
	var err error
	if debugMode {
		syslogger = log.New(os.Stderr, "[DEBUG] ", log.LstdFlags|log.Lshortfile)
	} else {
		syslogger, err = initSyslog()
		if err != nil {
			log.Fatalf("Failed to initialize syslog: %v", err)
		}
	}

	syslogger.Printf("Client initialized (Version: %s)", AppVersion)

	var ErrorCount int

	// 1. Calculate local hashes
	localHashes, err := getLocalCertbotHashes(domain)
	if err != nil {
		syslogger.Fatalf("Client error: Failed to calculate local hashes for %s: %v", domain, err)
	}
	syslogger.Printf("Local hashes for %s calculated: Fullchain=%s...", domain, localHashes.FullchainHash[:8])

	// 2. Setup mTLS Client
	client, err := getTLSClient()
	if err != nil {
		syslogger.Fatalf("Client error: Failed to setup mTLS client: %v", err)
	}

	// 3. Prepare and send check request
	checkURL := fmt.Sprintf("%s/api/check", ServerURL)
	requestBody, _ := json.Marshal(map[string]interface{}{
		"domain": domain,
		"hashes": localHashes,
	})

	resp, err := client.Post(checkURL, "application/json", bytes.NewBuffer(requestBody))
	if err != nil {
		syslogger.Fatalf("Client error: Failed to connect or send check request to server: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		syslogger.Fatalf("Client error: Server returned non-OK status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var serverResponse ServerResponse
	if err := json.NewDecoder(resp.Body).Decode(&serverResponse); err != nil {
		syslogger.Fatalf("Client error: Failed to decode server response: %v", err)
		ErrorCount++
	}

	syslogger.Printf("Server response: %s", serverResponse.Message)

	// 4. Conditional Update
	if serverResponse.UpdateRequired {
		syslogger.Printf("Update required. Starting download process for %s...", domain)

		certFiles := []string{"fullchain.pem", "privkey.pem", "chain.pem"}
		domainPath := filepath.Join(CertbotBaseDir, domain)

		// Download and replace all three files atomically (sequentially in this implementation)
		for _, fileName := range certFiles {
			localFilePath := filepath.Join(domainPath, fileName)
			if err := downloadAndSaveFile(client, domain, fileName, localFilePath); err != nil {
				syslogger.Fatalf("Client error: Failed to download and save %s: %v", fileName, err)
				ErrorCount++
			}
		}

		syslogger.Printf("SUCCESS: All certificates for %s updated successfully.", domain)
	} else {
		syslogger.Printf("Skipping update for %s. Certificates are current.", domain)
	}
	if ErrorCount > 0 {
		fmt.Printf("Completed with %d errors. Check logs for details.\n", ErrorCount)
	}
}
