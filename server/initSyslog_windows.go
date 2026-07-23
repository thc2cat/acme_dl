//go:build windows
// +build windows

package main

import (
	"log"
	"os"
)

func initSyslog() (*log.Logger, error) {
	// log.New prend trois arguments :
	// 1. L'io.Writer (ici, os.Stdout)
	// 2. Le préfixe (chaîne de caractères à ajouter au début de chaque ligne)
	// 3. Les drapeaux (flags) qui définissent le format de l'horodatage, etc.

	logger := log.New(os.Stdout, "[APP_INFO] ", log.Ldate|log.Ltime|log.Lshortfile)
	return logger, nil
}
