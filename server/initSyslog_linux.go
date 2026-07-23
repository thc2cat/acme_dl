//go:build !windows

package main

import (
	"log"
	"log/syslog"
)

func initSyslog() (*log.Logger, error) {
	return syslog.NewLogger(syslog.LOG_INFO|syslog.LOG_DAEMON, log.LstdFlags)
}
