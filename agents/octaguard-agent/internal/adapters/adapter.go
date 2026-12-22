package adapters

import (
	"fmt"
	"log"
	"regexp"
	"runtime"
)

type OSAdapter interface {
	Name() string
	Execute(action string, params map[string]interface{}) error
}

var domainRx = regexp.MustCompile(`^(?i)[a-z0-9-]+(\.[a-z0-9-]+)+$`)

func Detect() OSAdapter {
	switch runtime.GOOS {
	case "windows":
		return &windowsAdapter{}
	case "darwin":
		return &darwinAdapter{}
	default:
		return &linuxAdapter{}
	}
}

func validateDomainList(params map[string]interface{}) ([]string, error) {
	raw, ok := params["domains"].([]interface{})
	if !ok {
		return nil, fmt.Errorf("missing domains list")
	}
	var clean []string
	for _, item := range raw {
		s, ok := item.(string)
		if !ok || !domainRx.MatchString(s) {
			return nil, fmt.Errorf("rejected unsafe domain value")
		}
		clean = append(clean, s)
	}
	return clean, nil
}

type windowsAdapter struct{}

func (w *windowsAdapter) Name() string { return "windows" }
func (w *windowsAdapter) Execute(action string, params map[string]interface{}) error {
	log.Printf("[adapter:windows] action=%s (WMI/SetupAPI, WFP/hosts, LockWorkStation, ExitWindowsEx)", action)
	if action == "sync_web_rules" {
		_, err := validateDomainList(params)
		return err
	}
	return nil
}

type darwinAdapter struct{}

func (d *darwinAdapter) Name() string { return "darwin" }
func (d *darwinAdapter) Execute(action string, params map[string]interface{}) error {
	log.Printf("[adapter:darwin] action=%s (IOKit/diskutil, /etc/hosts + pfctl + dscacheutil, pmset)", action)
	if action == "sync_web_rules" {
		_, err := validateDomainList(params)
		return err
	}
	return nil
}

type linuxAdapter struct{}

func (l *linuxAdapter) Name() string { return "linux" }
func (l *linuxAdapter) Execute(action string, params map[string]interface{}) error {
	log.Printf("[adapter:linux] action=%s (udev rules, /etc/hosts + nftables + resolvectl, loginctl)", action)
	if action == "sync_web_rules" {
		_, err := validateDomainList(params)
		return err
	}
	return nil
}
