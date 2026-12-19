// Command trustguard-copilot bridges GitHub Copilot agent hooks with the TrustGuard
// data-plane API. GitHub Copilot invokes it per hook event (stdin JSON in, stdout JSON
// out); the binary maps each event to POST /v1/evaluate and translates the
// guard verdict into the GitHub Copilot hook contract.
//
// Subcommands:
//
//	hook     read one hook event from stdin, evaluate it, answer on stdout (default)
//	version  print the integration version
//
// The binary talks to the data plane (/v1/evaluate) with a collector API key,
// or, where the TrustSensor endpoint agent serves this hook, through the
// agent's local broker, which authenticates the device and needs no key.
// Guards, detectors and policies are configured by an admin in the
// NeuralTrust app.
package main

import (
	"fmt"
	"os"
)

const integrationVersion = "0.1.3"

func main() {
	cmd := "hook"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}

	var err error
	switch cmd {
	case "hook":
		event := ""
		if len(os.Args) > 2 {
			event = os.Args[2]
		}
		err = runHookForEvent(os.Stdin, os.Stdout, loadConfig(), event)
	case "version":
		fmt.Println(integrationVersion)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", cmd)
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "trustguard-copilot %s: %v\n", cmd, err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`trustguard-copilot — TrustGuard integration for GitHub Copilot agent hooks

Usage:
  trustguard-copilot [hook] [event]    evaluate one hook event (stdin JSON → stdout JSON)
  trustguard-copilot version           print version

Runtime configuration (env wins over ~/.trustguard/copilot.json, except when
MDM managed mode locks api_key/data_url/fail_mode/broker):
  TRUSTGUARD_DATA_URL      data-plane base URL   (default http://localhost:8081)
  TRUSTGUARD_API_KEY       org GitHub Copilot collector API key (tgk_…)
  TRUSTGUARD_FAIL_MODE     open|closed on guard errors (default open)
  TRUSTGUARD_TIMEOUT_MS    evaluate timeout in ms      (default 5000)
  TRUSTGUARD_BROKER        auto|off: evaluate through the TrustSensor agent's
                           broker where it serves Copilot (default auto)
  TRUSTGUARD_TRANSFORM_ACTION  ask|deny|allow for transform verdicts
  TRUSTGUARD_CONSUMER_ID   explicit stable consumer attribution
  TRUSTGUARD_COPILOT_CONFIG  alternative config file path
`)
}
