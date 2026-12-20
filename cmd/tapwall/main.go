package main

import (
	"fmt"
	"os"
)

const version = "0.1.0-dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Printf("tapwall %s\n", version)
		return 0
	case "help", "--help", "-h":
		printUsage()
		return 0
	case "record", "replay", "diff", "inspect":
		fmt.Fprintf(os.Stderr, "tapwall: command %q is scheduled for Day 6 wiring\n", args[0])
		return 2
	default:
		fmt.Fprintf(os.Stderr, "tapwall: unknown command %q\n\n", args[0])
		printUsage()
		return 2
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `tapwall - adaptive zero-config replay firewall

Usage:
  tapwall record  [flags] [-- <cmd> [args...]]
  tapwall replay  [flags] <cassette.twc> [-- <cmd> [args...]]
  tapwall diff    [flags] <a.twc> <b.twc>
  tapwall inspect [flags] <cassette.twc>
  tapwall version`)
}
