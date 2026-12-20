package main

import (
	"os"

	"github.com/kniajevich/tapwall/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}
