package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCLIHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_CLI_HELPER") != "1" {
		return
	}
	fmt.Fprintln(os.Stdout, `{"ok":true}`)
	os.Exit(0)
}

func TestCLI_VersionHelpAndSplitDashDash(t *testing.T) {
	if code := Run([]string{"version"}); code != 0 {
		t.Fatalf("version exit=%d", code)
	}
	if code := Run([]string{"help"}); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	if code := Run([]string{"no-such-cmd"}); code != 2 {
		t.Fatalf("unknown cmd exit=%d, want 2", code)
	}

	f, c := splitDashDash([]string{"-o", "a.twc", "--", "sh", "-c", "echo hi"})
	if !reflect.DeepEqual(f, []string{"-o", "a.twc"}) || !reflect.DeepEqual(c, []string{"sh", "-c", "echo hi"}) {
		t.Fatalf("splitDashDash mismatch: f=%v c=%v", f, c)
	}
}

func TestCLI_RecordGuardInspectDiffRepair(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_CLI_HELPER", "1")
	casPath := filepath.Join(t.TempDir(), "cli.twc")

	if code := Run([]string{"record", "-o", casPath, "--cap", "5.0", "--", exe, "-test.run=^TestCLIHelperProcess$"}); code != 0 {
		t.Fatalf("record exit=%d", code)
	}
	// Guard mode runs without writing any cassette file when -o is omitted.
	if code := Run([]string{"guard", "--cap", "2.0", "--max-calls", "5", "--", exe, "-test.run=^TestCLIHelperProcess$"}); code != 0 {
		t.Fatalf("guard exit=%d", code)
	}
	if code := Run([]string{"inspect", casPath}); code != 0 {
		t.Fatalf("inspect exit=%d", code)
	}
	if code := Run([]string{"diff", casPath, casPath}); code != 0 {
		t.Fatalf("self diff exit=%d", code)
	}
	if code := Run([]string{"repair", casPath}); code != 0 {
		t.Fatalf("repair exit=%d", code)
	}
}
