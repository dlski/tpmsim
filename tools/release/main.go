// Command release checks one product module before tagging. It neither edits
// go.mod nor publishes anything. Development builds may use sibling modules.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

const repo = "github.com/dlski/tpmsim/"

type manifest struct {
	Module  struct{ Path string }
	Require []struct {
		Path, Version string
		Indirect      bool
	}
	Replace, Exclude []json.RawMessage
}

func check(dir string, data []byte) error {
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	if m.Module.Path != repo+dir {
		return fmt.Errorf("module path %q, want %q", m.Module.Path, repo+dir)
	}
	if len(m.Replace) != 0 || len(m.Exclude) != 0 {
		return fmt.Errorf("remove replace and exclude directives before tagging %s", dir)
	}
	coreVersion := ""
	for _, dep := range m.Require {
		if !strings.HasPrefix(dep.Path, repo) {
			continue
		}
		if dir != "tpmaudit" || dep.Path != repo+"tpmsim" || dep.Indirect {
			return fmt.Errorf("unexpected sibling dependency %s", dep.Path)
		}
		coreVersion = dep.Version
	}
	// Expect the JSON from go mod edit. Allow prerelease tags but reject
	// the development placeholder and timestamped pseudo-versions.
	if dir == "tpmaudit" {
		pseudo := regexp.MustCompile(`[-.][0-9]{14}-[a-f0-9]+$`)
		if coreVersion == "" || coreVersion == "v0.0.0" || pseudo.MatchString(coreVersion) {
			return fmt.Errorf("pin a tagged core version before releasing the viewer, got %q", coreVersion)
		}
	}
	return nil
}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 2 || (os.Args[1] != "tpmsim" && os.Args[1] != "tpmaudit") {
		log.Fatal("usage: go run tools/release/main.go tpmsim|tpmaudit")
	}
	dir := os.Args[1]
	cmd := exec.Command("go", "-C", dir, "mod", "edit", "-json")
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		log.Fatal(err)
	}
	if err := check(dir, data); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s module manifest ready for release checks\n", dir)
}
