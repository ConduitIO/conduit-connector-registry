// Command check-identity-patterns runs every publisher.expectedIdentityPattern
// in index/connectors and index/processors through conduit's own
// trust.ValidateIdentityPattern, the check the shipped client applies before it
// trusts a pattern (pkg/registry/trustverifier.go). The Python validator cannot
// stand in for it: an alternation that Python accepts fails the Go check, and
// the client then fails closed on every install of that name.
//
// It fails closed: an unreadable file, an unparsable entry, an empty pattern, or
// no entries at all is an error. Usage: check-identity-patterns <index dir>.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/conduitio/conduit/pkg/registry/trust"
)

type entry struct {
	Name      string `json:"name"`
	Publisher struct {
		ExpectedIdentityPattern string `json:"expectedIdentityPattern"`
	} `json:"publisher"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: check-identity-patterns <index dir>")
		os.Exit(2)
	}
	var files []string
	for _, kind := range []string{"connectors", "processors"} {
		m, err := filepath.Glob(filepath.Join(os.Args[1], kind, "*.json"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		files = append(files, m...)
	}
	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "no entry files found")
		os.Exit(1)
	}
	failed := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		var e entry
		if err == nil {
			err = json.Unmarshal(b, &e)
		}
		if err != nil {
			fmt.Printf("::error::%s: unreadable entry: %v\n", f, err)
			os.Exit(1)
		}
		if err := trust.ValidateIdentityPattern(e.Publisher.ExpectedIdentityPattern); err != nil {
			fmt.Printf("::error::%s: %v\n", f, err)
			failed++
		}
	}
	if failed > 0 {
		// Exit 3 means "a pattern was rejected by ValidateIdentityPattern", distinct
		// from 1 (could not run), so a driver can tell rejection from breakage.
		os.Exit(3)
	}
	fmt.Printf("%d identity patterns pass trust.ValidateIdentityPattern\n", len(files))
}
