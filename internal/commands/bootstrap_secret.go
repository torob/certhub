package commands

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// secretFlags are the flags that name the source of one secret input. The flag
// with the secret itself stays for existing scripts, but every local user can
// read it in the process list, so read prints a warning for it.
type secretFlags struct {
	name string // flag name and prefix, for example "password"

	value    string
	valueSet bool
	stdin    bool
	env      string
	envSet   bool
	file     string
	fileSet  bool
}

func (f *secretFlags) register(cmd *cobra.Command, name, description string) {
	f.name = name
	flags := cmd.Flags()
	flags.StringVar(&f.value, name, "", fmt.Sprintf("%s; other local users can read it in the process list, so prefer --%s-stdin, --%s-env, or --%s-file", description, name, name, name))
	flags.BoolVar(&f.stdin, name+"-stdin", false, "read the "+description+" from stdin")
	flags.StringVar(&f.env, name+"-env", "", "name of the environment variable that holds the "+description)
	flags.StringVar(&f.file, name+"-file", "", "path of a file that holds the "+description+"; only its owner may have access")
}

// parsed stores which flags are present. An empty value, for example from an
// unset shell variable, still selects its source, which then fails.
func (f *secretFlags) parsed(cmd *cobra.Command) {
	f.valueSet = cmd.Flags().Changed(f.name)
	f.envSet = cmd.Flags().Changed(f.name + "-env")
	f.fileSet = cmd.Flags().Changed(f.name + "-file")
}

func (f *secretFlags) selected() int {
	count := 0
	for _, set := range []bool{f.valueSet, f.stdin, f.envSet, f.fileSet} {
		if set {
			count++
		}
	}
	return count
}

// read returns the secret of the selected source, or nil when no source is
// selected.
func (f *secretFlags) read(r ServerRunner) (*string, error) {
	switch f.selected() {
	case 0:
		return nil, nil
	case 1:
	default:
		return nil, fmt.Errorf("at most one %s source may be selected", f.name)
	}
	var value string
	switch {
	case f.stdin:
		data, err := io.ReadAll(r.Stdin)
		if err != nil {
			return nil, fmt.Errorf("--%s-stdin: read failed", f.name)
		}
		value = strings.TrimRight(string(data), "\r\n")
		if value == "" {
			return nil, fmt.Errorf("--%s-stdin: stdin is empty", f.name)
		}
	case f.envSet:
		value = strings.TrimRight(os.Getenv(f.env), "\r\n")
		if value == "" {
			return nil, fmt.Errorf("--%s-env: environment variable is missing or empty", f.name)
		}
	case f.fileSet:
		data, err := readProtectedSecretFile("--"+f.name+"-file", f.file)
		if err != nil {
			return nil, err
		}
		value = strings.TrimRight(string(data), "\r\n")
		if value == "" {
			return nil, fmt.Errorf("--%s-file: file is empty", f.name)
		}
	default:
		value = f.value
		fmt.Fprintf(r.Stderr, "warning: other local users can read the value of --%s in the process list; use --%s-stdin, --%s-env, or --%s-file\n", f.name, f.name, f.name, f.name)
	}
	return &value, nil
}

// rejectInteractive refuses the stdin source together with --interactive,
// because the prompts read their answers from stdin.
func (f *secretFlags) rejectInteractive() error {
	if f.stdin {
		return errors.New("interactive bootstrap does not support --" + f.name + "-stdin")
	}
	return nil
}
