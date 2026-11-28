// Copyright 2026 The gows Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gows_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"
)

const readmeGoBlocks = 4

func TestREADMECodeBlocksCompile(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go vet for each README example")
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	startFence := regexp.MustCompile("(?m)^ {0,3}```go[ \t]*\r?\n")
	goFence := regexp.MustCompile("(?m)^[ \t>]*(?:`{3,}|~{3,})[ \t]*go(?:[ \t][^\r\n]*)?\r?(?:\n|$)")
	for _, match := range goFence.FindAllIndex(readme, -1) {
		if !startFence.Match(readme[match[0]:match[1]]) {
			line := 1 + bytes.Count(readme[:match[0]], []byte{'\n'})
			t.Fatalf("README.md:%d: every Go example must be a top-level block opened with exactly three backticks followed by go", line)
		}
	}
	blocks := startFence.Split(string(readme), -1)[1:]
	if len(blocks) != readmeGoBlocks {
		t.Fatalf("README.md has %d Go blocks, want %d", len(blocks), readmeGoBlocks)
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	mod := fmt.Sprintf("module readme\n\ngo 1.26\n\nrequire github.com/zchee/gows v0.0.0\nreplace github.com/zchee/gows => %q\n", filepath.ToSlash(root))
	endFence := regexp.MustCompile("(?m)^ {0,3}`{3,}[ \t]*\r?$")
	for i, block := range blocks {
		t.Run(fmt.Sprintf("block_%d", i+1), func(t *testing.T) {
			end := endFence.FindStringIndex(block)
			if end == nil {
				t.Fatal("missing closing fence in README.md")
			}
			dir := t.TempDir()
			for name, contents := range map[string]string{
				"go.mod":  mod,
				"main.go": block[:end[0]],
				// Vet accepts library packages and does not link an executable.
				"entrypoint.go": "package main\nvar _ func() = main\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), filepath.Join(runtime.GOROOT(), "bin", "go"), "vet", ".")
			cmd.Dir = dir
			cmd.Env = append(cmd.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("go vet: %v\n%s", err, out)
			}
		})
	}
}
