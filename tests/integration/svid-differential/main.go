// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Command svid-differential runs the X.509-SVID conformance fixtures through
// go-spiffe and compares its verdicts with the ones the corpus records.
//
// The check is one-way. go-spiffe must not reject a case the corpus accepts.
// Where the corpus rejects and go-spiffe accepts, the case must be listed in
// the divergence file with a reason, and a listed case must still diverge.
package main

import (
	"bufio"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

// verifyAt is the fixed verification time of the chain corpus.
var verifyAt = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

// anyDomain serves the same authorities for every trust domain, as a listener
// with one client CA bundle does.
type anyDomain struct{ roots []*x509.Certificate }

func (a anyDomain) GetX509BundleForTrustDomain(td spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	return x509bundle.FromX509Authorities(td, a.roots), nil
}

// testCase is one corpus row: its key, the verdict the corpus records, the
// certificate files with the leaf first, and the authorities it chains to.
type testCase struct {
	key    string
	accept bool
	files  []string
	roots  []*x509.Certificate
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: svid-differential <fixture-dir> <divergence-file>")
		os.Exit(2)
	}
	problems, err := run(os.Args[1], os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	for _, problem := range problems {
		fmt.Println(problem)
	}
	if len(problems) > 0 {
		fmt.Printf("FAIL: %d unexplained disagreement(s) with go-spiffe\n", len(problems))
		os.Exit(1)
	}
	fmt.Println("PASS")
}

// run returns one line per unexplained disagreement.
func run(dir, divergenceFile string) ([]string, error) {
	cases, err := corpus(dir)
	if err != nil {
		return nil, err
	}
	listed, err := divergences(divergenceFile)
	if err != nil {
		return nil, err
	}
	var problems []string
	stricter := 0
	for _, c := range cases {
		goAccepts, detail, err := verify(dir, c)
		if err != nil {
			return nil, err
		}
		switch {
		case c.accept && !goAccepts:
			problems = append(problems, fmt.Sprintf("%s: the corpus accepts, go-spiffe rejects: %s", c.key, detail))
		case !c.accept && goAccepts:
			stricter++
			if _, ok := listed[c.key]; !ok {
				problems = append(problems, fmt.Sprintf("%s: the corpus rejects, go-spiffe accepts, and no divergence is listed", c.key))
			}
			delete(listed, c.key)
		default:
			if _, ok := listed[c.key]; ok {
				problems = append(problems, fmt.Sprintf("%s: listed as a divergence but go-spiffe agrees", c.key))
				delete(listed, c.key)
			}
		}
	}
	for key := range listed {
		problems = append(problems, fmt.Sprintf("%s: listed as a divergence but not in the corpus", key))
	}
	sort.Strings(problems)
	fmt.Printf("%d cases, %d where the corpus is stricter than go-spiffe\n", len(cases), stricter)
	return problems, nil
}

// verify reports whether go-spiffe accepts the case, with the SPIFFE ID or the error.
func verify(dir string, c testCase) (bool, string, error) {
	var raw [][]byte
	for _, file := range c.files {
		der, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			return false, "", err
		}
		raw = append(raw, der)
	}
	id, _, err := x509svid.ParseAndVerify(raw, anyDomain{c.roots}, x509svid.WithTime(verifyAt))
	if err != nil {
		return false, err.Error(), nil
	}
	return true, id.String(), nil
}

// corpus reads the leaf and chain manifests.
func corpus(dir string) ([]testCase, error) {
	leafRoot, err := derCertificate(filepath.Join(dir, "root.der"))
	if err != nil {
		return nil, err
	}
	chainRoots, err := pemCertificates(filepath.Join(dir, "chain", "roots.pem"))
	if err != nil {
		return nil, err
	}
	leaves, err := rows(filepath.Join(dir, "manifest.tsv"), 5)
	if err != nil {
		return nil, err
	}
	chains, err := rows(filepath.Join(dir, "chain", "manifest.tsv"), 6)
	if err != nil {
		return nil, err
	}
	var cases []testCase
	for _, f := range leaves {
		cases = append(cases, testCase{
			key:    "leaf/" + strings.TrimSuffix(f[0], ".der"),
			accept: f[3] == "accept",
			files:  []string{f[0]},
			roots:  []*x509.Certificate{leafRoot},
		})
	}
	for _, f := range chains {
		files := []string{filepath.Join("chain", f[0])}
		if f[1] != "-" {
			for _, intermediate := range strings.Split(f[1], ",") {
				files = append(files, filepath.Join("chain", intermediate))
			}
		}
		cases = append(cases, testCase{
			key:    "chain/" + strings.TrimSuffix(f[0], ".leaf.der"),
			accept: f[4] == "accept",
			files:  files,
			roots:  chainRoots,
		})
	}
	return cases, nil
}

// divergences reads the listed cases and their reasons.
func divergences(path string) (map[string]string, error) {
	listed := map[string]string{}
	lines, err := rows(path, 3)
	if err != nil {
		return nil, err
	}
	for _, f := range lines {
		if f[2] == "" {
			return nil, fmt.Errorf("%s: %s has no reason", path, f[0])
		}
		listed[f[0]] = f[2]
	}
	return listed, nil
}

// rows reads a tab-separated file with a header row and a fixed field count.
func rows(path string, fields int) ([][]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var out [][]string
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for line := 0; scanner.Scan(); line++ {
		if line == 0 {
			continue
		}
		f := strings.Split(scanner.Text(), "\t")
		if len(f) != fields {
			return nil, fmt.Errorf("%s line %d: want %d fields, got %d", path, line+1, fields, len(f))
		}
		out = append(out, f)
	}
	return out, scanner.Err()
}

func derCertificate(path string) (*x509.Certificate, error) {
	der, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func pemCertificates(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s: no certificates", path)
	}
	return certs, nil
}
