/*
 * ZAnnotate Copyright 2025 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing
 * permissions and limitations under the License.
 */

package zannotate

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestGeoIPASNAnnotator(t *testing.T) {
	tests := []struct {
		testName       string
		ipAddr         net.IP
		expectedResult *GeoIPASNOutput
	}{
		{
			testName: "Positive Test Case, IPv4",
			ipAddr:   net.ParseIP("1.1.1.1"),
			expectedResult: &GeoIPASNOutput{
				ASN: 13335, ASNOrg: "CLOUDFLARENET", Status: "match",
			},
		}, {
			testName: "Positive Test Case, IPv6",
			ipAddr:   net.ParseIP("2606:4700:4700::1111"),
			expectedResult: &GeoIPASNOutput{
				ASN: 13335, ASNOrg: "CLOUDFLARENET", Status: "match",
			},
		}, {
			testName:       "Negative Test Case, Invalid IP",
			ipAddr:         net.ParseIP("999.999.999.999"),
			expectedResult: &GeoIPASNOutput{Status: "lookup_error"},
		}, {
			testName:       "Negative Test Case, Private IP",
			ipAddr:         net.ParseIP("127.0.0.1"),
			expectedResult: &GeoIPASNOutput{Status: "miss"},
		},
	}
	factory := &GeoIPASNAnnotatorFactory{
		Path: "./data-snapshots/geolite2_asn.mmdb",
		Mode: "mmap",
	}
	err := factory.Initialize(nil)
	if err != nil {
		t.Fatalf("Failed to initialize factory: %v", err)
	}
	for _, mode := range []string{"mmap", "memory"} {
		factory.Mode = mode
		for _, tt := range tests {
			t.Run(mode+"/"+tt.testName, func(t *testing.T) {
				annotator := factory.MakeAnnotator(0).(*GeoIPASNAnnotator)
				err = annotator.Initialize()
				if err != nil {
					t.Fatalf("Failed to initialize annotator: %v", err)
				}
				t.Cleanup(func() { _ = annotator.Close() })
				result := annotator.Annotate(tt.ipAddr)
				actual := result.(*GeoIPASNOutput)
				if actual.DatasetBuildDate == "" {
					t.Fatal("expected the fixture database build date")
				}
				tt.expectedResult.DatasetBuildDate = actual.DatasetBuildDate
				if !reflect.DeepEqual(actual, tt.expectedResult) {
					t.Errorf("Annotating IP %s gave = %v; expected: %v", tt.ipAddr, actual, tt.expectedResult)
				}
			})
		}
	}
}

func TestGeoIPASNReaderError(t *testing.T) {
	annotator := &GeoIPASNAnnotator{Factory: &GeoIPASNAnnotatorFactory{
		Path: "data-snapshots/geolite2_asn.mmdb", Mode: "memory",
	}}
	if err := annotator.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := annotator.Close(); err != nil {
		t.Fatal(err)
	}
	got := annotator.Annotate(net.ParseIP("1.1.1.1")).(*GeoIPASNOutput)
	if got.Status != "lookup_error" || got.ASN != 0 || got.ASNOrg != "" || got.DatasetBuildDate == "" {
		t.Fatalf("unexpected lookup error result: %+v", got)
	}
}

func TestGeoIPASNPresentRecordWithoutASN(t *testing.T) {
	input, err := os.ReadFile("data-snapshots/geolite2_asn.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	key, replacement := []byte("autonomous_system_number"), []byte("autonomous_system_hidden")
	if len(key) != len(replacement) || !bytes.Contains(input, key) {
		t.Fatal("fixture requires an existing ASN key and an equal-length replacement")
	}
	path := filepath.Join(t.TempDir(), "without-asn.mmdb")
	if err := os.WriteFile(path, bytes.ReplaceAll(input, key, replacement), 0600); err != nil {
		t.Fatal(err)
	}
	annotator := &GeoIPASNAnnotator{Factory: &GeoIPASNAnnotatorFactory{Path: path, Mode: "memory"}}
	if err := annotator.Initialize(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = annotator.Close() })
	ip := netip.MustParseAddr("1.1.1.1")
	if !annotator.Reader.Lookup(ip).Found() {
		t.Fatal("fixture did not retain its search-tree record")
	}
	got := annotator.Annotate(ip.AsSlice()).(*GeoIPASNOutput)
	if got.Status != "lookup_error" || got.ASN != 0 || got.ASNOrg != "" {
		t.Fatalf("matched record without a usable ASN was misclassified: %+v", got)
	}
}

func TestGeoIPASNRejectsWrongDatabase(t *testing.T) {
	annotator := &GeoIPASNAnnotator{Factory: &GeoIPASNAnnotatorFactory{
		Path: "data-snapshots/geolite2_country.mmdb", Mode: "mmap",
	}}
	if err := annotator.Initialize(); err == nil {
		_ = annotator.Close()
		t.Fatal("wrong database type was accepted")
	}
}
