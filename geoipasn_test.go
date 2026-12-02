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
	"errors"
	"net"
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
	for _, tt := range tests {
		t.Run(tt.testName, func(t *testing.T) {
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

func TestGeoIPASNReaderError(t *testing.T) {
	got := geoASNOutput(nil, errors.New("fixture read error"), "2026-01-01")
	if got.Status != "lookup_error" || got.ASN != 0 || got.ASNOrg != "" || got.DatasetBuildDate != "2026-01-01" {
		t.Fatalf("unexpected lookup error result: %+v", got)
	}
}
