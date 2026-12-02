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
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
	log "github.com/sirupsen/logrus"
)

type GeoIPASNOutput struct {
	ASN              uint   `json:"asn,omitempty"`
	ASNOrg           string `json:"org,omitempty"`
	Status           string `json:"status"`
	DatasetBuildDate string `json:"dataset_build_date,omitempty"`
}

type GeoIPASNAnnotatorFactory struct {
	BasePluginConf
	Path string
	Mode string
}

type GeoIPASNAnnotator struct {
	Factory          *GeoIPASNAnnotatorFactory
	Reader           *maxminddb.Reader
	Id               int
	datasetBuildDate string
}

func (fact *GeoIPASNAnnotatorFactory) GroupName() string { return "GeoASN" }

func (fact *GeoIPASNAnnotatorFactory) AddFlags(flags *flag.FlagSet) {
	flags.BoolVar(&fact.Enabled, "geoasn", false, "annotate with Maxmind GeoLite/GeoIP ASN data")
	flags.StringVar(&fact.Path, "geoasn-database", "", "path to Maxmind ASN database")
	flags.StringVar(&fact.Mode, "geoasn-mode", "mmap", "how to open database: 'mmap' or 'memory'")
	flags.IntVar(&fact.Threads, "geoasn-threads", 5, "how many processing threads to use")
}

func (fact *GeoIPASNAnnotatorFactory) IsEnabled() bool {
	return fact.Enabled
}

func (fact *GeoIPASNAnnotatorFactory) GetWorkers() int {
	return fact.Threads
}

func (fact *GeoIPASNAnnotatorFactory) MakeAnnotator(i int) Annotator {
	var v GeoIPASNAnnotator
	v.Factory = fact
	v.Id = i
	return &v
}

func (fact *GeoIPASNAnnotatorFactory) Initialize(_ *GlobalConf) error {
	if fact.Path == "" {
		log.Fatal("no GeoIP ASN database provided")
	}
	log.Info("Will add ASNs using ", fact.Path)
	return nil
}

func (fact *GeoIPASNAnnotatorFactory) Close() error {
	return nil
}

func (anno *GeoIPASNAnnotator) Initialize() error {
	var db *maxminddb.Reader
	var err error
	switch anno.Factory.Mode {
	case "memory":
		var contents []byte
		contents, err = os.ReadFile(anno.Factory.Path)
		if err != nil {
			return fmt.Errorf("unable to open maxmind geoIP ASN database (memory): %w", err)
		}
		db, err = maxminddb.OpenBytes(contents)
	case "mmap":
		db, err = maxminddb.Open(anno.Factory.Path)
	default:
		return fmt.Errorf("unrecognized geoIP ASN mode: %s", anno.Factory.Mode)
	}
	if err != nil {
		return fmt.Errorf("unable to load maxmind geoIP ASN database: %w", err)
	}
	switch db.Metadata.DatabaseType {
	case "GeoLite2-ASN", "DBIP-ASN-Lite (compat=GeoLite2-ASN)", "GeoIP2-ISP", "GeoIP2-Precision-ISP":
	default:
		_ = db.Close()
		return fmt.Errorf("database type %q does not support ASN lookups", db.Metadata.DatabaseType)
	}
	anno.Reader = db
	epoch := uint64(db.Metadata.BuildEpoch)
	if epoch > 0 && epoch <= 253402300799 {
		anno.datasetBuildDate = time.Unix(int64(epoch), 0).UTC().Format(time.DateOnly)
	}
	return nil
}

func (anno *GeoIPASNAnnotator) GetFieldName() string {
	return "geoasn"
}

func (anno *GeoIPASNAnnotator) Annotate(ip net.IP) interface{} {
	output := &GeoIPASNOutput{Status: "lookup_error", DatasetBuildDate: anno.datasetBuildDate}
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return output
	}
	result := anno.Reader.Lookup(address.Unmap())
	if result.Err() != nil {
		return output
	}
	if !result.Found() {
		output.Status = "miss"
		return output
	}
	var record struct {
		Number       uint32 `maxminddb:"autonomous_system_number"`
		Organization string `maxminddb:"autonomous_system_organization"`
	}
	if err := result.Decode(&record); err != nil || record.Number == 0 {
		return output
	}
	output.Status, output.ASN, output.ASNOrg = "match", uint(record.Number), record.Organization
	return output
}

func (anno *GeoIPASNAnnotator) Close() error {
	return anno.Reader.Close()
}

func init() {
	f := new(GeoIPASNAnnotatorFactory)
	RegisterAnnotator(f)
}
