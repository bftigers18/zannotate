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
	"context"
	"flag"
	"fmt"
	"net"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/zmap/dns"
	"github.com/zmap/zdns/v2/src/zdns"
)

type RDNSOutput struct {
	DomainNames []string `json:"domain_names,omitempty"`
	Status      string   `json:"status,omitempty"`
}

type RDNSAnnotatorFactory struct {
	BasePluginConf
	RawResolvers string
	zdnsConfig   *zdns.ResolverConfig
	timeoutSecs  int
}

type RDNSAnnotator struct {
	Factory      *RDNSAnnotatorFactory
	Id           int
	zdnsResolver *zdns.Resolver
}

// RDNS Annotator Factory (Global)

func (a *RDNSAnnotatorFactory) GroupName() string { return "Reverse DNS" }

func (a *RDNSAnnotatorFactory) MakeAnnotator(i int) Annotator {
	var v RDNSAnnotator
	v.Factory = a
	v.Id = i
	return &v
}

func (a *RDNSAnnotatorFactory) Initialize(_ *GlobalConf) error {
	a.zdnsConfig = zdns.NewResolverConfig()
	a.zdnsConfig.NetworkTimeout = time.Second * 5
	return configureExternalResolvers(a.zdnsConfig, a.RawResolvers)
}

func (a *RDNSAnnotatorFactory) GetWorkers() int {
	return a.Threads
}

func (a *RDNSAnnotatorFactory) Close() error {
	return nil
}

func (a *RDNSAnnotatorFactory) IsEnabled() bool {
	return a.Enabled
}

func (a *RDNSAnnotatorFactory) AddFlags(flags *flag.FlagSet) {
	// Reverse DNS Lookup
	flags.BoolVar(&a.Enabled, "rdns", false, "annotate with reverse dns lookup")
	flags.StringVar(&a.RawResolvers, "rdns-dns-servers", "", "list of DNS servers to use for DNS lookups, comma-separated IP list. If empty, will use system defaults")
	flags.IntVar(&a.Threads, "rdns-threads", 100, "how many annotation threads to use")
	flags.IntVar(&a.timeoutSecs, "rdns-timeout", 2, "timeout for each rdns query, in seconds")
}

// RDNS Annotator (Per-Worker)

func (a *RDNSAnnotator) Initialize() (err error) {
	a.zdnsResolver, err = zdns.InitResolver(a.Factory.zdnsConfig)
	if err != nil {
		return fmt.Errorf("failed to initialize zdns resolver: %w", err)
	}
	return nil
}

func (a *RDNSAnnotator) GetFieldName() string {
	return "rdns"
}

// Annotate performs a reverse DNS lookup for the given IP address and returns the results.
// A lookup failure is reported separately from an empty answer.
func (a *RDNSAnnotator) Annotate(ip net.IP) interface{} {
	q := zdns.Question{
		Type:  dns.TypePTR,
		Class: dns.ClassINET,
		Name:  ip.String(),
	}
	output := &RDNSOutput{}
	ctx := context.Background()
	if a.Factory.timeoutSecs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(a.Factory.timeoutSecs)*time.Second)
		defer cancel()
	}
	res, _, status, err := a.zdnsResolver.ExternalLookup(ctx, &q, nil)
	if status == zdns.StatusNXDomain {
		return output
	}
	if err != nil {
		log.Debug("encountered error when resolving rdns for ", ip.String(), ": ", err)
		output.Status = "lookup_error"
		return output
	}
	if status != zdns.StatusNoError || res == nil {
		log.Debug("could not resolve rdns for ", ip.String(), " with status: ", status)
		output.Status = "lookup_error"
		return output
	}
	output.DomainNames = make([]string, 0, len(res.Answers))
	for _, answer := range res.Answers {
		if castAns, ok := answer.(zdns.Answer); ok {
			// Sometimes, CNAME records are returned in addition to PTR records. We'll ignore all non-PTR records.
			// This replicates the behavior of Go's net.LookupAddr
			if castAns.Type != "PTR" {
				continue
			}
			// remove trailing period from domain name, ex: example.com. -> example.com
			output.DomainNames = append(output.DomainNames, strings.TrimSuffix(castAns.Answer, "."))
		}
	}
	return output
}

func (a *RDNSAnnotator) Close() error {
	a.zdnsResolver.Close()
	return nil
}

func init() {
	s := new(RDNSAnnotatorFactory)
	RegisterAnnotator(s)
}
