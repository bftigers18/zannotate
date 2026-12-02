package zannotate

import (
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"testing"
)

func TestRoutingProvenance(t *testing.T) {
	const path = "data-snapshots/routing.mrt"
	fixture, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	factory := &RoutingAnnotatorFactory{RoutingTablePath: path}
	if err := factory.Initialize(nil); err != nil {
		t.Fatal(err)
	}
	annotator := factory.MakeAnnotator(0)
	result, ok := annotator.Annotate(net.ParseIP("1.1.1.1")).(*routingAnnotation)
	if !ok || result.Prefix != "1.1.1.0/24" || result.ASN != 13335 ||
		result.DatasetSHA256 != fmt.Sprintf("%x", sha256.Sum256(fixture)) {
		t.Fatalf("unexpected routing result: %+v", result)
	}
	if result := annotator.Annotate(net.ParseIP("127.0.0.1")); result != nil {
		t.Fatalf("unexpected result for unmatched route: %+v", result)
	}
}
