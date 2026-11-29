package kube

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const inventoryFixture = `{"items":[
 {"kind":"ReplicaSet","metadata":{"name":"worker-rs","uid":"rs1","ownerReferences":[{"kind":"Deployment","name":"worker","uid":"deploy1"}]}},
 {"kind":"Pod","metadata":{"name":"worker-one","namespace":"demo","uid":"pod1","ownerReferences":[{"kind":"ReplicaSet","name":"worker-rs","uid":"rs1"}]},"spec":{"nodeName":"node-a"},"status":{"podIP":"10.2.0.8","podIPs":[{"ip":"10.2.0.8"},{"ip":"fd00::8"}]}},
 {"kind":"Pod","metadata":{"name":"host-agent","namespace":"system","uid":"hostpod"},"spec":{"hostNetwork":true},"status":{"podIP":"192.0.2.10"}},
 {"kind":"Node","metadata":{"name":"node-a","uid":"node1"},"status":{"addresses":[{"address":"192.0.2.10","type":"InternalIP"}]}},
 {"kind":"CiliumNode","metadata":{"name":"node-a"},"spec":{"addresses":[{"type":"CiliumInternalIP","ip":"10.2.0.155"},{"type":"Unknown","ip":"203.0.113.11"}]}},
 {"kind":"Service","metadata":{"name":"worker","namespace":"demo","uid":"svc1"},"spec":{"clusterIP":"10.96.0.20","ports":[{"port":80,"nodePort":30080,"protocol":"TCP"}]}},
 {"kind":"EndpointSlice","metadata":{"namespace":"demo","labels":{"kubernetes.io/service-name":"worker"}},"endpoints":[{"addresses":["10.2.0.8"]}],"ports":[{"port":8080,"protocol":"TCP"}]}
]}`

func TestInventoryPodsServicesNodesAndCaptureSnapshots(t *testing.T) {
	var list List
	if err := json.Unmarshal([]byte(inventoryFixture), &list); err != nil {
		t.Fatal(err)
	}
	index := New(nil)
	index.Replace(list.Items, time.Now())
	lookup := func(ip string, port uint16) Endpoint {
		t.Helper()
		var endpoint Endpoint
		if err := json.Unmarshal([]byte(index.Lookup(ip, port, "TCP")), &endpoint); err != nil {
			t.Fatal(err)
		}
		return endpoint
	}
	pod := lookup("10.2.0.8", 8080)
	if pod.Kind != "pod" || pod.Namespace != "demo" || pod.Owner.Kind != "Deployment" || pod.Owner.Name != "worker" || len(pod.Services) != 1 {
		t.Fatalf("wrong pod context: %+v", pod)
	}
	if lookup("fd00::8", 1).UID != "pod1" {
		t.Fatal("IPv6 pod missing")
	}
	if lookup("10.96.0.20", 80).Kind != "service" {
		t.Fatal("service VIP missing")
	}
	node := lookup("192.0.2.10", 30080)
	if node.Kind != "node" || len(node.Services) != 1 {
		t.Fatalf("host-network attribution or NodePort is wrong: %+v", node)
	}
	if ciliumHost := lookup("10.2.0.155", 0); ciliumHost.Kind != "node" || ciliumHost.Name != "node-a" || ciliumHost.UID != "node1" {
		t.Fatalf("Cilium host address was not attributed to its node: %+v", ciliumHost)
	}
	if index.Lookup("203.0.113.11", 443, "TCP") != "" {
		t.Fatal("unrecognized CiliumNode address was attributed")
	}
	if len(lookup("10.2.0.8", 9090).Services) != 0 {
		t.Fatal("service attributed on wrong backend port")
	}
	if index.Lookup("203.0.113.10", 443, "TCP") != "" {
		t.Fatal("external address gained cluster metadata")
	}
	old := index.Lookup("10.2.0.8", 8080, "TCP")
	for n := range list.Items {
		if list.Items[n].Kind == "Pod" && !list.Items[n].Spec.HostNetwork {
			list.Items[n].Metadata.UID = "replacement"
		}
	}
	index.Replace(list.Items, time.Now())
	if lookup("10.2.0.8", 8080).UID != "replacement" {
		t.Fatal("replacement not discovered")
	}
	var captured Endpoint
	_ = json.Unmarshal([]byte(old), &captured)
	if captured.UID != "pod1" {
		t.Fatal("historical snapshot changed")
	}
	index.Replace(list.Items, time.Now().Add(-2*time.Minute))
	if stale := lookup("10.2.0.8", 8080); stale.Confidence != ConfidenceStale {
		t.Fatalf("stale inventory not labelled: %+v", stale)
	}
}

type failingSource struct{}

func (failingSource) List(context.Context) ([]Object, error) {
	return nil, errors.New("discovery unavailable")
}
func TestDiscoveryFailureIsVisible(t *testing.T) {
	index := New(failingSource{})
	if index.Refresh(context.Background()) == nil || index.Status().Error == "" || !index.Status().Enabled {
		t.Fatal("failure not surfaced")
	}
}

func TestCiliumNodeDiscoveryIsOptional(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/apis/cilium.io/v2/ciliumnodes" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer server.Close()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("test-token"), 0600); err != nil {
		t.Fatal(err)
	}
	source := &clusterSource{base: server.URL, client: server.Client(), tokenFile: tokenFile}
	if _, err := source.List(t.Context()); err != nil {
		t.Fatalf("optional Cilium CRD blocked core inventory: %v", err)
	}
}

func TestContainerIDsNameContainersIncludingHostNetworkPods(t *testing.T) {
	var objects []Object
	body := `[
	 {"kind":"Pod","metadata":{"name":"api-1","namespace":"demo","uid":"pod1"},"spec":{"nodeName":"node-a"},
	  "status":{"phase":"Running","podIP":"10.2.0.8","containerStatuses":[{"name":"api","containerID":"containerd://abc"}],"initContainerStatuses":[{"name":"migrate","containerID":"containerd://init1"}]}},
	 {"kind":"Pod","metadata":{"name":"cilium-x","namespace":"kube-system","uid":"pod2"},"spec":{"nodeName":"node-a","hostNetwork":true},
	  "status":{"phase":"Running","podIP":"192.0.2.10","containerStatuses":[{"name":"cilium-agent","containerID":"cri-o://def"},{"name":"waiting","containerID":""}]}}]`
	if err := json.Unmarshal([]byte(body), &objects); err != nil {
		t.Fatal(err)
	}
	index := New(nil)
	index.Replace(objects, time.Now())
	for id, want := range map[string]string{"abc": "demo/api-1/api", "init1": "demo/api-1/migrate", "def": "kube-system/cilium-x/cilium-agent"} {
		ref, ok := index.Container(id)
		if !ok || ref.Namespace+"/"+ref.Pod+"/"+ref.Name != want {
			t.Errorf("%s: %+v %v, want %s", id, ref, ok, want)
		}
	}
	if _, ok := index.Container(""); ok {
		t.Error("empty container ID must not match")
	}
}

// A collector's own interface addresses that Kubernetes does not list, such
// as a temporary public IPv6 address, belong to its node.
func TestLocalAddressesBelongToTheCollectorsNode(t *testing.T) {
	var objects []Object
	body := `[
	 {"kind":"Node","metadata":{"name":"node-a","uid":"node1"},"status":{"addresses":[{"address":"192.0.2.10","type":"InternalIP"}]}},
	 {"kind":"Node","metadata":{"name":"node-b","uid":"node2"},"status":{"addresses":[{"address":"192.0.2.11","type":"InternalIP"}]}}]`
	if err := json.Unmarshal([]byte(body), &objects); err != nil {
		t.Fatal(err)
	}
	index := New(nil)
	index.Replace(objects, time.Now())
	if got := index.Attribute("2001:db8::7", 54670, "TCP", time.Now()); got.Kind != "" {
		t.Fatalf("unknown public address attributed before tracking: %+v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	index.TrackLocalAddresses(ctx, "node-a", func() []string { return []string{"2001:db8::7", "192.0.2.11"} }, time.Hour)
	if got := index.Attribute("2001:db8::7", 54670, "TCP", time.Now()); got.Kind != "node" || got.Name != "node-a" || got.Confidence != ConfidenceNode {
		t.Fatalf("own address: %+v", got)
	}
	// An address Kubernetes lists for another node keeps that node.
	if got := index.Attribute("192.0.2.11", 22, "TCP", time.Now()); got.Name != "node-b" {
		t.Fatalf("listed address: %+v", got)
	}
	if got := index.Attribute("2001:db8::8", 443, "TCP", time.Now()); got.Kind != "" {
		t.Fatalf("other public address: %+v", got)
	}
}

// Ingresses publish services at web addresses: a pod behind one, and the
// service itself, carry them in their capture-time context.
func TestIngressesPublishServiceURLs(t *testing.T) {
	var list List
	if err := json.Unmarshal([]byte(inventoryFixture), &list); err != nil {
		t.Fatal(err)
	}
	var ingresses List
	if err := json.Unmarshal([]byte(`{"items":[
 {"kind":"Ingress","metadata":{"name":"worker","namespace":"demo"},"spec":{"ingressClassName":"ts-serve","defaultBackend":{"service":{"name":"worker","port":{"number":80}}}},
  "status":{"loadBalancer":{"ingress":[{"hostname":"worker.tail1234.ts.net"}]}}},
 {"kind":"Ingress","metadata":{"name":"public","namespace":"demo"},"spec":{"tls":[{"hosts":["app.example.com"]}],"rules":[
   {"host":"app.example.com","http":{"paths":[{"path":"/api","backend":{"service":{"name":"worker"}}}]}},
   {"host":"plain.example.com","http":{"paths":[{"path":"/(.*)","backend":{"service":{"name":"worker"}}}]}},
   {"host":"*.example.com","http":{"paths":[{"path":"/","backend":{"service":{"name":"worker"}}}]}},
   {"host":"other.example.com","http":{"paths":[{"path":"/","backend":{"service":{"name":"elsewhere"}}}]}}]}}]}`), &ingresses); err != nil {
		t.Fatal(err)
	}
	for i := range ingresses.Items {
		ingresses.Items[i].Kind = "Ingress"
	}
	index := New(nil)
	index.Replace(append(list.Items, ingresses.Items...), time.Now())
	want := []string{"https://worker.tail1234.ts.net/", "https://app.example.com/api", "http://plain.example.com/"}
	var pod Endpoint
	if err := json.Unmarshal([]byte(index.Lookup("10.2.0.8", 8080, "TCP")), &pod); err != nil {
		t.Fatal(err)
	}
	if len(pod.Services) != 1 || !slices.Equal(pod.Services[0].URLs, want) {
		t.Fatalf("pod's service URLs: %+v", pod.Services)
	}
	var service Endpoint
	if err := json.Unmarshal([]byte(index.Lookup("10.96.0.20", 80, "TCP")), &service); err != nil {
		t.Fatal(err)
	}
	if service.Kind != "service" || !slices.Equal(service.URLs, want) {
		t.Fatalf("service URLs: %+v", service)
	}
	// Without Ingresses (no permission to list them), nothing changes.
	index.Replace(list.Items, time.Now())
	var bare Endpoint
	if err := json.Unmarshal([]byte(index.Lookup("10.2.0.8", 8080, "TCP")), &bare); err != nil || len(bare.Services) != 1 || bare.Services[0].URLs != nil {
		t.Fatalf("URLs without Ingresses: %+v", bare.Services)
	}
}
