// Package kube provides optional, read-only Kubernetes inventory enrichment.
package kube

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

type Owner struct{ Kind, Name, UID string }
type Metadata struct {
	Name, Namespace, UID string
	Labels               map[string]string
	OwnerReferences      []Owner
	CreationTimestamp    time.Time
	DeletionTimestamp    *time.Time
	ResourceVersion      string
}
type Port struct {
	Name, Protocol string
	Port, NodePort int
	TargetPort     json.RawMessage
}

// IngressBackend is the service an Ingress route sends requests to.
type IngressBackend struct{ Service struct{ Name string } }

// IngressRule routes requests for a host (any host when empty) by path.
type IngressRule struct {
	Host string
	HTTP struct {
		Paths []struct {
			Path    string
			Backend IngressBackend
		}
	}
}

type Object struct {
	Kind     string
	Metadata Metadata
	Spec     struct {
		NodeName    string
		HostNetwork bool
		ClusterIP   string
		ClusterIPs  []string
		ExternalIPs []string
		Addresses   []struct{ Type, IP string }
		Ports       []Port
		// A pod's containers, for the ports their network probes target.
		Containers, InitContainers []Container
		// An Ingress's routes to services.
		DefaultBackend *IngressBackend
		Rules          []IngressRule
		TLS            []struct{ Hosts []string }
	}
	Status struct {
		Phase                      string
		PodIP                      string
		PodIPs                     []struct{ IP string }
		Addresses                  []struct{ Type, Address string }
		ContainerStatuses          []ContainerStatus
		InitContainerStatuses      []ContainerStatus
		EphemeralContainerStatuses []ContainerStatus
		// Where an Ingress is published: the Tailscale operator reports its
		// tailnet name here.
		LoadBalancer struct{ Ingress []struct{ Hostname string } }
	}
	Endpoints []struct {
		Addresses []string
		TargetRef struct{ Kind, Name, Namespace, UID string }
	}
	Ports []struct {
		Name, Protocol string
		Port           int
	}
}

// Container is the part of a pod's container spec its network probes need.
type Container struct {
	Name  string
	Ports []struct {
		Name          string
		ContainerPort int
	}
	LivenessProbe, ReadinessProbe, StartupProbe *Probe
}

// Probe is a container probe. Exec probes send no traffic and are not kept.
type Probe struct {
	HTTPGet, TCPSocket *ProbeTarget
	GRPC               *struct{ Port int }
}

// ProbeTarget is where an HTTP or TCP probe connects: Port is a number or a
// container port's name; a Host replaces the pod's address.
type ProbeTarget struct {
	Host string
	Port json.RawMessage
}

// ContainerStatus carries the runtime ID ("containerd://<id>") of a container.
type ContainerStatus struct{ Name, ContainerID string }

type List struct {
	Items    []Object
	Metadata struct{ Continue, ResourceVersion string }
}

// Source returns a complete inventory; partial refreshes must not replace the index.
type Source interface {
	List(context.Context) ([]Object, error)
}

// KubectlSource uses an explicitly selected user context without reading kubeconfig secrets.
type KubectlSource struct{ Context string }

func (s KubectlSource) List(ctx context.Context) ([]Object, error) {
	if s.Context == "" {
		return nil, fmt.Errorf("an explicit kube-context is required")
	}
	command := exec.CommandContext(ctx, "kubectl", "--context", s.Context, "--request-timeout=10s", "get", "pods,services,nodes,replicasets.apps,endpointslices.discovery.k8s.io,ingresses.networking.k8s.io", "--all-namespaces", "-o", "json")
	body, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("kubectl inventory request failed: %w", err)
	}
	var list List
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	// Cilium host addresses are not always present in Node.status.addresses.
	// The CRD is optional so ordinary Kubernetes discovery still works without it.
	command = exec.CommandContext(ctx, "kubectl", "--context", s.Context, "--request-timeout=10s", "get", "ciliumnodes.cilium.io", "-o", "json")
	if body, err := command.Output(); err == nil {
		var cilium List
		if err := json.Unmarshal(body, &cilium); err != nil {
			return nil, err
		}
		for _, item := range cilium.Items {
			item.Kind = "CiliumNode"
			list.Items = append(list.Items, item)
		}
	}
	return list.Items, nil
}

type clusterSource struct {
	base        string
	client      *http.Client
	watchClient *http.Client // No overall timeout; watches are bounded by timeoutSeconds and context.
	tokenFile   string
}

// InClusterSource uses the projected service-account CA and renewable token.
func InClusterSource() (Source, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("use --kube-context outside a Kubernetes pod")
	}
	const directory = "/var/run/secrets/kubernetes.io/serviceaccount/"
	certificate, err := os.ReadFile(directory + "ca.crt")
	if err != nil {
		return nil, fmt.Errorf("read service-account CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certificate) {
		return nil, fmt.Errorf("invalid service-account CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport, CheckRedirect: noRedirect}
	watchClient := &http.Client{Transport: transport, CheckRedirect: noRedirect}
	return &clusterSource{base: "https://" + net.JoinHostPort(host, port), client: client, watchClient: watchClient, tokenFile: directory + "token"}, nil
}

func (s *clusterSource) List(ctx context.Context) ([]Object, error) {
	resources := []struct {
		path, kind string
		optional   bool
	}{
		{path: "/api/v1/pods", kind: "Pod"},
		{path: "/api/v1/services", kind: "Service"},
		{path: "/api/v1/nodes", kind: "Node"},
		{path: "/apis/apps/v1/replicasets", kind: "ReplicaSet"},
		{path: "/apis/discovery.k8s.io/v1/endpointslices", kind: "EndpointSlice"},
		{path: "/apis/cilium.io/v2/ciliumnodes", kind: "CiliumNode", optional: true},
		// Optional: without "list ingresses" services carry no URLs.
		{path: "/apis/networking.k8s.io/v1/ingresses", kind: "Ingress", optional: true},
	}
	var result []Object
	for _, resource := range resources {
		next := ""
		for {
			token, err := os.ReadFile(s.tokenFile)
			if err != nil {
				return nil, fmt.Errorf("read service-account token: %w", err)
			}
			query := url.Values{"limit": {"500"}}
			if next != "" {
				query.Set("continue", next)
			}
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+resource.path+"?"+query.Encode(), nil)
			if err != nil {
				return nil, err
			}
			request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
			response, err := s.client.Do(request)
			if err != nil {
				return nil, fmt.Errorf("listing %s from the Kubernetes API failed", resource.kind)
			}
			if response.StatusCode != http.StatusOK {
				_ = response.Body.Close()
				if resource.optional && (response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusNotFound) {
					break
				}
				return nil, fmt.Errorf("listing %s from the Kubernetes API: HTTP %d", resource.kind, response.StatusCode)
			}
			var list List
			err = json.NewDecoder(response.Body).Decode(&list)
			_ = response.Body.Close()
			if err != nil {
				return nil, fmt.Errorf("decode Kubernetes %s: %w", resource.kind, err)
			}
			for _, item := range list.Items {
				item.Kind = resource.kind
				result = append(result, item)
			}
			if len(result) > 100000 {
				return nil, fmt.Errorf("inventory exceeds 100000 resources")
			}
			next = list.Metadata.Continue
			if next == "" {
				break
			}
		}
	}
	return result, nil
}

type Service struct {
	Namespace, Name, UID string
	Port                 int
	Protocol             string
	// URLs are the web addresses Ingresses publish the service at.
	URLs []string `json:",omitempty"`
}

// Endpoint describes inventory observed at capture time, not a proven NAT path.
type Endpoint struct {
	Kind, Namespace, Name, UID, Node string
	Owner                            Owner
	Services                         []Service `json:",omitempty"`
	// URLs are where a service endpoint is published by Ingresses; a pod's
	// are on its Services.
	URLs       []string `json:",omitempty"`
	ObservedAt time.Time
	// Confidence qualifies the attribution; see the Confidence* constants.
	Confidence string `json:",omitempty"`
	// Alternatives lists other pods that may have held the address at capture time.
	Alternatives []Candidate `json:",omitempty"`
}

// Candidate identifies another pod that held an address near capture time.
type Candidate struct{ Namespace, Name, UID string }
type Status struct {
	Enabled   bool
	LastSync  time.Time
	Error     string
	Resources int
	// Watching is true while a pod watch stream is connected; attribution
	// boundaries are then accurate to seconds rather than the list interval.
	Watching   bool
	WatchError string
	Pods       int
}
type serviceKey struct {
	IP, Protocol string
	Port         int
}
type Index struct {
	mu        sync.RWMutex
	source    Source
	endpoints map[string]Endpoint
	services  map[serviceKey][]Service
	owners    map[string]Owner
	status    Status
	pods      *podHistory
	nodes     map[string]Endpoint // By node name.
	// The collector's own node and its interface addresses. Kubernetes lists
	// a node's internal and external IPs, not every address it uses: public
	// IPv6 (often temporary, rotating) and Wi-Fi or bridge addresses.
	localNode string
	local     map[string]bool
}

// TrackLocalAddresses attributes the addresses of this host's interfaces to
// node, re-reading them every interval until ctx ends. Addresses Kubernetes
// lists for any node keep that attribution.
func (i *Index) TrackLocalAddresses(ctx context.Context, node string, addresses func() []string, every time.Duration) {
	update := func() {
		local := map[string]bool{}
		for _, address := range addresses() {
			local[address] = true
		}
		i.mu.Lock()
		i.localNode, i.local = node, local
		i.mu.Unlock()
	}
	update()
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				update()
			}
		}
	}()
}

func New(source Source) *Index {
	return &Index{source: source, status: Status{Enabled: source != nil}, pods: newPodHistory(), owners: map[string]Owner{}}
}
func (i *Index) Status() Status { i.mu.RLock(); defer i.mu.RUnlock(); return i.status }

func (i *Index) Refresh(ctx context.Context) error {
	started := time.Now()
	objects, err := i.source.List(ctx)
	if err != nil {
		i.mu.Lock()
		i.status.Error = err.Error()
		i.mu.Unlock()
		return err
	}
	i.replace(objects, started, time.Now())
	return nil
}

// Run refreshes inventory periodically; old data becomes unusable after 90 seconds.
func (i *Index) Run(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refreshCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			_ = i.Refresh(refreshCtx)
			cancel()
		}
	}
}

// Replace publishes one consistent inventory snapshot. Host-network pods do not
// take ownership of their shared node IP; EndpointSlices provide service candidates.
func (i *Index) Replace(objects []Object, at time.Time) { i.replace(objects, at, at) }

// replace applies a snapshot requested at listedAt and received at at. Pods are
// reconciled into the assignment history; listedAt guards against a slow list
// ending assignments the watch has already seen created.
func (i *Index) replace(objects []Object, listedAt, at time.Time) {
	endpoints := make(map[string]Endpoint)
	services := make(map[serviceKey][]Service)
	owners := make(map[string]Owner)
	serviceIDs := make(map[string]string)
	published := ingressURLs(objects)
	for _, object := range objects {
		if object.Kind == "ReplicaSet" && len(object.Metadata.OwnerReferences) > 0 {
			owners[object.Metadata.UID] = object.Metadata.OwnerReferences[0]
		}
		if object.Kind == "Service" {
			serviceIDs[object.Metadata.Namespace+"/"+object.Metadata.Name] = object.Metadata.UID
		}
	}
	for _, object := range objects {
		m := object.Metadata
		endpoint := Endpoint{Kind: strings.ToLower(object.Kind), Namespace: m.Namespace, Name: m.Name, UID: m.UID, Node: object.Spec.NodeName, ObservedAt: at}
		if len(m.OwnerReferences) > 0 {
			endpoint.Owner = m.OwnerReferences[0]
			if owner, ok := owners[endpoint.Owner.UID]; ok {
				endpoint.Owner = owner
			}
		}
		switch object.Kind {
		case "Service":
			endpoint.URLs = published[m.Namespace+"/"+m.Name]
			ips := append(append([]string{}, object.Spec.ClusterIPs...), object.Spec.ExternalIPs...)
			ips = append(ips, object.Spec.ClusterIP)
			for _, ip := range ips {
				if net.ParseIP(ip) != nil {
					endpoints[ip] = endpoint
				}
			}
		case "EndpointSlice":
			name := m.Labels["kubernetes.io/service-name"]
			if name == "" {
				continue
			}
			for _, ep := range object.Endpoints {
				for _, ip := range ep.Addresses {
					for _, port := range object.Ports {
						key := serviceKey{ip, strings.ToUpper(port.Protocol), port.Port}
						if key.Protocol == "" {
							key.Protocol = "TCP"
						}
						services[key] = append(services[key], Service{Namespace: m.Namespace, Name: name, UID: serviceIDs[m.Namespace+"/"+name], Port: port.Port, Protocol: key.Protocol,
							URLs: published[m.Namespace+"/"+name]})
					}
				}
			}
		}
	}
	// Node addresses take precedence over host-network/service aliases sharing them.
	nodesByName := make(map[string]Endpoint)
	for _, object := range objects {
		if object.Kind == "Node" {
			endpoint := Endpoint{Kind: "node", Name: object.Metadata.Name, UID: object.Metadata.UID, Node: object.Metadata.Name, ObservedAt: at}
			nodesByName[object.Metadata.Name] = endpoint
			for _, address := range object.Status.Addresses {
				if net.ParseIP(address.Address) != nil {
					endpoints[address.Address] = endpoint
				}
			}
		}
	}
	for _, object := range objects {
		if object.Kind != "CiliumNode" {
			continue
		}
		endpoint, known := nodesByName[object.Metadata.Name]
		if !known {
			continue
		}
		for _, address := range object.Spec.Addresses {
			if address.Type == "CiliumInternalIP" && net.ParseIP(address.IP) != nil {
				endpoints[address.IP] = endpoint
			}
		}
	}
	for _, object := range objects {
		if object.Kind == "Service" {
			for _, port := range object.Spec.Ports {
				if port.NodePort == 0 {
					continue
				}
				protocol := strings.ToUpper(port.Protocol)
				if protocol == "" {
					protocol = "TCP"
				}
				for ip, endpoint := range endpoints {
					if endpoint.Kind == "node" {
						key := serviceKey{ip, protocol, port.NodePort}
						services[key] = append(services[key], Service{Namespace: object.Metadata.Namespace, Name: object.Metadata.Name, UID: object.Metadata.UID, Port: port.NodePort, Protocol: protocol,
							URLs: published[object.Metadata.Namespace+"/"+object.Metadata.Name]})
					}
				}
			}
		}
	}
	var pods []Object
	for _, object := range objects {
		if object.Kind == "Pod" {
			pods = append(pods, object)
		}
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.endpoints, i.services, i.owners, i.nodes = endpoints, services, owners, nodesByName
	i.pods.reconcile(pods, owners, listedAt, at)
	watching, watchErr := i.status.Watching, i.status.WatchError
	i.status = Status{Enabled: true, LastSync: at, Resources: len(objects), Watching: watching, WatchError: watchErr, Pods: i.pods.active()}
}

// maxServiceURLs bounds the URLs kept for one service in each record.
const maxServiceURLs = 4

var (
	ingressHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	ingressPath = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
)

// ingressURLs maps services ("namespace/name") to the web addresses
// Ingresses publish them at. A route's host is its rule's; a rule without
// one, and the default backend, answer at the Ingress's load balancer names
// (the Tailscale operator's tailnet name). https when the host has TLS, or
// is a tailnet name, which Tailscale serves over TLS; a path that is a
// pattern rather than a prefix opens at the root.
func ingressURLs(objects []Object) map[string][]string {
	urls := map[string][]string{}
	for _, object := range objects {
		if object.Kind != "Ingress" {
			continue
		}
		tls, allTLS := map[string]bool{}, false
		for _, entry := range object.Spec.TLS {
			allTLS = allTLS || len(entry.Hosts) == 0
			for _, host := range entry.Hosts {
				tls[strings.ToLower(host)] = true
			}
		}
		add := func(service, host, path string) {
			host = strings.ToLower(strings.TrimSuffix(host, "."))
			key := object.Metadata.Namespace + "/" + service
			if service == "" || !ingressHost.MatchString(host) || len(urls[key]) >= maxServiceURLs {
				return
			}
			if !ingressPath.MatchString(path) {
				path = "/"
			}
			scheme := "http"
			if allTLS || tls[host] || strings.HasSuffix(host, ".ts.net") {
				scheme = "https"
			}
			if address := scheme + "://" + host + path; !slices.Contains(urls[key], address) {
				urls[key] = append(urls[key], address)
			}
		}
		var balancers []string
		for _, entry := range object.Status.LoadBalancer.Ingress {
			if entry.Hostname != "" {
				balancers = append(balancers, entry.Hostname)
			}
		}
		if backend := object.Spec.DefaultBackend; backend != nil {
			for _, host := range balancers {
				add(backend.Service.Name, host, "/")
			}
		}
		for _, rule := range object.Spec.Rules {
			hosts := balancers
			if rule.Host != "" {
				hosts = []string{rule.Host}
			}
			for _, route := range rule.HTTP.Paths {
				for _, host := range hosts {
					add(route.Backend.Service.Name, host, route.Path)
				}
			}
		}
	}
	return urls
}

// Lookup returns the JSON capture-time context for an address observed now.
// Prefer Attribute, which also returns indexed identity fields and confidence.
func (i *Index) Lookup(ip string, port uint16, protocol string) string {
	return i.Attribute(ip, port, protocol, time.Now()).Context
}

// Attribution is an address's Kubernetes identity at a capture time.
type Attribution struct {
	Context                                          string // JSON Endpoint snapshot.
	Kind, Namespace, Name, UID, Workload, Confidence string
}

// Confidence values for Attribution and Endpoint.
const (
	ConfidenceExact     = "exact"     // One pod held the address at capture time; inventory current.
	ConfidenceAmbiguous = "ambiguous" // The address changed hands near capture time; alternatives listed.
	ConfidenceStale     = "stale"     // Best candidate, but inventory has not refreshed for over 90 s.
	ConfidenceNode      = "node"      // Node or host-network address; the pod cannot be determined.
	ConfidenceService   = "service"   // Service virtual IP; the backend is not determined.
)

// staleAfter is how long an inventory snapshot is trusted without refresh.
const staleAfter = 90 * time.Second

// Attribute identifies ip at time at. Pods are resolved from the assignment
// history, so an address reused by a replacement pod is attributed by time
// rather than by whichever pod holds it now.
func (i *Index) Attribute(ip string, port uint16, protocol string, at time.Time) Attribution {
	i.mu.RLock()
	defer i.mu.RUnlock()
	if i.status.LastSync.IsZero() {
		return Attribution{}
	}
	fresh := time.Since(i.status.LastSync) <= staleAfter
	candidates := i.services[serviceKey{ip, strings.ToUpper(protocol), int(port)}]
	endpoint, confidence, found := i.pods.resolve(ip, at)
	if !found {
		endpoint, found = i.endpoints[ip]
		if !found && i.local[ip] {
			endpoint, found = i.nodes[i.localNode]
		}
		switch {
		case found && endpoint.Kind == "node":
			confidence = ConfidenceNode
		case found && endpoint.Kind == "service":
			confidence = ConfidenceService
		}
	}
	if !found && len(candidates) == 0 {
		return Attribution{}
	}
	if !found {
		endpoint = Endpoint{Kind: "endpoint", ObservedAt: i.status.LastSync}
	}
	if !fresh {
		confidence = ConfidenceStale
	}
	endpoint.Services = candidates
	endpoint.Confidence = confidence
	encoded, _ := json.Marshal(endpoint)
	attribution := Attribution{Context: string(encoded), Kind: endpoint.Kind, Namespace: endpoint.Namespace, Name: endpoint.Name, UID: endpoint.UID, Confidence: confidence}
	if endpoint.Owner.Name != "" {
		attribution.Workload = endpoint.Owner.Kind + "/" + endpoint.Owner.Name
	} else if endpoint.Kind == "pod" {
		attribution.Workload = "Pod/" + endpoint.Name
	}
	return attribution
}
