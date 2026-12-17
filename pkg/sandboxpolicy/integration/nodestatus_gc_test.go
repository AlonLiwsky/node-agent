package integration

import (
	"context"
	"errors"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func gcNode(name, uid string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(uid)}}
}

func gcReport(namespace, name, nodeName, nodeUID string) *unstructured.Unstructured {
	report := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": sandboxpolicy.NodeStatusGVR.GroupVersion().String(),
		"kind":       "SandboxPolicyNodeStatus",
		"metadata":   map[string]any{"name": name, "namespace": namespace, "uid": "report-" + name, "resourceVersion": "7"},
		"spec":       map[string]any{"nodeRef": map[string]any{"name": nodeName, "uid": nodeUID}},
	}}
	return report
}

func gcClients(nodes []k8sruntime.Object, reports ...k8sruntime.Object) (*kubefake.Clientset, *dynamicfake.FakeDynamicClient) {
	kube := kubefake.NewClientset(nodes...)
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(k8sruntime.NewScheme(),
		map[schema.GroupVersionResource]string{sandboxpolicy.NodeStatusGVR: "SandboxPolicyNodeStatusList"}, reports...)
	return kube, dyn
}

func remainingReports(t *testing.T, dyn *dynamicfake.FakeDynamicClient) []string {
	t.Helper()
	list, err := dyn.Resource(sandboxpolicy.NodeStatusGVR).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, item := range list.Items {
		names = append(names, item.GetName())
	}
	sort.Strings(names)
	return names
}

// SUB-10720: the report of a removed node, and of a node re-created with the
// same name (a new UID), is removed; the report of a live node stays, and so
// does a report without a node reference.
func TestNodeStatusGCRemovesReportsOfRemovedNodes(t *testing.T) {
	kube, dyn := gcClients([]k8sruntime.Object{gcNode("live", "uid-live"), gcNode("recreated", "uid-new")},
		gcReport("ns", "keep", "live", "uid-live"),
		gcReport("agent", "removed", "gone", "uid-gone"),
		gcReport("ns", "old-node", "recreated", "uid-old"),
		gcReport("ns", "no-ref", "", ""))
	g := newNodeStatusGC(kube, dyn, "agent", "live")
	if err := g.collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := remainingReports(t, dyn); len(got) != 2 || got[0] != "keep" || got[1] != "no-ref" {
		t.Fatalf("remaining reports %v, want [keep no-ref]", got)
	}
	// Every delete is conditional on the report's UID and resourceVersion.
	deletes := 0
	for _, action := range dyn.Actions() {
		d, ok := action.(k8stesting.DeleteActionImpl)
		if !ok {
			continue
		}
		deletes++
		p := d.DeleteOptions.Preconditions
		if p == nil || p.UID == nil || string(*p.UID) != "report-"+d.Name || p.ResourceVersion == nil || *p.ResourceVersion != "7" {
			t.Fatalf("delete of %s without UID and resourceVersion preconditions: %+v", d.Name, d.DeleteOptions)
		}
	}
	if deletes != 2 {
		t.Fatalf("%d deletes, want 2", deletes)
	}
}

// A node that the list missed but a fresh read finds (with the same UID) keeps
// its report; a read that fails for another reason keeps it too; and an empty
// node list removes nothing.
func TestNodeStatusGCKeepsReportsWhenNodeAbsenceIsNotProven(t *testing.T) {
	t.Run("fresh read finds the node", func(t *testing.T) {
		kube, dyn := gcClients([]k8sruntime.Object{gcNode("other", "uid-other"), gcNode("late", "uid-late")}, gcReport("ns", "late-report", "late", "uid-late"))
		kube.PrependReactor("list", "nodes", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
			return true, &corev1.NodeList{Items: []corev1.Node{*gcNode("other", "uid-other")}}, nil
		})
		if err := newNodeStatusGC(kube, dyn, "agent", "other").collect(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := remainingReports(t, dyn); len(got) != 1 {
			t.Fatalf("report removed though the node exists: %v", got)
		}
	})
	t.Run("node read fails", func(t *testing.T) {
		kube, dyn := gcClients([]k8sruntime.Object{gcNode("other", "uid-other")}, gcReport("ns", "r", "gone", "uid-gone"))
		kube.PrependReactor("get", "nodes", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
			return true, nil, errors.New("connection refused")
		})
		if err := newNodeStatusGC(kube, dyn, "agent", "other").collect(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := remainingReports(t, dyn); len(got) != 1 {
			t.Fatalf("report removed on a failed node read: %v", got)
		}
	})
	t.Run("no nodes listed", func(t *testing.T) {
		kube, dyn := gcClients(nil, gcReport("ns", "r", "gone", "uid-gone"))
		if err := newNodeStatusGC(kube, dyn, "agent", "node").collect(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := remainingReports(t, dyn); len(got) != 1 {
			t.Fatalf("report removed with an empty node list: %v", got)
		}
	})
	t.Run("report list fails", func(t *testing.T) {
		kube, dyn := gcClients([]k8sruntime.Object{gcNode("other", "uid-other")}, gcReport("ns", "r", "gone", "uid-gone"))
		dyn.PrependReactor("list", "sandboxpolicynodestatuses", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
			return true, nil, errors.New("timeout")
		})
		if err := newNodeStatusGC(kube, dyn, "agent", "other").collect(context.Background()); err == nil {
			t.Fatal("collect hid a failed report list")
		}
	})
}

// A chart without the cleanup RBAC: no election. Once the grant arrives, the
// next check starts the election and the cleanup.
func TestNodeStatusGCWaitsForListRBAC(t *testing.T) {
	kube, dyn := gcClients([]k8sruntime.Object{gcNode("node", "uid")}, gcReport("ns", "removed", "gone", "uid-gone"))
	var granted atomic.Bool
	dyn.PrependReactor("list", "sandboxpolicynodestatuses", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		if granted.Load() {
			return false, nil, nil
		}
		return true, nil, apierrors.NewForbidden(sandboxpolicy.NodeStatusGVR.GroupResource(), "", errors.New("no list"))
	})
	g := newNodeStatusGC(kube, dyn, "agent", "node")
	g.interval = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	time.Sleep(200 * time.Millisecond)
	for _, action := range kube.Actions() {
		if action.GetResource().Resource == "leases" {
			t.Fatalf("election ran without list RBAC: %v", action)
		}
	}
	for _, action := range dyn.Actions() {
		if action.GetVerb() == "delete" {
			t.Fatalf("report deleted without list RBAC: %v", action)
		}
	}
	granted.Store(true)
	deadline := time.Now().Add(10 * time.Second)
	for len(remainingReports(t, dyn)) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the cleanup did not start once list RBAC was granted")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A delete that loses a race (Conflict, NotFound) and a report without a UID
// or resourceVersion end the pass without an error, and nothing else is
// deleted.
func TestNodeStatusGCToleratesLostDeletesAndSkipsIncompleteReports(t *testing.T) {
	incomplete := gcReport("ns", "no-version", "gone", "uid-gone")
	unstructured.RemoveNestedField(incomplete.Object, "metadata", "resourceVersion")
	kube, dyn := gcClients([]k8sruntime.Object{gcNode("node", "uid")}, gcReport("ns", "conflict", "gone", "uid-gone"), gcReport("ns", "notfound", "gone", "uid-gone"), incomplete)
	dyn.PrependReactor("delete", "sandboxpolicynodestatuses", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
		switch action.(k8stesting.DeleteActionImpl).Name {
		case "conflict":
			return true, nil, apierrors.NewConflict(sandboxpolicy.NodeStatusGVR.GroupResource(), "conflict", errors.New("changed"))
		case "notfound":
			return true, nil, apierrors.NewNotFound(sandboxpolicy.NodeStatusGVR.GroupResource(), "notfound")
		}
		return false, nil, nil
	})
	if err := newNodeStatusGC(kube, dyn, "agent", "node").collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, action := range dyn.Actions() {
		if d, ok := action.(k8stesting.DeleteActionImpl); ok && d.Name == "no-version" {
			t.Fatal("deleted a report without a resourceVersion")
		}
	}
}

// The elected agent collects: with the Lease, a removed node's report goes.
func TestNodeStatusGCCollectsWhenElected(t *testing.T) {
	kube, dyn := gcClients([]k8sruntime.Object{gcNode("node", "uid")}, gcReport("ns", "removed", "gone", "uid-gone"))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		newNodeStatusGC(kube, dyn, "agent", "node").run(ctx)
	}()
	stop := func() {
		cancel()
		<-done
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(remainingReports(t, dyn)) != 0 {
		if time.Now().After(deadline) {
			stop()
			t.Fatal("the elected agent did not remove the report")
		}
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	lease, err := kube.CoordinationV1().Leases("agent").Get(context.Background(), nodeStatusGCLease, metav1.GetOptions{})
	if err != nil || lease.Spec.HolderIdentity == nil {
		t.Fatalf("lease %+v, err %v", lease, err)
	}
}
