package integration

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

// nodeStatusGCLease is the Lease that elects the one node-agent that removes
// the SandboxPolicyNodeStatus reports of removed nodes. The chart grants get
// and update on this name, and create on leases.
const nodeStatusGCLease = "kubescape-sandboxpolicy-nodestatus-gc"

const (
	nodeStatusGCInterval = 10 * time.Minute
	nodeStatusGCRequest  = 30 * time.Second
)

// A report's only owner is its policy, and Kubernetes garbage collection
// removes a dependent only when all its owners are gone, so a Node owner
// reference would not remove the report of a removed node while the policy
// exists. The reporting agent of that node is gone too. So one elected agent
// removes them (SUB-10720).
type nodeStatusGC struct {
	kube      kubernetes.Interface
	dynamic   dynamic.Interface
	namespace string
	identity  string
	interval  time.Duration
	retry     time.Duration
}

func newNodeStatusGC(kube kubernetes.Interface, dyn dynamic.Interface, namespace, nodeName string) *nodeStatusGC {
	return &nodeStatusGC{kube: kube, dynamic: dyn, namespace: namespace,
		identity: nodeName + "_" + uuid.NewString(), interval: nodeStatusGCInterval, retry: 2 * time.Second}
}

// run competes for the Lease until ctx ends. Without list RBAC on the
// reports (an older chart) it does not compete: it logs one warning and checks
// again at each interval (the grant can arrive after the agent starts), so an
// older chart does not retry the election every few seconds.
func (g *nodeStatusGC) run(ctx context.Context) {
	warned := false
	for {
		requestCtx, cancel := context.WithTimeout(ctx, nodeStatusGCRequest)
		_, err := g.dynamic.Resource(sandboxpolicy.NodeStatusGVR).List(requestCtx, metav1.ListOptions{Limit: 1})
		cancel()
		if !apierrors.IsForbidden(err) {
			break
		}
		if !warned {
			logger.L().Warning("sandbox policy: node status cleanup waits for list RBAC on sandboxpolicynodestatuses", helpers.Error(err))
			warned = true
		}
		timer := time.NewTimer(g.interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
	for ctx.Err() == nil {
		g.runElection(ctx)
		timer := time.NewTimer(g.retry)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (g *nodeStatusGC) runElection(ctx context.Context) {
	epochCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	leading := make(chan context.Context)
	done := make(chan struct{})
	// The worker is owned before Run: client-go calls OnStartedLeading
	// asynchronously, and Run can return before that callback starts.
	go func() {
		defer close(done)
		select {
		case leaderCtx := <-leading:
			g.collectLoop(leaderCtx)
		case <-epochCtx.Done():
		}
	}()
	elector, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock: &resourcelock.LeaseLock{
			LeaseMeta:  metav1.ObjectMeta{Name: nodeStatusGCLease, Namespace: g.namespace},
			Client:     g.kube.CoordinationV1(),
			LockConfig: resourcelock.ResourceLockConfig{Identity: g.identity},
		},
		// The cleanup runs every 10 minutes: a slow Lease keeps the
		// candidates' Lease reads low on a large cluster.
		LeaseDuration: 60 * time.Second, RenewDeadline: 40 * time.Second, RetryPeriod: 20 * time.Second,
		ReleaseOnCancel: false, Name: nodeStatusGCLease,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(leaderCtx context.Context) {
				select {
				case leading <- leaderCtx:
				case <-epochCtx.Done():
				}
			},
			OnStoppedLeading: func() {},
		},
	})
	if err != nil {
		logger.L().Warning("sandbox policy: cannot start the node status cleanup election", helpers.Error(err))
	} else {
		elector.Run(epochCtx)
	}
	cancel()
	<-done
}

func (g *nodeStatusGC) collectLoop(ctx context.Context) {
	ticker := time.NewTicker(g.interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := g.collect(ctx); err != nil && ctx.Err() == nil {
			logger.L().Warning("sandbox policy: node status cleanup failed; will retry", helpers.Error(err))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// collect removes the reports whose node (name and UID) is gone. A report is
// removed only after a complete Node list and a fresh Node read both miss it:
// a node with the same name and a new UID is a new node, and the old report
// goes. Each delete is conditional on the report's UID and resourceVersion.
func (g *nodeStatusGC) collect(ctx context.Context) error {
	present := map[string]types.UID{}
	options := metav1.ListOptions{Limit: 500}
	for {
		requestCtx, cancel := context.WithTimeout(ctx, nodeStatusGCRequest)
		page, err := g.kube.CoreV1().Nodes().List(requestCtx, options)
		cancel()
		if err != nil {
			return fmt.Errorf("list nodes: %w", err)
		}
		for _, node := range page.Items {
			present[node.Name] = node.UID
		}
		if options.Continue = page.Continue; options.Continue == "" {
			break
		}
	}
	// No node at all is a broken read, never a cluster without nodes: this
	// agent runs on one.
	if len(present) == 0 {
		return nil
	}
	reports, err := g.listReports(ctx)
	if err != nil {
		return err
	}
	for _, report := range reports {
		if err := ctx.Err(); err != nil {
			return err
		}
		name, _, _ := unstructured.NestedString(report.Object, "spec", "nodeRef", "name")
		uid, _, _ := unstructured.NestedString(report.Object, "spec", "nodeRef", "uid")
		if name == "" || uid == "" {
			continue
		}
		if present[name] == types.UID(uid) {
			continue
		}
		requestCtx, cancel := context.WithTimeout(ctx, nodeStatusGCRequest)
		node, err := g.kube.CoreV1().Nodes().Get(requestCtx, name, metav1.GetOptions{})
		cancel()
		switch {
		case err == nil && node.UID == types.UID(uid):
			continue
		case err != nil && !apierrors.IsNotFound(err):
			logger.L().Warning("sandbox policy: node status cleanup cannot read a node; will retry", helpers.String("node", name), helpers.Error(err))
			continue
		}
		reportUID, version := report.GetUID(), report.GetResourceVersion()
		if reportUID == "" || version == "" {
			continue
		}
		requestCtx, cancel = context.WithTimeout(ctx, nodeStatusGCRequest)
		err = g.dynamic.Resource(sandboxpolicy.NodeStatusGVR).Namespace(report.GetNamespace()).Delete(requestCtx, report.GetName(), metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{UID: &reportUID, ResourceVersion: &version},
		})
		cancel()
		if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			logger.L().Warning("sandbox policy: node status cleanup cannot delete a report; will retry", helpers.String("namespace", report.GetNamespace()), helpers.String("name", report.GetName()), helpers.Error(err))
		}
	}
	return ctx.Err()
}

// listReports lists every report in every namespace, or fails: a partial
// list is never used.
func (g *nodeStatusGC) listReports(ctx context.Context) ([]unstructured.Unstructured, error) {
	var reports []unstructured.Unstructured
	options := metav1.ListOptions{Limit: 500}
	for {
		requestCtx, cancel := context.WithTimeout(ctx, nodeStatusGCRequest)
		page, err := g.dynamic.Resource(sandboxpolicy.NodeStatusGVR).List(requestCtx, options)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("list sandbox policy node statuses: %w", err)
		}
		reports = append(reports, page.Items...)
		if options.Continue = page.GetContinue(); options.Continue == "" {
			return reports, nil
		}
	}
}
