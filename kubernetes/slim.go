package main

import (
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Transformações dos informers: o cache guarda só os campos que a coleta e os logs usam. Num pod típico isso tira
// env, volumes, probes, imagens, anotações e managedFields; num nó, a lista de imagens (que costuma ser o maior campo).

func slimObject(obj any) (any, error) {
	switch o := obj.(type) {
	case *corev1.Pod:
		return slimPod(o), nil
	case *corev1.Node:
		return slimNode(o), nil
	case *autoscalingv2.HorizontalPodAutoscaler:
		return slimHPA(o), nil
	case *corev1.Service:
		return slimService(o), nil
	case *discoveryv1.EndpointSlice:
		return slimEndpointSlice(o), nil
	case *networkingv1.Ingress:
		return slimIngress(o), nil
	}
	return obj, nil
}

func slimMeta(m metav1.ObjectMeta) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name: m.Name, Namespace: m.Namespace, UID: m.UID, ResourceVersion: m.ResourceVersion,
		CreationTimestamp: m.CreationTimestamp, DeletionTimestamp: m.DeletionTimestamp, OwnerReferences: m.OwnerReferences,
	}
}

func slimMetadata(obj any) (any, error) {
	if m, ok := obj.(*metav1.PartialObjectMetadata); ok {
		return &metav1.PartialObjectMetadata{TypeMeta: m.TypeMeta, ObjectMeta: slimMeta(m.ObjectMeta)}, nil
	}
	return obj, nil
}

func slimContainers(cs []corev1.Container) []corev1.Container {
	if len(cs) == 0 {
		return nil
	}
	out := make([]corev1.Container, len(cs))
	for i, c := range cs {
		out[i] = corev1.Container{Name: c.Name, Resources: corev1.ResourceRequirements{Requests: c.Resources.Requests, Limits: c.Resources.Limits},
			RestartPolicy: c.RestartPolicy}
	}
	return out
}

func slimState(s corev1.ContainerState) corev1.ContainerState {
	var out corev1.ContainerState
	if s.Running != nil {
		out.Running = &corev1.ContainerStateRunning{StartedAt: s.Running.StartedAt}
	}
	if s.Waiting != nil {
		out.Waiting = &corev1.ContainerStateWaiting{Reason: s.Waiting.Reason}
	}
	if s.Terminated != nil {
		out.Terminated = &corev1.ContainerStateTerminated{Reason: s.Terminated.Reason, ExitCode: s.Terminated.ExitCode,
			FinishedAt: s.Terminated.FinishedAt}
	}
	return out
}

func slimStatuses(ss []corev1.ContainerStatus) []corev1.ContainerStatus {
	if len(ss) == 0 {
		return nil
	}
	out := make([]corev1.ContainerStatus, len(ss))
	for i, s := range ss {
		out[i] = corev1.ContainerStatus{Name: s.Name, Ready: s.Ready, RestartCount: s.RestartCount,
			State: slimState(s.State), LastTerminationState: slimState(s.LastTerminationState)}
	}
	return out
}

func slimPod(p *corev1.Pod) *corev1.Pod {
	out := &corev1.Pod{
		TypeMeta:   p.TypeMeta,
		ObjectMeta: slimMeta(p.ObjectMeta),
		Spec: corev1.PodSpec{
			NodeName: p.Spec.NodeName, Overhead: p.Spec.Overhead,
			Containers: slimContainers(p.Spec.Containers), InitContainers: slimContainers(p.Spec.InitContainers),
		},
		Status: corev1.PodStatus{
			Phase: p.Status.Phase, Reason: p.Status.Reason,
			// Pod despejado (Evicted) ou recusado pelo nó: a mensagem diz o recurso que faltou
			Message:           truncateIf(p.Status.Reason != "", p.Status.Message, maxSchedulingMessage),
			ContainerStatuses: slimStatuses(p.Status.ContainerStatuses), InitContainerStatuses: slimStatuses(p.Status.InitContainerStatuses),
		},
	}
	// Deployment com o ReplicaSet já removido: o nome do workload sai do pod-template-hash
	if h := p.Labels["pod-template-hash"]; h != "" {
		out.Labels = map[string]string{"pod-template-hash": h}
	}
	// Pod do Job de varredura de vulnerabilidades (security.go): fica de fora da coleta e dos logs
	if p.Labels["app.kubernetes.io/name"] == scanLabelApp {
		if out.Labels == nil {
			out.Labels = map[string]string{}
		}
		out.Labels["app.kubernetes.io/name"] = scanLabelApp
	}
	// Ingress controllers (gateways.go): os labels dos seletores, o IP (o /metrics) e a porta anunciada do /metrics
	for k, v := range p.Labels {
		if podLabelKeys[k] {
			if out.Labels == nil {
				out.Labels = map[string]string{}
			}
			out.Labels[k] = v
		}
	}
	if v := p.Annotations[promPortAnnotation]; v != "" {
		out.Annotations = map[string]string{promPortAnnotation: v}
	}
	out.Status.PodIP = p.Status.PodIP
	for _, c := range p.Status.Conditions {
		switch {
		case c.Type == corev1.PodReady:
			out.Status.Conditions = append(out.Status.Conditions, corev1.PodCondition{Type: c.Type, Status: c.Status})
		case c.Type == corev1.PodScheduled && c.Status != corev1.ConditionTrue:
			// Pod sem nó: o motivo (Unschedulable) e a mensagem do agendador (falta de CPU/memória no cluster)
			out.Status.Conditions = append(out.Status.Conditions, corev1.PodCondition{Type: c.Type, Status: c.Status,
				Reason: c.Reason, Message: truncate(c.Message, maxSchedulingMessage)})
		}
	}
	return out
}

// Mensagem do agendador guardada por pod (com muitos nós ela lista os motivos de cada grupo de nós)
const maxSchedulingMessage = 512

func truncateIf(keep bool, s string, n int) string {
	if !keep {
		return ""
	}
	return truncate(s, n)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func slimHPA(h *autoscalingv2.HorizontalPodAutoscaler) *autoscalingv2.HorizontalPodAutoscaler {
	return &autoscalingv2.HorizontalPodAutoscaler{
		TypeMeta:   h.TypeMeta,
		ObjectMeta: slimMeta(h.ObjectMeta),
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: h.Spec.ScaleTargetRef, MinReplicas: h.Spec.MinReplicas, MaxReplicas: h.Spec.MaxReplicas,
		},
		Status: autoscalingv2.HorizontalPodAutoscalerStatus{
			CurrentReplicas: h.Status.CurrentReplicas, DesiredReplicas: h.Status.DesiredReplicas,
		},
	}
}

func slimNode(n *corev1.Node) *corev1.Node {
	out := &corev1.Node{
		TypeMeta:   n.TypeMeta,
		ObjectMeta: slimMeta(n.ObjectMeta),
		Spec:       corev1.NodeSpec{Unschedulable: n.Spec.Unschedulable},
		Status:     corev1.NodeStatus{Capacity: n.Status.Capacity, Allocatable: n.Status.Allocatable},
	}
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady || c.Type == corev1.NodeMemoryPressure {
			out.Status.Conditions = append(out.Status.Conditions, corev1.NodeCondition{Type: c.Type, Status: c.Status})
		}
	}
	return out
}

// podLabelKeys: labels dos pods guardados no cache (as chaves dos seletores dos ingress controllers). Definido em
// NewCollector, antes de os informers começarem.
var podLabelKeys = map[string]bool{}

const promPortAnnotation = "prometheus.io/port"

func slimService(svc *corev1.Service) *corev1.Service {
	return &corev1.Service{
		TypeMeta:   svc.TypeMeta,
		ObjectMeta: slimMeta(svc.ObjectMeta),
		Spec: corev1.ServiceSpec{Type: svc.Spec.Type, ClusterIP: svc.Spec.ClusterIP, Ports: svc.Spec.Ports,
			ExternalIPs: svc.Spec.ExternalIPs, ExternalName: svc.Spec.ExternalName},
		Status: corev1.ServiceStatus{LoadBalancer: svc.Status.LoadBalancer},
	}
}

// slimEndpointSlice guarda o service da slice e, de cada endpoint, se está pronto e o pod (sem os endereços).
func slimEndpointSlice(e *discoveryv1.EndpointSlice) *discoveryv1.EndpointSlice {
	out := &discoveryv1.EndpointSlice{TypeMeta: e.TypeMeta, ObjectMeta: slimMeta(e.ObjectMeta), AddressType: e.AddressType}
	if svc := e.Labels[discoveryv1.LabelServiceName]; svc != "" {
		out.Labels = map[string]string{discoveryv1.LabelServiceName: svc}
	}
	out.Endpoints = make([]discoveryv1.Endpoint, len(e.Endpoints))
	for i, ep := range e.Endpoints {
		out.Endpoints[i] = discoveryv1.Endpoint{Conditions: discoveryv1.EndpointConditions{Ready: ep.Conditions.Ready}}
		if ep.TargetRef != nil {
			out.Endpoints[i].TargetRef = &corev1.ObjectReference{Kind: ep.TargetRef.Kind, Name: ep.TargetRef.Name}
		}
	}
	return out
}

// Anotações do Ingress que o agente usa: a classe antiga e o URL map criado pelo controller do GCE
var ingressAnnotations = []string{ingressClassAnnotation, gceURLMapAnnotation}

func slimIngress(ing *networkingv1.Ingress) *networkingv1.Ingress {
	out := &networkingv1.Ingress{TypeMeta: ing.TypeMeta, ObjectMeta: slimMeta(ing.ObjectMeta), Spec: ing.Spec,
		Status: ing.Status}
	for _, k := range ingressAnnotations {
		if v := ing.Annotations[k]; v != "" {
			if out.Annotations == nil {
				out.Annotations = map[string]string{}
			}
			out.Annotations[k] = v
		}
	}
	// O certificado não importa, só os hosts com TLS
	out.Spec.TLS = make([]networkingv1.IngressTLS, len(ing.Spec.TLS))
	for i, t := range ing.Spec.TLS {
		out.Spec.TLS[i] = networkingv1.IngressTLS{Hosts: t.Hosts}
	}
	return out
}
