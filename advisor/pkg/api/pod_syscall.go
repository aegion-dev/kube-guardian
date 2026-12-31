package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/rs/zerolog/log"
)

type PodSysCall struct {
	Syscalls []string `json:"syscalls"`
	Arch     string   `json:"arch"`
}

type PodSysCallResponse struct {
	PodName      string `json:"pod_name"`
	PodNamespace string `json:"pod_namespace"`
	Syscalls     string `json:"syscalls"`
	Arch         string `json:"arch"`
}

// GetPodCaptureLevel is the tier the pod's system calls are recorded at, ""
// when the broker has none.
func GetPodCaptureLevel(namespace, podName string) (string, error) {
	body, err := brokerGetBody("GetPodCaptureLevel", podPath("name", namespace, podName))
	if err != nil {
		return "", err
	}
	var pod struct {
		PodNamespace string `json:"pod_namespace"`
		CaptureLevel string `json:"capture_level"`
	}
	if err := json.Unmarshal(body, &pod); err != nil {
		return "", fmt.Errorf("GetPodCaptureLevel: %w", err)
	}
	if namespace != "" && pod.PodNamespace != namespace {
		return "", fmt.Errorf("GetPodCaptureLevel: the broker answered for namespace %q", pod.PodNamespace)
	}
	return pod.CaptureLevel, nil
}

func GetPodSysCall(namespace, podName string) (PodSysCall, error) {
	resp, err := brokerGet(podPath("syscalls", namespace, podName))
	if err != nil {
		log.Error().Err(err).Msg("GetPodSysCall: Error making GET request")
		return PodSysCall{}, err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Error().Err(closeErr).Msg("GetPodSysCall: Error closing response body")
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return PodSysCall{}, fmt.Errorf("GetPodSysCall: received non-OK HTTP status code: %v", resp.StatusCode)
	}

	body, err := io.ReadAll(limitBody(resp.Body, maxBrokerResponseBytes))
	if err != nil {
		log.Error().Err(err).Msg("GetPodSysCall: Error reading response body")
		return PodSysCall{}, err
	}

	var podSysCallsResponse []PodSysCallResponse
	if err := json.Unmarshal(body, &podSysCallsResponse); err != nil {
		log.Error().Err(err).Msg("GetPodSysCall: Error unmarshalling JSON")
		return PodSysCall{}, err
	}

	// A broker before 1.21.0 ignores the namespace, and has none for these.
	podSysCallsResponse = slices.DeleteFunc(podSysCallsResponse, func(r PodSysCallResponse) bool {
		return namespace != "" && r.PodNamespace != "" && r.PodNamespace != namespace
	})

	if len(podSysCallsResponse) == 0 {
		return PodSysCall{}, fmt.Errorf("GetPodSysCall: No pod syscall found in database")
	}

	var podSysCalls PodSysCall

	podSysCalls.Syscalls = strings.Split(podSysCallsResponse[0].Syscalls, ",")
	podSysCalls.Arch = podSysCallsResponse[0].Arch

	return podSysCalls, nil
}
