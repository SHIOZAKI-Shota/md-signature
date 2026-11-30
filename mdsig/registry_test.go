package mdsig

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestRegistryGenerated(t *testing.T) {
	b, err := os.ReadFile("registry.json")
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Methods []struct {
			Name                                          string
			SignerKey, KeySnapshot, UserVerified, Handoff bool
		}
		Algorithms []struct{ Name, KeyType string }
		Hashes     []string
		Limits     []struct {
			Go    string
			Value int
		}
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	stale := "registry_gen.go is out of date (run npm run build:registry in packages/core)"
	var methods []methodTraits
	for _, m := range r.Methods {
		methods = append(methods, methodTraits{name: m.Name, signerKey: m.SignerKey, keySnapshot: m.KeySnapshot, userVerified: m.UserVerified, handoff: m.Handoff})
	}
	if !reflect.DeepEqual(methods, methodTable) {
		t.Error(stale + ": methods")
	}
	algs := map[string]string{}
	for _, a := range r.Algorithms {
		algs[a.Name] = a.KeyType
	}
	if !reflect.DeepEqual(algs, algorithmKeyTypes) || !reflect.DeepEqual(r.Hashes, supportedHashes) {
		t.Error(stale + ": algorithms or hashes")
	}
	limits := map[string]int{
		"MaxChainBlocks": MaxChainBlocks, "maxRequireLines": maxRequireLines, "maxRequireSteps": maxRequireSteps, "maxRosters": maxRosters,
		"maxRosterQueries": maxRosterQueries, "maxSignedListBytes": maxSignedListBytes, "MaxResourceBytes": MaxResourceBytes,
		"MaxDecodedBytes": MaxDecodedBytes, "maxDerDepth": maxDerDepth,
	}
	if len(limits) != len(r.Limits) {
		t.Error(stale + ": limits added or removed")
	}
	for _, l := range r.Limits {
		if v, ok := limits[l.Go]; !ok || v != l.Value {
			t.Errorf("%s: %s", stale, l.Go)
		}
	}
}
