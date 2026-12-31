package secrets_test

import (
	"fmt"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/secrets"
)

func TestSecretServiceConcurrentVersions(t *testing.T) {
	f := newSecretFixture(t)

	item := createTestSecret(
		t,
		f,
		f.ownerID,
		f.workspace,
		"CONCURRENT_SECRET",
		[]byte("initial-value"),
	)

	id := secretTestID(t, item)

	const writers = 8

	type writeResult struct {
		version int64
		value   string
		err     error
	}

	start := make(chan struct{})
	results := make(chan writeResult, writers)

	for i := 0; i < writers; i++ {
		go func(index int) {
			<-start

			actorID := f.ownerID

			if index%2 == 0 {
				actorID = f.adminID
			}

			value := fmt.Sprintf(
				"concurrent-test-value-%d",
				index,
			)

			result, err := f.service.UpdateValue(
				f.ctx,
				asUser(actorID),
				f.workspace,
				id,
				secrets.UpdateValueInput{
					Value: []byte(value),
				},
			)

			results <- writeResult{
				version: result.Secret.LatestVersion,
				value:   value,
				err:     err,
			}
		}(i)
	}

	t.Log("starting concurrent secret value updates")

	close(start)

	expected := map[int64]string{
		1: "initial-value",
	}

	for i := 0; i < writers; i++ {
		result := <-results

		if result.err != nil {
			t.Errorf(
				"concurrent secret update failed: %v",
				result.err,
			)
			continue
		}

		if _, exists := expected[result.version]; exists {
			t.Errorf(
				"duplicate version number: %d",
				result.version,
			)
			continue
		}

		expected[result.version] = result.value
	}

	if t.Failed() {
		return
	}

	t.Log("verifying contiguous and decryptable versions")

	versions := getStoredVersions(t, f, id)

	if len(versions) != writers+1 {
		t.Fatal("incorrect number of stored versions")
	}

	for i, version := range versions {
		expectedNumber := int64(i + 1)

		if version.Version != expectedNumber {
			t.Fatal("non-contiguous secret versions")
		}

		value, exists := expected[expectedNumber]

		if !exists {
			t.Fatal("missing expected secret version")
		}

		requireVersionValue(
			t,
			f,
			f.workspace,
			version,
			[]byte(value),
		)
	}

	current := getTestSecret(
		t,
		f,
		f.workspace,
		id,
	)

	if current.LatestVersion != int64(writers+1) {
		t.Fatal("incorrect current secret version")
	}

	requireSecretAuditCount(
		t,
		f,
		id,
		writers+1,
	)

	requireSecretWorkspaceCounts(
		t,
		f,
		1,
		writers+1,
		writers+1,
	)
}
