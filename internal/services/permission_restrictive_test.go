package services

import (
	"testing"

	"github.com/filenext/nextfile/internal/models"
)

func TestRestrictiveZoneBlocksOthers(t *testing.T) {
	entries := []models.PathACLEntry{
		{
			StorageID: 1, Path: "/secret", PrincipalType: "department", PrincipalID: 10,
			PermAllow: PermViewer, Inherit: 1,
		},
	}
	userIn := models.User{ID: 1, DepartmentID: ptrUint(10)}
	userOut := models.User{ID: 2, DepartmentID: ptrUint(20)}

	ok, inZone := restrictiveZoneFromEntries(userIn, "/secret/file.txt", PermList, entries)
	if !inZone || !ok {
		t.Fatalf("dept member should see: inZone=%v ok=%v", inZone, ok)
	}
	ok, inZone = restrictiveZoneFromEntries(userOut, "/secret/file.txt", PermList, entries)
	if !inZone || ok {
		t.Fatalf("other dept should not see: inZone=%v ok=%v", inZone, ok)
	}
	ok, inZone = restrictiveZoneFromEntries(userOut, "/public/file.txt", PermList, entries)
	if inZone {
		t.Fatalf("outside zone should not be restricted")
	}
}

func ptrUint(v uint) *uint { return &v }
