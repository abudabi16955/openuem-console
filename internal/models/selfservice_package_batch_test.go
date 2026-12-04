package models

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/google/uuid"
	"github.com/open-uem/ent"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/ent/task"
	"github.com/stretchr/testify/require"
)

// countingDriver counts the SELECT statements sent through the ent client.
type countingDriver struct {
	dialect.Driver
	queries atomic.Int64
}

func (d *countingDriver) Query(ctx context.Context, query string, args, v any) error {
	d.queries.Add(1)
	return d.Driver.Query(ctx, query, args, v)
}

// B-10: the number of queries used to list linked profiles does not grow with the number of packages.
func TestProfileBatchIsNotNPlusOne(t *testing.T) {
	ctx := context.Background()
	drv, err := entsql.Open("sqlite3", "file:profile-batch-nplus1?mode=memory&cache=shared&_fk=1")
	require.NoError(t, err)
	counter := &countingDriver{Driver: drv}
	client := ent.NewClient(ent.Driver(counter))
	t.Cleanup(func() { client.Close() })
	require.NoError(t, client.Schema.Create(ctx))
	m := &Model{Client: client}

	tenant := client.Tenant.Create().SetDescription("T").SetIsDefault(true).SaveX(ctx)
	profiles := make([]*ent.Profile, 3)
	for i := range profiles {
		profiles[i] = client.Profile.Create().SetName(fmt.Sprintf("P%d", i)).SetApplyToAll(true).AddTenantIDs(tenant.ID).SaveX(ctx)
	}
	build := func(n int) []*ent.SelfServicePackage {
		pkgs := make([]*ent.SelfServicePackage, 0, n)
		for i := 0; i < n; i++ {
			pkg, err := m.CreateSelfServicePackageForTenant(ctx, tenant.ID, fmt.Sprintf("pkg-%d-%s", i, uuid.NewString()[:6]), "", "General", "1.0",
				selfservicepackage.PackageTypeMsi, selfservicepackage.SourceTypeHTTPS, "https://example.com/a.msi", "", "",
				selfservicepackage.ExecutionContextSystem, "", "", true)
			require.NoError(t, err)
			for j, p := range profiles {
				client.Task.Create().SetName("t").SetProfileID(p.ID).SetAgentType(task.AgentTypeWindows).SetOrder(j + 1).
					SetSelfServicePackageID(pkg.ID).SetType(task.TypeMsiInstall).SaveX(ctx)
			}
			pkgs = append(pkgs, pkg)
		}
		return pkgs
	}
	measure := func(pkgs []*ent.SelfServicePackage) (int64, map[uuid.UUID][]*ent.Profile) {
		before := counter.queries.Load()
		got, err := m.GetSelfServicePackageProfilesBatch(ctx, tenant.ID, pkgs)
		require.NoError(t, err)
		return counter.queries.Load() - before, got
	}

	one := build(1)
	queriesOne, _ := measure(one)
	many := append(one, build(24)...)
	queriesMany, linked := measure(many)

	t.Logf("queries for 1 package: %d, for %d packages: %d", queriesOne, len(many), queriesMany)
	require.Equal(t, queriesOne, queriesMany, "query count must not depend on the number of packages")
	require.LessOrEqual(t, queriesMany, int64(3), "one task query plus its eager-loaded edges")
	for _, pkg := range many {
		require.Len(t, linked[pkg.ID], 3, "every package still gets all its profiles")
	}
}
