// Package app assembles OpsHub's optional enterprise extensions via Go build
// tags (`!ee` for pure CE Core, `ee` for Enterprise Edition) without leaking
// any EE implementation code into CE binaries.
package app

import (
	"context"
	"log/slog"

	entitlementapp "opshub/internal/modules/entitlement/app"
	nodeapp "opshub/internal/modules/node/app"
	platformdb "opshub/internal/platform/db"
	"opshub/internal/platform/eventbus"
	"opshub/internal/platform/extension"
	"opshub/internal/platform/ha"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

// ExtensionDeps provides shared platform dependencies to edition extension assemblers.
type ExtensionDeps struct {
	Store             *store.Store
	DB                *platformdb.DB
	Hub               *hub.Hub
	Elector           ha.LeaderElector
	ClusterRegistry   ha.ClusterRegistry
	AgentRoutes       ha.AgentRouteRegistry
	ClusterBus        ha.ClusterBus
	CAManager         *nodeapp.CAManager
	EventBus          *eventbus.Bus
	Entitlement       *entitlementapp.Service
	SecretBox         *secret.Box
	Logger            *slog.Logger
	NodeID            string
	PeerListenAddr    string
	PeerAdvertiseAddr string
}

type clusterBusAdapter struct {
	bus ha.ClusterBus
}

func (a clusterBusAdapter) Publish(ctx context.Context, channel, payload string) error {
	return a.bus.Publish(ctx, channel, payload)
}

func (a clusterBusAdapter) Subscribe(ctx context.Context, channel string, handler extension.ClusterEventHandler) (func(), error) {
	return a.bus.Subscribe(ctx, channel, func(hctx context.Context, ch, payload string) {
		handler(hctx, ch, payload)
	})
}

// AssembleExtensions creates a fresh extension.Registry, wires platform HA
// primitives (DistributedLocker, ClusterEventBus), and registers any
// edition-specific modules compiled into this binary.
//
// In standard CE builds (`go build ./cmd/server`), zero EE modules are compiled
// or registered. In EE builds (`go build -tags ee ./cmd/server`), all EE modules
// register first, then collected ee_schema_migrations execute centrally, then
// optional OnSchemaReady hooks run.
func AssembleExtensions(ctx context.Context, deps ExtensionDeps) (*extension.Registry, error) {
	reg := extension.NewRegistry()
	if deps.Elector != nil {
		reg.SetDistributedLocker(deps.Elector)
	}
	if deps.ClusterBus != nil {
		reg.SetClusterEventBus(clusterBusAdapter{bus: deps.ClusterBus})
	}
	if err := registerEditionExtensions(ctx, reg, deps); err != nil {
		return nil, err
	}
	return reg, nil
}
