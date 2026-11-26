package backup

import (
	"context"
	"errors"

	"opshub/internal/server/database"
	"opshub/internal/server/store"
)

// Keep credential-bearing configuration in worker memory only; never put
// this plan in BackupRecord, job data, audit metadata or error output.
type backupPlan struct {
	spec     Spec
	database *frozenDatabasePlan
}

type frozenDatabasePlan struct {
	instance store.DBInstance
	storage  store.Storage
}

var (
	errPostgresSourceChanged = errors.New("PostgreSQL 备份源已变更或不可用，未开始备份")
	errPostgresDestChanged   = errors.New("PostgreSQL 备份存储已变更或不可用，未开始备份")
	errMySQLSourceChanged    = errors.New("MySQL / MariaDB 备份源已变更或不可用，未开始备份")
	errMySQLDestChanged      = errors.New("MySQL / MariaDB 备份存储已变更或不可用，未开始备份")
)

func (m *Manager) prepareBackupPlan(ctx context.Context, s Spec) (backupPlan, error) {
	st, inst, err := m.validateSpec(ctx, &s)
	if err != nil {
		return backupPlan{}, err
	}
	result := backupPlan{spec: s}
	if freezesBackupPlan(s.Kind) {
		if s.Kind == "postgres" && inst.PostgresBackupRevision < 1 {
			return backupPlan{}, errPostgresSourceChanged
		}
		if s.Kind == "mysql" && inst.MySQLBackupRevision < 1 {
			return backupPlan{}, errMySQLSourceChanged
		}
		if s.Kind == "mysql" && st.Revision < 1 {
			return backupPlan{}, errMySQLDestChanged
		}
		if s.JobID != nil {
			jobID := *s.JobID
			result.spec.JobID = &jobID
		}
		result.database = &frozenDatabasePlan{instance: *inst, storage: *st}
	}
	return result, nil
}

func freezesBackupPlan(kind string) bool { return kind == "postgres" || kind == "mysql" }

func backupPlanErrors(kind string) (source, destination error) {
	if kind == "mysql" {
		return errMySQLSourceChanged, errMySQLDestChanged
	}
	return errPostgresSourceChanged, errPostgresDestChanged
}

func (m *Manager) plannedBackupStorage(ctx context.Context, plan backupPlan) (*store.Storage, error) {
	if !freezesBackupPlan(plan.spec.Kind) {
		st, err := m.store.GetStorage(ctx, plan.spec.StorageID)
		if err != nil {
			return nil, errors.New("存储不存在")
		}
		return st, nil
	}
	sourceChanged, destChanged := backupPlanErrors(plan.spec.Kind)
	frozen := plan.database
	if frozen == nil {
		return nil, sourceChanged
	}
	// An edit or deletion already visible when the worker starts must not
	// silently retarget this attempt. Never dispatch using the new values.
	if plan.spec.Kind == "mysql" {
		inst, dest, err := m.store.ReadMySQLBackupConfiguration(ctx, plan.spec.ServerID, plan.spec.Source.InstanceID, plan.spec.StorageID)
		if errors.Is(err, store.ErrMySQLBackupStorage) {
			return nil, destChanged
		}
		if err != nil || !sameDatabaseBackupSource(*inst, frozen.instance) {
			return nil, sourceChanged
		}
		if *dest != frozen.storage {
			return nil, destChanged
		}
	} else {
		inst, err := m.store.GetDBInstance(ctx, plan.spec.Source.InstanceID)
		if err != nil || !sameDatabaseBackupSource(*inst, frozen.instance) {
			return nil, sourceChanged
		}
		dest, err := m.store.GetStorage(ctx, plan.spec.StorageID)
		if err != nil || *dest != frozen.storage {
			return nil, destChanged
		}
	}
	selected := frozen.storage
	return &selected, nil
}

// Display name and the last observed server version are not inputs to
// the dump. All other instance fields, including encrypted credentials,
// must still match.
func sameDatabaseBackupSource(a, b store.DBInstance) bool {
	a.Name, a.Version = "", ""
	b.Name, b.Version = "", ""
	return a == b
}

func (m *Manager) plannedDatabaseClient(plan backupPlan) (database.Client, error) {
	sourceChanged, _ := backupPlanErrors(plan.spec.Kind)
	if plan.database == nil {
		return database.Client{}, sourceChanged
	}
	inst := plan.database.instance
	pw, err := m.box.Decrypt(inst.Password)
	if err != nil {
		return database.Client{}, sourceChanged
	}
	return database.Client{Inst: &inst, Password: pw}, nil
}
