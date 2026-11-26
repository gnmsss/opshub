package domain

import "time"

// EventBus topic names subscribed by the Alerting engine.
const (
	TopicBackupFailed    = "backup.failed"
	TopicContainerExited = "container.exited"
	TopicHostOffline     = "host.offline"
	TopicHostOnline      = "host.online"
)

// BackupFailedEvent is published when a backup job or manual backup fails.
type BackupFailedEvent struct {
	OrgID      string
	ServerID   string
	ServerName string
	GroupID    string
	JobID      string
	Label      string
	Error      string
	At         time.Time
}

func (e BackupFailedEvent) Topic() string { return TopicBackupFailed }
func (e BackupFailedEvent) OccurredAt() time.Time {
	if e.At.IsZero() {
		return time.Now().UTC()
	}
	return e.At
}

// ContainerExitedEvent is published when a managed container exits abnormally.
type ContainerExitedEvent struct {
	OrgID         string
	ServerID      string
	ServerName    string
	GroupID       string
	ContainerID   string
	ContainerName string
	ExitCode      int
	Reason        string
	At            time.Time
}

func (e ContainerExitedEvent) Topic() string { return TopicContainerExited }
func (e ContainerExitedEvent) OccurredAt() time.Time {
	if e.At.IsZero() {
		return time.Now().UTC()
	}
	return e.At
}

// HostOfflineEvent is published when a managed agent host disconnects.
type HostOfflineEvent struct {
	OrgID      string
	ServerID   string
	ServerName string
	GroupID    string
	Reason     string
	At         time.Time
}

func (e HostOfflineEvent) Topic() string { return TopicHostOffline }
func (e HostOfflineEvent) OccurredAt() time.Time {
	if e.At.IsZero() {
		return time.Now().UTC()
	}
	return e.At
}

// HostOnlineEvent is published when a managed agent host reconnects.
type HostOnlineEvent struct {
	OrgID      string
	ServerID   string
	ServerName string
	GroupID    string
	At         time.Time
}

func (e HostOnlineEvent) Topic() string { return TopicHostOnline }
func (e HostOnlineEvent) OccurredAt() time.Time {
	if e.At.IsZero() {
		return time.Now().UTC()
	}
	return e.At
}
