package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"opshub/internal/platform/clientip"
	platformdb "opshub/internal/platform/db"
)

// HostAddresses is independent of connection provenance and is exposed at
// the top level of the server API.
type HostAddresses struct {
	LANIP          string `json:"lan_ip"`
	PublicIP       string `json:"public_ip"`
	PublicIPSource string `json:"public_ip_source"`
}

const hostAddressMigration = `ALTER TABLE servers ADD COLUMN lan_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN public_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN public_ip_source TEXT NOT NULL DEFAULT '';`

func migrateHostAddresses(ctx context.Context, tx *platformdb.Tx, dialect platformdb.Dialect) error {
	if err := addInventoryTextColumns(ctx, tx, dialect, "servers", []string{"lan_ip", "public_ip", "public_ip_source"}); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, "SELECT id, host_json, lan_ip, public_ip, public_ip_source FROM servers WHERE mode = 'agent' AND (lan_ip = '' OR (public_ip = '' AND public_ip_source = '') OR public_ip_source = '')")
	if err != nil {
		return err
	}
	type backfill struct {
		id string
		HostAddresses
	}
	var changes []backfill
	for rows.Next() {
		var row backfill
		var raw string
		if err := rows.Scan(&row.id, &raw, &row.LANIP, &row.PublicIP, &row.PublicIPSource); err != nil {
			rows.Close()
			return err
		}
		var host HostInfo
		_ = json.Unmarshal([]byte(raw), &host)
		if addresses := withLegacyNICFallback(row.HostAddresses, host); addresses != row.HostAddresses {
			changes = append(changes, backfill{row.id, addresses})
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, change := range changes {
		if _, err := tx.ExecContext(ctx, "UPDATE servers SET "+observedAddressAssignments+" WHERE id = ?", change.LANIP, change.PublicIP, change.PublicIPSource, change.id); err != nil {
			return err
		}
	}
	return nil
}

func withLegacyNICFallback(addresses HostAddresses, host HostInfo) HostAddresses {
	if slices.Contains(host.Capabilities, clientip.HostAddressCapability) {
		return addresses
	}
	if addresses.LANIP == "" {
		addresses.LANIP = clientip.PreferLAN(host.IPAddrs, nil)
	}
	if addresses.PublicIPSource == "" {
		nic := clientip.PreferPublic(host.IPAddrs)
		if addresses.PublicIP == "" {
			addresses.PublicIP = nic
		}
		if nic != "" && addresses.PublicIP == nic {
			addresses.PublicIPSource = "nic"
		}
	}
	return addresses
}

func agentInventoryAddresses(host HostInfo) HostAddresses {
	return withLegacyNICFallback(host.Addresses, host)
}

// Apply the manual override check in SQL, including when a writer installed
// an override between the inventory read and this statement.
const observedAddressAssignments = `lan_ip = ?,
public_ip = CASE WHEN public_ip_source = 'manual' THEN public_ip ELSE ? END,
public_ip_source = CASE WHEN public_ip_source = 'manual' THEN public_ip_source ELSE ? END`

// The controller's connection fence stays in host_json and never enters the
// public inventory. It prevents displaced HA sessions from writing updates.
type hostInventoryRow struct {
	HostInfo
	Session string `json:"_address_session,omitempty"`
}

const agentHostScope = "id = ? AND COALESCE(NULLIF(org_id, ''), 'default') = ? AND mode = 'agent'"

func (s *Store) readHostInventory(ctx context.Context, id, orgID string) (hostInventoryRow, string, error) {
	var row hostInventoryRow
	var raw string
	var addresses HostAddresses
	err := s.db.QueryRowContext(ctx, "SELECT host_json, lan_ip, public_ip, public_ip_source FROM servers WHERE "+agentHostScope, id, orgID).
		Scan(&raw, &addresses.LANIP, &addresses.PublicIP, &addresses.PublicIPSource)
	if errors.Is(err, sql.ErrNoRows) {
		return row, "", ErrNotFound
	}
	if err == nil {
		_ = json.Unmarshal([]byte(raw), &row)
		row.Addresses = addresses
	}
	return row, raw, err
}

// BeginAgentHostInventory claims this authenticated Connect's fence. A
// delayed claim may only replace the owner that was present at authentication.
func (s *Store) BeginAgentHostInventory(ctx context.Context, id, orgID, prior, session string, host HostInfo, deferred bool) (bool, error) {
	current, raw, err := s.readHostInventory(ctx, id, orgID)
	if err != nil {
		return false, err
	}
	if deferred && current.Session != prior && current.Session != session {
		return false, nil
	}
	next, err := json.Marshal(hostInventoryRow{HostInfo: host, Session: session})
	if err != nil {
		return false, err
	}
	addresses := agentInventoryAddresses(host)
	res, err := s.db.ExecContext(ctx, "UPDATE servers SET host_json = ?, last_seen_at = ?, "+observedAddressAssignments+" WHERE "+agentHostScope+" AND host_json = ?",
		string(next), time.Now().Unix(), addresses.LANIP, addresses.PublicIP, addresses.PublicIPSource, id, orgID, raw)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) UpdateAgentHostAddresses(ctx context.Context, id, orgID, session string, host HostInfo) (bool, error) {
	current, raw, err := s.readHostInventory(ctx, id, orgID)
	if err != nil || current.Session != session {
		return false, err
	}
	observed := host.Addresses
	addresses := observed
	if current.Addresses.PublicIPSource == "manual" {
		addresses.PublicIP = current.Addresses.PublicIP
		addresses.PublicIPSource = "manual"
	}
	if current.Addresses == addresses && slices.Equal(current.IPAddrs, host.IPAddrs) {
		return true, nil
	}
	current.IPAddrs = host.IPAddrs
	next, err := json.Marshal(current)
	if err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, "UPDATE servers SET host_json = ?, "+observedAddressAssignments+" WHERE "+agentHostScope+" AND host_json = ?",
		string(next), observed.LANIP, observed.PublicIP, observed.PublicIPSource, id, orgID, raw)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
