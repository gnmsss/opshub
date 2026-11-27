// Package app implements Node bounded context application services: host groups,
// tags, filtered server listing, and internal mTLS CA lifecycle management.
package app

import (
	"context"
	"slices"
	"strings"

	"opshub/internal/modules/node/domain"
	"opshub/internal/platform/clientip"
)

// Service orchestrates host group CRUD, server metadata updates, and filtered listing.
type Service struct {
	groups  domain.GroupRepository
	servers domain.ServerRepository
	router  domain.AgentRouter
	orgID   string
}

// NewService constructs a Node application service.
func NewService(groups domain.GroupRepository, servers domain.ServerRepository, router domain.AgentRouter) *Service {
	return &Service{
		groups:  groups,
		servers: servers,
		router:  router,
		orgID:   "default",
	}
}

func (s *Service) ListGroups(ctx context.Context) ([]*domain.ServerGroup, error) {
	return s.groups.ListGroups(ctx, s.orgID)
}

func (s *Service) CreateGroup(ctx context.Context, in domain.GroupCreateInput) (*domain.ServerGroup, error) {
	name, err := domain.ValidateGroupName(in.Name)
	if err != nil {
		return nil, err
	}
	color, err := domain.ValidateGroupColor(in.Color)
	if err != nil {
		return nil, err
	}
	desc, err := domain.ValidateDescription(in.Description)
	if err != nil {
		return nil, err
	}
	orgID := in.OrgID
	if orgID == "" {
		orgID = s.orgID
	}
	return s.groups.CreateGroup(ctx, domain.GroupCreateInput{
		OrgID:       orgID,
		Name:        name,
		Color:       color,
		Description: desc,
		SortOrder:   in.SortOrder,
	})
}

func (s *Service) UpdateGroup(ctx context.Context, id string, patch domain.GroupPatch) (*domain.ServerGroup, error) {
	if !domain.ValidServerID(id) {
		return nil, domain.ErrInvalidInput
	}
	clean := domain.GroupPatch{SortOrder: patch.SortOrder}
	if patch.Name != nil {
		v, err := domain.ValidateGroupName(*patch.Name)
		if err != nil {
			return nil, err
		}
		clean.Name = &v
	}
	if patch.Color != nil {
		v, err := domain.ValidateGroupColor(*patch.Color)
		if err != nil {
			return nil, err
		}
		clean.Color = &v
	}
	if patch.Description != nil {
		v, err := domain.ValidateDescription(*patch.Description)
		if err != nil {
			return nil, err
		}
		clean.Description = &v
	}
	return s.groups.UpdateGroup(ctx, id, clean)
}

func (s *Service) DeleteGroup(ctx context.Context, id string) error {
	if !domain.ValidServerID(id) {
		return domain.ErrInvalidInput
	}
	return s.groups.DeleteGroup(ctx, id)
}

// UpdateServer applies a validated partial patch (name, group_id, tags, note).
func (s *Service) UpdateServer(ctx context.Context, id string, patch domain.ServerPatch) error {
	if !domain.ValidServerID(id) {
		return domain.ErrNotFound
	}
	if patch.Name == nil && patch.GroupID == nil && patch.Tags == nil && patch.Note == nil {
		return domain.ErrInvalidInput
	}
	clean := domain.ServerPatch{}
	if patch.Name != nil {
		v, err := domain.ValidateGroupName(*patch.Name)
		if err != nil {
			return err
		}
		clean.Name = &v
	}
	if patch.GroupID != nil {
		gid := strings.TrimSpace(*patch.GroupID)
		if gid != "" && !domain.ValidServerID(gid) {
			return domain.ErrInvalidInput
		}
		clean.GroupID = &gid
	}
	if patch.Tags != nil {
		tags, err := domain.NormalizeTags(*patch.Tags)
		if err != nil {
			return err
		}
		clean.Tags = &tags
	}
	if patch.Note != nil {
		note, err := domain.ValidateNote(*patch.Note)
		if err != nil {
			return err
		}
		clean.Note = &note
	}
	return s.servers.UpdateServerMetadata(ctx, id, clean)
}

// ListServers returns enriched server views filtered by optional group_id, tag,
// status (online|offline), and free-text query q.
func (s *Service) ListServers(ctx context.Context, filter domain.ServerFilter) ([]domain.ServerView, error) {
	servers, err := s.servers.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := s.groups.ListGroups(ctx, s.orgID)
	if err != nil {
		return nil, err
	}
	groupNames := make(map[string]string, len(groups))
	for _, g := range groups {
		groupNames[g.ID] = g.Name
	}
	tagsMap, err := s.servers.ListServerTagsMap(ctx)
	if err != nil {
		return nil, err
	}

	groupFilter := strings.TrimSpace(filter.GroupID)
	tagFilter := strings.TrimSpace(filter.Tag)
	statusFilter := strings.ToLower(strings.TrimSpace(filter.Status))
	queryFilter := strings.ToLower(strings.TrimSpace(filter.Query))

	out := make([]domain.ServerView, 0, len(servers))
	for _, srv := range servers {
		tags := tagsMap[srv.ID]
		if tags == nil {
			tags = []string{}
		}
		caps := srv.Host.Capabilities
		if caps == nil {
			caps = []string{}
		}
		view := domain.ServerView{
			Server:       srv,
			GroupName:    groupNames[srv.GroupID],
			Tags:         tags,
			Capabilities: caps,
		}
		if srv.Mode == "agent" && s.router != nil {
			view.Status = s.router.HostStatus(srv.ID)
			attached := view.Status.ControlTunnelAttached
			view.AgentControlTunnelAttached = &attached
		}

		applyLegacyPeerAddress(&view)
		if groupFilter != "" {
			if groupFilter == "ungrouped" || groupFilter == "none" {
				if srv.GroupID != "" {
					continue
				}
			} else if srv.GroupID != groupFilter {
				continue
			}
		}
		if tagFilter != "" && !containsString(tags, tagFilter) {
			continue
		}
		if statusFilter == "online" && !view.Status.Online {
			continue
		}
		if statusFilter == "offline" && view.Status.Online {
			continue
		}
		if queryFilter != "" && !matchesServerQuery(view, queryFilter) {
			continue
		}
		out = append(out, view)
	}
	return out, nil
}

// GetServer returns a single enriched server view by ID within the caller's org.
func (s *Service) GetServer(ctx context.Context, id string) (*domain.ServerView, error) {
	if !domain.ValidServerID(id) {
		return nil, domain.ErrNotFound
	}
	servers, err := s.ListServers(ctx, domain.ServerFilter{})
	if err != nil {
		return nil, err
	}
	for i := range servers {
		if servers[i].ID == id {
			view := servers[i]
			return &view, nil
		}
	}
	return nil, domain.ErrNotFound
}

func containsString(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

// The router's RemoteAddr originates at the Hub trust boundary. Only
// legacy Agents use that observation as a display fallback.
func applyLegacyPeerAddress(v *domain.ServerView) {
	if v.Mode != "agent" || v.PublicIP != "" || v.PublicIPSource != "" ||
		slices.Contains(v.Host.Capabilities, clientip.HostAddressCapability) {
		return
	}
	if ip, ok := clientip.PublicHostIP(v.Status.RemoteAddr); ok {
		server := *v.Server
		server.PublicIP, server.PublicIPSource = ip.String(), "peer"
		v.Server = &server
	}
}

func matchesServerQuery(v domain.ServerView, q string) bool {
	if strings.Contains(strings.ToLower(v.Name), q) ||
		strings.Contains(strings.ToLower(v.ID), q) ||
		strings.Contains(strings.ToLower(v.Host.Hostname), q) ||
		strings.Contains(strings.ToLower(v.PublicIP), q) ||
		strings.Contains(strings.ToLower(v.LANIP), q) ||
		strings.Contains(strings.ToLower(v.Status.RemoteAddr), q) ||
		strings.Contains(strings.ToLower(v.Note), q) ||
		strings.Contains(strings.ToLower(v.GroupName), q) {
		return true
	}
	for _, ip := range v.Host.IPAddrs {
		if strings.Contains(strings.ToLower(ip), q) {
			return true
		}
	}
	for _, tag := range v.Tags {
		if strings.Contains(strings.ToLower(tag), q) {
			return true
		}
	}
	return false
}
