package domain

import (
	"context"
	"slices"
)

// CEAuthorizer implements OpsHub CE's built-in 4-role RBAC policy
// (owner / admin / operator / viewer). EE extensions may wrap or replace this
// port with group-scoped and custom-role RBAC.
type CEAuthorizer struct{}

var _ Authorizer = (*CEAuthorizer)(nil)

// NewCEAuthorizer returns the default CE Authorizer.
func NewCEAuthorizer() *CEAuthorizer {
	return &CEAuthorizer{}
}

var rolePermissions = map[string][]string{
	RoleOwner: {"*"},
	RoleAdmin: {
		"users:*",
		"security:*",
		"audit:read",
		"audit:export",
		"hosts:*",
		"sites:*",
		"docker:*",
		"databases:*",
		"backups:*",
		"cron:*",
		"alerts:*",
		"settings:read",
		"settings:write",
		"system:read",
		"license:read",
		"auth:self",
	},
	RoleOperator: {
		"hosts:*",
		"sites:*",
		"docker:*",
		"databases:*",
		"backups:*",
		"cron:*",
		"alerts:*",
		"audit:read",
		"settings:read",
		"auth:self",
	},
	RoleViewer: {
		"hosts:read",
		"sites:read",
		"docker:read",
		"databases:read",
		"backups:read",
		"cron:read",
		"alerts:read",
		"audit:read",
		"settings:read",
		"auth:self",
	},
}

// PermissionsForRole returns a defensive copy of the permission grants for role.
// Unknown roles receive an empty slice (fail-closed).
func (a *CEAuthorizer) PermissionsForRole(role string) []string {
	perms, ok := rolePermissions[role]
	if !ok {
		return []string{}
	}
	return slices.Clone(perms)
}

// Authorize checks whether actor holds perm. Failing closed when role/permissions
// are missing or org_id does not match.
func (a *CEAuthorizer) Authorize(_ context.Context, actor Actor, perm Permission) error {
	if actor.OrgID != "" && perm.OrgID != "" && actor.OrgID != perm.OrgID {
		return ErrForbidden
	}
	perms := actor.Permissions
	if len(perms) == 0 && actor.Role != "" {
		perms = a.PermissionsForRole(actor.Role)
	}
	if len(perms) == 0 {
		return ErrForbidden
	}
	exact := perm.Resource + ":" + perm.Action
	wildResource := perm.Resource + ":*"
	for _, p := range perms {
		if p == "*" || p == exact || p == wildResource {
			return nil
		}
	}
	return ErrForbidden
}
