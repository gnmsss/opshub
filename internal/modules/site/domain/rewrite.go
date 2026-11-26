package domain

import "strings"

// RewritePreset defines a built-in Nginx URL rewrite template.
type RewritePreset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	LocationSQL string `json:"-"`
	Snippet     string `json:"snippet"`
}

var builtinRewritePresets = []RewritePreset{
	{
		ID:          "none",
		Name:        "None (Default)",
		Description: "No custom rewrite rules; use standard static or upstream routing.",
		Snippet:     "",
	},
	{
		ID:          "wordpress",
		Name:        "WordPress",
		Description: "Permalinks rewrite routing non-existent paths to /index.php?$args.",
		Snippet:     "try_files $uri $uri/ /index.php?$args;",
	},
	{
		ID:          "thinkphp",
		Name:        "ThinkPHP",
		Description: "Pathinfo rewrite forwarding non-file requests to /index.php?s=/$1.",
		Snippet:     "if (!-e $request_filename) {\n    rewrite ^(.*)$ /index.php?s=/$1 last;\n}",
	},
	{
		ID:          "laravel",
		Name:        "Laravel",
		Description: "Front-controller rewrite forwarding requests to /index.php?$query_string.",
		Snippet:     "try_files $uri $uri/ /index.php?$query_string;",
	},
	{
		ID:          "vue-history",
		Name:        "Vue / React SPA History",
		Description: "Single-page application fallback routing unknown paths to /index.html.",
		Snippet:     "try_files $uri $uri/ /index.html;",
	},
	{
		ID:          "typecho",
		Name:        "Typecho",
		Description: "Typecho rewrite routing non-file paths to /index.php$1.",
		Snippet:     "if (!-e $request_filename) {\n    rewrite ^(.*)$ /index.php$1 last;\n}",
	},
	{
		ID:          "nextjs",
		Name:        "Next.js",
		Description: "Next.js static export / clean URL fallback ($uri, $uri.html, /index.html).",
		Snippet:     "try_files $uri $uri.html $uri/ /index.html;",
	},
}

// RewritePresets returns a copy of all built-in Nginx rewrite preset templates.
func RewritePresets() []RewritePreset {
	out := make([]RewritePreset, len(builtinRewritePresets))
	copy(out, builtinRewritePresets)
	return out
}

// LookupRewritePreset finds a built-in rewrite preset by ID (case-insensitive).
// Empty ID maps to the "none" preset.
func LookupRewritePreset(id string) (RewritePreset, bool) {
	norm := strings.ToLower(strings.TrimSpace(id))
	if norm == "" {
		norm = "none"
	}
	for _, p := range builtinRewritePresets {
		if p.ID == norm {
			return p, true
		}
	}
	return RewritePreset{}, false
}
