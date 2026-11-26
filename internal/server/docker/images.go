package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

type Image struct {
	ID       string   `json:"id"`
	Tags     []string `json:"tags"`
	Size     int64    `json:"size"`
	Created  int64    `json:"created"`
	InUse    int      `json:"in_use"` // number of containers using it
	Dangling bool     `json:"dangling"`
}

func (c Client) Images(ctx context.Context) ([]Image, error) {
	var raw []struct {
		ID       string `json:"Id"`
		RepoTags []string
		Size     int64
		Created  int64
	}
	if err := c.Do(ctx, http.MethodGet, "/images/json", nil, &raw); err != nil {
		return nil, err
	}
	containers, err := c.Containers(ctx)
	if err != nil {
		return nil, err
	}
	use := map[string]int{}
	for _, ct := range containers {
		use[ct.ImageID]++
	}
	out := make([]Image, 0, len(raw))
	for _, r := range raw {
		tags := []string{}
		for _, t := range r.RepoTags {
			if t != "<none>:<none>" {
				tags = append(tags, t)
			}
		}
		out = append(out, Image{ID: r.ID, Tags: tags, Size: r.Size, Created: r.Created, InUse: use[r.ID], Dangling: len(tags) == 0})
	}
	return out, nil
}

func (c Client) RemoveImage(ctx context.Context, id string, force bool) error {
	q := ""
	if force {
		q = "?force=1"
	}
	return c.Do(ctx, http.MethodDelete, "/images/"+url.PathEscape(id)+q, nil, nil)
}

// PruneImages removes dangling images and returns the bytes reclaimed.
func (c Client) PruneImages(ctx context.Context) (int64, error) {
	var res struct{ SpaceReclaimed int64 }
	filters := url.QueryEscape(`{"dangling":["true"]}`)
	err := c.Do(ctx, http.MethodPost, "/images/prune?filters="+filters, nil, &res)
	return res.SpaceReclaimed, err
}

// SplitRef splits "nginx:1.27" / "repo/x@sha256:.." into image and tag,
// defaulting the tag to "latest".
func SplitRef(ref string) (string, string) {
	ref = strings.TrimSpace(ref)
	if i := strings.Index(ref, "@"); i >= 0 {
		return ref[:i], ref[i+1:]
	}
	// A colon after the last slash is a tag (a colon before it is a registry port).
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[:i], ref[i+1:]
	}
	return ref, "latest"
}

// Pull pulls an image, reporting human-readable progress lines. Repeated
// progress-bar updates for the same layer and status are suppressed.
func (c Client) Pull(ctx context.Context, ref string, progress func(line string)) error {
	image, tag := SplitRef(ref)
	if image == "" {
		return fmt.Errorf("image required")
	}
	q := url.Values{"fromImage": {image}, "tag": {tag}}
	s, err := c.Open(ctx, http.MethodPost, "/images/create?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	last := map[string]string{}
	return s.Lines(func(line []byte) error {
		var m struct {
			Status string `json:"status"`
			ID     string `json:"id"`
			Error  string `json:"error"`
		}
		if json.Unmarshal(line, &m) != nil {
			return nil
		}
		if m.Error != "" {
			return &APIError{Status: 500, Message: m.Error}
		}
		if last[m.ID] == m.Status {
			return nil
		}
		last[m.ID] = m.Status
		if m.ID != "" {
			progress(m.ID + ": " + m.Status)
		} else {
			progress(m.Status)
		}
		return nil
	})
}
