package api

// Skill CRUD endpoints (T9).
//
// WHY THE CONTENT IS A FILE AND THE ROWS ARE METADATA
// ---------------------------------------------------
// A skill's body is a document an operator writes and reads: SKILL.md under the skills root.
// The filesystem is the right home for that text. The skills table holds only PLATFORM state
// — enabled, content hash, timestamps — which a file cannot express.
//
// WHAT THIS ENDPOINT DOES NOT DO
// ------------------------------
// It never executes a skill. The body is returned as text for a model to read; nothing here
// parses it as instructions or grants a capability.

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Yvf3s/agentx/internal/skills"

	"io"
	"os"
)

// SkillDTO is one skill's metadata plus its drift state.
type SkillDTO struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	// ContentHash is what the platform last wrote; OnDiskHash is what is there now. They
	// differ when the file was edited outside the cockpit.
	ContentHash string `json:"content_hash,omitempty"`
	OnDiskHash  string `json:"on_disk_hash,omitempty"`
	Drifted     bool   `json:"drifted"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

// SkillDetailDTO is one skill with its body.
type SkillDetailDTO struct {
	SkillDTO
	Content    string   `json:"content"`
	References []string `json:"references,omitempty"`
}

// skillStore returns the configured loader, or nil when the feature is off.
func (s *Server) skillStore() *skills.Loader { return s.deps.Skills }

// handleListSkills lists every skill on disk, merged with its stored state.
func (s *Server) handleListSkills(w http.ResponseWriter, r *http.Request) {
	store := s.skillStore()
	if store == nil {
		writeJSON(w, r, http.StatusOK, map[string]any{
			"enabled": false, "count": 0, "skills": []any{},
			"reason": "SKILLS_ROOT is not configured",
		})
		return
	}
	metas, err := store.Index(r.Context())
	if err != nil {
		writeError(w, r, CodeInternal, "cannot list skills")
		return
	}

	// Stored state, keyed by name. A skill with no row is new on disk; that is not an error.
	type stored struct {
		enabled bool
		hash    string
		updated string
	}
	rows := map[string]stored{}
	if s.deps.Store != nil {
		res, qerr := s.deps.Store.Pool().Query(r.Context(), `
			select name, enabled, content_hash, updated_at from skills`)
		if qerr == nil {
			defer res.Close()
			for res.Next() {
				var n string
				var st stored
				var upd any
				if res.Scan(&n, &st.enabled, &st.hash, &upd) == nil {
					st.updated = str(upd)
					rows[n] = st
				}
			}
		}
	}

	out := make([]SkillDTO, 0, len(metas))
	for _, m := range metas {
		d := SkillDTO{Name: m.Name, Description: m.Description, Enabled: true}
		if st, ok := rows[m.Name]; ok {
			d.Enabled = st.enabled
			d.ContentHash = st.hash
			d.UpdatedAt = st.updated
		}
		if h, herr := store.ContentHash(r.Context(), m.Name); herr == nil {
			d.OnDiskHash = h
			d.Drifted = d.ContentHash != "" && d.ContentHash != h
		}
		out = append(out, d)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"enabled": true, "count": len(out), "skills": out})
}

// handleGetSkill returns one skill with its body.
func (s *Server) handleGetSkill(w http.ResponseWriter, r *http.Request) {
	store := s.skillStore()
	if store == nil {
		writeError(w, r, CodeNotFound, "skills are not configured")
		return
	}
	name := r.PathValue("name")
	body, err := store.Load(r.Context(), name)
	if err != nil {
		writeError(w, r, CodeNotFound, "skill not found")
		return
	}
	d := SkillDetailDTO{
		SkillDTO:   SkillDTO{Name: body.Name, Description: body.Description, Enabled: true},
		Content:    body.Content,
		References: body.References,
	}
	if h, herr := store.ContentHash(r.Context(), name); herr == nil {
		d.OnDiskHash = h
	}
	if s.deps.Store != nil {
		var hash string
		var enabled bool
		if s.deps.Store.Pool().QueryRow(r.Context(), `
			select content_hash, enabled from skills where name = $1`, name,
		).Scan(&hash, &enabled) == nil {
			d.ContentHash = hash
			d.Enabled = enabled
			d.Drifted = hash != "" && hash != d.OnDiskHash
		}
	}
	writeJSON(w, r, http.StatusOK, d)
}

type skillRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Content     string `json:"content"`
	Enabled     *bool  `json:"enabled"`
}

// handleCreateSkill writes a new skill and records its metadata.
func (s *Server) handleCreateSkill(w http.ResponseWriter, r *http.Request) {
	store := s.skillStore()
	if store == nil {
		writeError(w, r, CodeBadRequest, "skills are not configured (set SKILLS_ROOT)")
		return
	}
	var req skillRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, CodeBadRequest, "invalid JSON body")
		return
	}
	name := strings.TrimSpace(req.Name)
	meta, err := store.Create(r.Context(), skills.CreateInput{
		Name: name, Description: strings.TrimSpace(req.Description), Content: req.Content,
	})
	if err != nil {
		writeError(w, r, CodeBadRequest, err.Error())
		return
	}
	s.recordSkillMeta(r, meta.Name, meta.Description)
	writeJSON(w, r, http.StatusCreated, SkillDTO{Name: meta.Name, Description: meta.Description, Enabled: true})
}

// handleUpdateSkill replaces a skill's body and/or its enabled flag.
func (s *Server) handleUpdateSkill(w http.ResponseWriter, r *http.Request) {
	store := s.skillStore()
	if store == nil {
		writeError(w, r, CodeBadRequest, "skills are not configured (set SKILLS_ROOT)")
		return
	}
	name := r.PathValue("name")
	var req skillRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, CodeBadRequest, "invalid JSON body")
		return
	}
	// Toggling enabled without resending the body is a legitimate operation: the operator is
	// changing platform state, not editing the document.
	if strings.TrimSpace(req.Content) == "" {
		if req.Enabled == nil {
			writeError(w, r, CodeBadRequest, "nothing to update: send content or enabled")
			return
		}
		if err := s.setSkillEnabled(r, name, *req.Enabled); err != nil {
			writeError(w, r, CodeInternal, "cannot update skill state")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	meta, err := store.Update(r.Context(), skills.CreateInput{
		Name: name, Description: strings.TrimSpace(req.Description), Content: req.Content,
	})
	if err != nil {
		writeError(w, r, CodeBadRequest, err.Error())
		return
	}
	s.recordSkillMeta(r, meta.Name, meta.Description)
	if req.Enabled != nil {
		_ = s.setSkillEnabled(r, name, *req.Enabled)
	}
	writeJSON(w, r, http.StatusOK, SkillDTO{Name: meta.Name, Description: meta.Description, Enabled: true})
}

// handleDeleteSkill moves a skill to the trash.
func (s *Server) handleDeleteSkill(w http.ResponseWriter, r *http.Request) {
	store := s.skillStore()
	if store == nil {
		writeError(w, r, CodeBadRequest, "skills are not configured (set SKILLS_ROOT)")
		return
	}
	name := r.PathValue("name")
	if err := store.Delete(r.Context(), name); err != nil {
		writeError(w, r, CodeBadRequest, err.Error())
		return
	}
	if s.deps.Store != nil {
		_, _ = s.deps.Store.Pool().Exec(r.Context(), `delete from skills where name = $1`, name)
	}
	w.WriteHeader(http.StatusNoContent)
}

// recordSkillMeta upserts the row that holds platform state for a skill.
//
// A failure here is NOT fatal: the document was written, and losing its metadata row only
// means the cockpit falls back to "enabled, no recorded hash". Failing the request would tell
// the operator their skill was not saved when it was.
func (s *Server) recordSkillMeta(r *http.Request, name, description string) {
	if s.deps.Store == nil || s.skillStore() == nil {
		return
	}
	hash, err := s.skillStore().ContentHash(r.Context(), name)
	if err != nil {
		return
	}
	_, _ = s.deps.Store.Pool().Exec(r.Context(), `
		insert into skills (id, name, description, content_hash, updated_at)
		values ($1, $2, $3, $4, now())
		on conflict (name) do update
		   set description = excluded.description,
		       content_hash = excluded.content_hash,
		       updated_at = now()`,
		"skill-"+name, name, description, hash)
}

// setSkillEnabled toggles the enabled flag.
func (s *Server) setSkillEnabled(r *http.Request, name string, enabled bool) error {
	if s.deps.Store == nil {
		return nil
	}
	_, err := s.deps.Store.Pool().Exec(r.Context(), `
		insert into skills (id, name, enabled, updated_at)
		values ($1, $2, $3, now())
		on conflict (name) do update set enabled = excluded.enabled, updated_at = now()`,
		"skill-"+name, name, enabled)
	return err
}

// handleImportSkill unpacks a skill PACKAGE (zip) into a new skill.
//
// WHY A SEPARATE ENDPOINT
// -----------------------
// A real skill is rarely one file: the reference package ships a SKILL.md plus 27 reference
// documents, sub-skills and workflow notes. Creating that through the one-file endpoint is
// impractical, and asking an operator to unpack it by hand invites exactly the traversal bugs
// the loader already guards against.
//
// The upload is bounded BEFORE it is read: a body limit and a zip-entry count limit, because
// an archive is attacker-controlled input the moment an operator forwards one.
func (s *Server) handleImportSkill(w http.ResponseWriter, r *http.Request) {
	store := s.skillStore()
	if store == nil {
		writeError(w, r, CodeBadRequest, "skills are not configured (set SKILLS_ROOT)")
		return
	}
	// 64 MiB matches the loader's unpacked-total cap: a compressed archive is smaller than its
	// contents, so the upload limit has to allow for the ratio.
	const uploadCap = 64 << 20
	r.Body = http.MaxBytesReader(w, r.Body, uploadCap)
	// ParseMultipartForm's argument is the IN-MEMORY threshold, not the size limit: anything
	// above it is spooled to a temp file, which is what we want. Passing the upload cap here
	// instead made a legitimate 1.3 MiB archive fail with "request too large" — the limit and
	// the memory threshold are different things.
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		// Distinguish the two causes: a wrong content type is an operator mistake, an
		// oversized body is a limit, and telling them apart is what makes the error fixable.
		if strings.Contains(err.Error(), "request body too large") {
			writeError(w, r, CodeTooLarge, "archive exceeds the 64 MiB upload limit")
			return
		}
		writeError(w, r, CodeBadRequest, "cannot parse the upload: "+err.Error())
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		writeError(w, r, CodeBadRequest, "name is required")
		return
	}
	file, header, err := r.FormFile("archive")
	if err != nil {
		writeError(w, r, CodeBadRequest, "archive file is required")
		return
	}
	defer file.Close()

	// zip.NewReader needs random access, so the upload is spooled to a temp file rather than
	// held in memory: a 64 MiB archive is a legitimate size and should not cost 64 MiB of RAM.
	tmp, err := os.CreateTemp("", "skill-import-*.zip")
	if err != nil {
		writeError(w, r, CodeInternal, "cannot stage the archive")
		return
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := io.Copy(tmp, file); err != nil {
		tmp.Close()
		writeError(w, r, CodeInternal, "cannot stage the archive")
		return
	}
	if err := tmp.Close(); err != nil {
		writeError(w, r, CodeInternal, "cannot stage the archive")
		return
	}

	f, err := os.Open(tmp.Name())
	if err != nil {
		writeError(w, r, CodeInternal, "cannot read the archive")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		writeError(w, r, CodeInternal, "cannot read the archive")
		return
	}

	res, err := store.ImportArchive(r.Context(), name, f, info.Size())
	if err != nil {
		writeError(w, r, CodeBadRequest, err.Error())
		return
	}
	s.recordSkillMeta(r, res.Name, "")
	writeJSON(w, r, http.StatusCreated, map[string]any{
		"name": res.Name, "files": res.Files, "bytes": res.Bytes,
		"skipped": res.Skipped, "archive": header.Filename,
	})
}
