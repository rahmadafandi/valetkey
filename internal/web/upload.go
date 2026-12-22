package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/rahmadafandi/valetkey/internal/store"
	"github.com/rahmadafandi/valetkey/internal/tools"
)

const (
	imageTTL  = 15 * time.Minute // how long an uploaded image can be fetched
	maxImages = 20               // the most live upload addresses one user holds
	maxImage  = 10 << 20         // the largest image, in bytes
)

// imageTypes are what Google Docs and Slides take as a picture.
var imageTypes = []string{"image/png", "image/jpeg", "image/gif"}

func (d *TokenDraft) imageTool() tools.Tool {
	return tools.Tool{
		Name: "valetkey_image_upload",
		Description: "Get an address to upload one image to, for putting a picture into a Google Doc or a slide, which take pictures only by URL. " +
			"Upload the file yourself with an HTTP PUT, so its bytes never pass through this conversation; the same address then serves the image " +
			"to anyone who has it, for 15 minutes. Give it as the uri or url of a replaceImage, insertInlineImage or createImage request " +
			"in google_batch_update. PNG, JPEG or GIF, up to 10 MB. Do not upload an image that must stay private.",
		Schema: tools.Object(map[string]any{}),
		// It reaches nothing a scope could limit, so a token that lists it may call it.
		Unscoped: true,
		Run:      d.imageUpload,
	}
}

func (d *TokenDraft) imageUpload(ctx context.Context, _ tools.Creds, _ json.RawMessage) (string, error) {
	const tool = "valetkey_image_upload"
	userID := tools.UserOf(ctx)
	if userID == "" || d.Web == nil {
		return "", errors.New(tool + ": no user to open an address for")
	}
	id, err := d.Web.Auth.Store.CreateImage(ctx, userID, imageTTL, maxImages)
	if errors.Is(err, store.ErrTooMany) {
		return "", fmt.Errorf("%s: you already hold %d upload addresses; each ends %d minutes after it was opened", tool, maxImages, int(imageTTL.Minutes()))
	}
	if err != nil {
		d.Web.Log.Error("image upload", "user", userID, "err", err)
		return "", errors.New(tool + ": could not open an address (internal error)")
	}
	to := d.Web.PublicURL + "/uploads/" + id
	return fmt.Sprintf("Upload one PNG, JPEG or GIF with:\n  curl -sS -T image.png %s\nThen use that same address as the image URL within %d minutes: %s\n"+
		"It takes one upload, and anyone who has the address can fetch the image until it ends.", to, int(imageTTL.Minutes()), to), nil
}

// putImage takes the one upload an address is good for. The address is the
// key: there is no sign-in, since the uploader is an agent's shell.
func (h *Web) putImage(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxImage+1))
	switch {
	case err != nil:
		http.Error(w, "The upload was cut short.", http.StatusBadRequest)
		return
	case len(data) > maxImage:
		http.Error(w, fmt.Sprintf("An image is at most %d MB.", maxImage>>20), http.StatusRequestEntityTooLarge)
		return
	}
	// What the bytes are decides, not what the upload says they are.
	mime := http.DetectContentType(data)
	if !slices.Contains(imageTypes, mime) {
		http.Error(w, "Only a PNG, JPEG or GIF image is taken.", http.StatusUnsupportedMediaType)
		return
	}
	err = h.Auth.Store.PutImage(r.Context(), r.PathValue("id"), mime, data)
	switch {
	case errors.Is(err, store.ErrNotFound):
		http.Error(w, "This address is unknown, has ended, or already holds its image.", http.StatusNotFound)
	case err != nil:
		h.Log.Error("image upload", "err", err)
		http.Error(w, "The image could not be stored.", http.StatusInternalServerError)
	default:
		h.Log.Info("image uploaded", "bytes", len(data), "type", mime)
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, "Stored. %s/uploads/%s serves it for up to %d minutes.\n", h.PublicURL, r.PathValue("id"), int(imageTTL.Minutes()))
	}
}

// getImage serves an uploaded image to whoever has its address, which is how
// Google fetches it.
func (h *Web) getImage(w http.ResponseWriter, r *http.Request) {
	mime, data, err := h.Auth.Store.GetImage(r.Context(), r.PathValue("id"))
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			h.Log.Error("image fetch", "err", err)
		}
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(data)
}
